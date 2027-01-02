#![forbid(unsafe_code)]

//! Camada de persistência SQLite (`sqlx`) canônica do Caderno 4 (`N4c` · §6 `C4-36`):
//! - [`DDL_NUCLEO_C4`] e [`DDL_EVENTOS_C4`]: esquema idempotente `2x` para `nucleo.db` e
//!   `eventos.db` (zero `redb`, `PRAGMA foreign_keys = ON`, `PRAGMA recursive_triggers = ON`,
//!   proibido `INSERT OR REPLACE` / `REPLACE INTO`);
//! - Alinhamento: `publicados_tentativas_senha` alinhada ao modelo de janela deslizante
//!   de `900 s` (`C4-29.2`, compatível com `EstadoTentativasSenha` em [`crate::c4::publicados`]);
//! - [`RepositorioC4`]: transações `BEGIN IMMEDIATE` e CAS atômico real (zero TOCTOU) para apps
//!   hospedados, publicações/versões/rollback, permissões/`so_apps`/atalhos/manuais/fixados,
//!   despublicação 2 passos (`C4-16.2` com `desafio_n3_hash_passo1`), bilhetes `One-Time POST
//!   Exchange` e sessões `__Host-*` (`C4-03`/`C4-04`/`C4-33`) com revogação em lote (`C4-07`),
//!   rascunhos (`C4-21`), cartões 2 passos (`C4-25`), vínculos MCP (`C4-23`, teto 5 fail-closed),
//!   provas criptográficas humanas (`C4-24` `APP-32`/`APP-33`, anti-replay `409`), nonces de
//!   avisos (`C4-26`), publicados (`foto`/`aovivo`/`docker`/`porta`, `PUB-15`), `arquivos_estado_previa`
//!   (`<= 1 MiB`) e auditoria/eventos sanitizados em `eventos.db`.
//!
//! Invariantes estáticas: `#![forbid(unsafe_code)]`, zero `unwrap`/`expect`/`panic!`/`todo!`,
//! zero `row.get(` (exclusivamente `sqlx::FromRow` via `try_get` + `query_as`/`query_scalar`),
//! zero interpolação SQL (100% placeholders `?1`, `?2`, ...).

use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use nucleo_agenda::c6::redacao::{RedatorSegredos, remover_controles_e_ansi, truncar_utf8_chars};
use serde::{Deserialize, Serialize};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{SqliteConnection, SqlitePool};

use crate::c4::ciclo_vida_e_ponte::{
    AVISO_APP_LIMITE_HORA, AVISO_APP_RETENCAO_NONCE_MIN_S, CARTAO_CONFIRMACAO_TTL_MAX_S,
    CARTAO_CONFIRMACAO_TTL_PADRAO_S, CartaoConfirmacao2Passos, ConfigAppManual,
    ConfirmacaoDespublicacaoEmitida, CorpoRascunhoPonte, ERRO_ACESSO_NIVEL3_OBRIGATORIO,
    ERRO_APP_AVISO_REPETIDO, ERRO_APP_CARTAO_CONFLITO, ERRO_APP_CARTAO_EXPIRADO,
    ERRO_APP_CARTAO_INVALIDO, ERRO_APP_CONFIRMACAO_INVALIDA, ERRO_APP_CONFIRMACAO_REUTILIZADA,
    ERRO_APP_FIXADOS_NAO_AUTORIZADO, ERRO_APP_LIMITE_ATALHOS, ERRO_APP_LIMITE_AVISOS,
    ERRO_APP_LIMITE_RASCUNHOS, ERRO_APP_MANUAL_INVALIDO, ERRO_APP_PUBLICACAO_EM_CURSO,
    ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA, ERRO_APP_RASCUNHO_NAO_ENCONTRADO, EntradaAtalhoApp,
    EstadoCartaoConfirmacao, JANELA_HORA_S, LIMITE_RASCUNHOS_HORA, MAX_CAUDA_LOG_PUBLICACAO_BYTES,
    MAX_RASCUNHO_BYTES, PlanoExclusaoApp, RASCUNHO_ID_BYTES, RASCUNHO_TTL_S, RascunhoConsumido,
    RascunhoEmitidoPonte, RegistroConfirmacaoDespublicacao, RegistroRascunhoPonte,
    RequisicaoConfirmarExclusao, ResumoImpactoExclusao, SegredoZeroizado, TipoAtalhoApp,
    VERSOES_MANTIDAS_DISCO, confirmar_exclusao_app as validar_confirmar_exclusao_app_puro,
    preparar_exclusao_app_com_desafio_n3, validar_app_manual, validar_atalho_app,
    validar_fixados_pessoa, zerar_array_anti_dse,
};
use crate::c4::dominios_e_proxy::{
    AlvoCookieSessao, ConfiguracaoDominiosHospedagem, DominiosHospedagemValidados,
    MAX_AGE_COOKIE_PREVIA_S, MAX_AGE_COOKIE_PUBLICADO_S, TipoAlvoBilhete,
    exigir_dominio_publicados, formatar_set_cookie_sessao, formatar_set_cookie_sessao_caminho,
    gerar_bilhete_troca, validar_caminho_relativo, validar_dominios_hospedagem_com,
    validar_emissao_bilhete_embutido, validar_fqdn_ascii, validar_hospedagem_por_caminho,
    validar_ttl_bilhete,
};
use crate::c4::manifesto_e_acesso::{
    AcessoPadraoApp, ContaAcessoApp, EscopoAcesso, EscopoAparelho, EstadoConta,
    MIN_SEGREDO_HMAC_BYTES, ManifestoApp, PapelBaseApp, PapelConta, PoliticaAppAcesso,
    TipoTransporteApp, VisibilidadeAreas, resolver_papel_app, validar_manifesto_app,
};
use crate::c4::mcp_e_range::{
    ContextoEsperadoProvaHumana, ERRO_APP_LIMITE_MCP_CONVERSA, ERRO_APP_MCP_DESABILITADO,
    ERRO_APP_MCP_PROVA_HUMANA_EXPIRADA, ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
    ERRO_APP_MCP_PROVA_HUMANA_REPLAY, ERRO_APP_MCP_VINCULO_INVALIDO, ERRO_PREVIA_ESTADO_GRANDE,
    ERRO_PREVIA_INDISPONIVEL, MCP_MAX_APPS_POR_CONVERSA, MCP_TOKEN_SESSAO_BYTES, MCP_VINCULO_TTL_S,
    OrigemEntradaMensagem, PREVIA_ESTADO_MAX_BYTES, PREVIA_OCIOSIDADE_MAX_S, PREVIA_TTL_MAX_S,
    PayloadProvaHumana, TTL_PROVA_HUMANA_MAX_S, TipoAtorMensagem, parsear_cursor_global,
    validar_rotulo_previa_sem_colisao,
};
use crate::c4::publicados::{
    BloqueioRateLimitSenha, ConfigHashPublicado, ConfigPublicadoDocker, ConfigPublicadoPorta,
    EstadoTentativasSenha, ItemSnapshotFoto, MAX_SLUG_PUBLICADO, ModoPublicado,
    RATE_LIMIT_SENHA_JANELA_S, RATE_LIMIT_SENHA_MAX_FALHAS, TextosPublicado, VisibilidadePublicado,
    calcular_config_hash_sha256, canonizar_arquivos_permitidos_json, chave_rate_limit_ip,
    validar_dominio_proprio_publicado, validar_flags_visibilidade, validar_liberacao_pub15,
    validar_origem_aovivo, validar_origem_rel_basica, validar_publicado_docker,
    validar_publicado_porta, validar_slug_publicado, validar_snapshot_foto,
    validar_textos_publicado, verificar_bloqueio_senha,
};
use crate::c4::{
    ERRO_ACESSO_NAO_AUTENTICADO, ERRO_ACESSO_SOMENTE_APPS, ERRO_APP_ACESSO_NEGADO,
    ERRO_APP_MANIFESTO_INVALIDO, ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
    ERRO_HOSPEDAGEM_CAMINHO_INVALIDO, ERRO_HOSPEDAGEM_COLISAO_DOMINIO_PUBLICADO,
    ERRO_HOSPEDAGEM_COLISAO_SLUG_OU_PORTA, ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
    ERRO_HOSPEDAGEM_DOMINIO_PUBLICADOS_AUSENTE, ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL,
    ERRO_PUBLICADO_COLISAO_PORTA, ERRO_PUBLICADO_COLISAO_SLUG,
    ERRO_PUBLICADO_CONFIRMACAO_SERVICO_OBRIGATORIA, ERRO_PUBLICADO_DOMINIO_EM_USO,
    ERRO_PUBLICADO_DOMINIO_RESERVADO, ERRO_PUBLICADO_ESTADO_INVALIDO,
    ERRO_PUBLICADO_HASH_DIVERGENTE, ERRO_PUBLICADO_MODO_EXIGE_AJUDANTE,
    ERRO_PUBLICADO_NAO_ENCONTRADO, ERRO_PUBLICADO_PORTA_INVALIDA,
    ERRO_PUBLICADO_REPUBLICAR_SO_FOTO, ERRO_PUBLICADO_SENHA_INVALIDA, ERRO_PUBLICADO_SLUG_INVALIDO,
    ErroC4, codificar_base64url_sem_padding, codificar_hex, decodificar_base64url_sem_padding,
    detectar_sinais_m73_completo, eh_hex_minusculo_exato, hmac_sha256, igual_tempo_constante,
    igual_tempo_constante_32, remover_invisiveis_m73_extras, sha256_hex, tem_controle_ou_m73,
    validar_slug_com_max,
};

macro_rules! impl_from_row_sqlite {
    ($nome:ident { $($campo:ident),+ $(,)? }) => {
        impl<'r> sqlx::FromRow<'r, sqlx::sqlite::SqliteRow> for $nome {
            fn from_row(row: &'r sqlx::sqlite::SqliteRow) -> Result<Self, sqlx::Error> {
                use sqlx::Row as _;
                Ok(Self {
                    $(
                        $campo: row.try_get(stringify!($campo))?,
                    )+
                })
            }
        }
    };
}

/// Código de erro interno para falhas de persistência SQLite no repositório C4.
pub const ERRO_REPOSITORIO_SQLITE: &str = "hospedagem.erro_persistencia";

/// Restrições conferidas atomicamente dentro da transação `BEGIN IMMEDIATE` ao remover um publicado.
#[derive(Debug, Default, Clone, Copy)]
pub struct RestricaoRemocaoPublicado<'a> {
    /// Quando `true`, exige publicado interno (`visibilidade == "time"`, sem `dominio_proprio`,
    /// modos `foto`/`aovivo`) dentro da própria transação (elimina TOCTOU contra promoção
    /// concorrente para `publico`/`senha`/domínio próprio).
    pub somente_interno_time: bool,
    /// Quando `Some(pessoa)`, exige `criado_por == pessoa` dentro da transação (não-admin).
    pub criado_por: Option<&'a str>,
}

/// Código de erro canônico (`403`) quando remoção sem tela tenta apagar publicado externo/protegido.
pub const ERRO_PUBLICADO_EXIGE_CONFIRMACAO_HUMANA: &str = "publicado.exige_confirmacao_humana";

/// Código de erro canônico (`409`) para conflito otimista de ETag (`etag_base`) em `publicados`.
pub const ERRO_PUBLICADO_ETAG_CONFLITO: &str = "publicado.etag_conflito";

/// Esquema SQLite incremental canônico do Caderno 4 em `nucleo.db` (`C4-36`, idempotente `2x`,
/// zero `redb`, `PRAGMA foreign_keys = ON`, `PRAGMA recursive_triggers = ON`).
///
/// Inclui:
/// - Pré-requisitos canônicos de FK (`auth_contas`, `areas`, `areas_membros`,
///   `pessoas_apps_acesso`) com definição idêntica à migração `049-banco-unico.sql` (no-op quando
///   aplicada sobre banco já migrado, autocontida em testes standalone);
/// - `arquivos_estado_previa` (`CADERNO-5` §8.1 / `C4-33.3`, teto `<= 1 MiB`);
/// - Todas as 15 tabelas e 24 gatilhos do `CADERNO-4` §6.1, com de
///   `publicados_tentativas_senha` para janela deslizante `C4-29.2` e coluna aditiva
///   `desafio_n3_hash_passo1` em `apps_despublicacao_confirmacoes`;
/// - `apps_cartoes_confirmacao` (`C4-25`) e `apps_mcp_provas_humanas` (`C4-24` `APP-32`/`APP-33`)
///   para persistência atômica CAS anti-replay sem `redb`.
pub const DDL_NUCLEO_C4: &str = r#"
-- =============================================================================
-- Pré-requisitos canônicos de FK (idênticos à migração 049-banco-unico.sql)
-- =============================================================================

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

-- Estado opcional da prévia HTML isolada (C4-33.3, <= 1 MiB). Dono: CADERNO-5 §8.1; dois escritores
-- (C5 e C4), então a forma oficial (migração consolidada) é a união das restrições dos dois cadernos:
-- FK de `pessoa` para `auth_contas`, `pasta_hash` sha256 hex e `expira_em > atualizado_em`.
CREATE TABLE IF NOT EXISTS arquivos_estado_previa (
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    pasta_hash          TEXT NOT NULL CHECK (length(pasta_hash) = 64),
    dados_blob          BLOB NOT NULL CHECK (length(dados_blob) <= 1048576),
    atualizado_em       INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    PRIMARY KEY (pessoa, area_id, pasta_hash),
    CHECK (expira_em > atualizado_em)
);
CREATE INDEX IF NOT EXISTS idx_previa_estado_exp ON arquivos_estado_previa(expira_em);

-- =============================================================================
-- CADERNO-4 §6.1 · Esquema SQLite Incremental Canônico em nucleo.db (C4-36)
-- =============================================================================

-- 1. Configuração global de hospedagem e dois domínios separados (#906, A3, CM-16)
CREATE TABLE IF NOT EXISTS hospedagem_config (
    id                          INTEGER PRIMARY KEY CHECK (id = 1),
    dominio_portal              TEXT NOT NULL CHECK (length(dominio_portal) BETWEEN 3 AND 253 AND dominio_portal = lower(dominio_portal)),
    dominio_apps                TEXT NOT NULL DEFAULT '' CHECK (dominio_apps = lower(dominio_apps)),
    dominio_publicados          TEXT NOT NULL DEFAULT '' CHECK (dominio_publicados = lower(dominio_publicados)),
    modo_dev_loopback           INTEGER NOT NULL DEFAULT 0 CHECK (modo_dev_loopback IN (0, 1)),
    bilhete_ttl_s               INTEGER NOT NULL DEFAULT 45 CHECK (bilhete_ttl_s BETWEEN 30 AND 60),
    previa_isolada_habilitada   INTEGER NOT NULL DEFAULT 0 CHECK (previa_isolada_habilitada IN (0, 1)),
    previa_estado_habilitado    INTEGER NOT NULL DEFAULT 0 CHECK (previa_estado_habilitado IN (0, 1)),
    previa_segredo_enc          TEXT CHECK (previa_segredo_enc IS NULL OR previa_segredo_enc LIKE 'v2:%'),
    etag                        TEXT NOT NULL DEFAULT '',
    atualizado_em               INTEGER NOT NULL,
    mesmo_site_aceito           INTEGER NOT NULL DEFAULT 0 CHECK (mesmo_site_aceito IN (0, 1)),
    host_hospedagem             TEXT CHECK (host_hospedagem IS NULL OR (length(host_hospedagem) BETWEEN 3 AND 253 AND host_hospedagem = lower(host_hospedagem) AND host_hospedagem != dominio_portal)),
    CHECK (dominio_apps = '' OR (
        dominio_apps != dominio_portal
        AND dominio_apps NOT LIKE '%.' || dominio_portal
        AND dominio_portal NOT LIKE '%.' || dominio_apps
    )),
    CHECK (dominio_publicados = '' OR (
        dominio_publicados != dominio_portal
        AND dominio_publicados NOT LIKE '%.' || dominio_portal
        AND dominio_portal NOT LIKE '%.' || dominio_publicados
    )),
    CHECK (dominio_apps = '' OR dominio_publicados = '' OR (
        dominio_apps != dominio_publicados
        AND dominio_apps NOT LIKE '%.' || dominio_publicados
        AND dominio_publicados NOT LIKE '%.' || dominio_apps
    )),
    CHECK (previa_isolada_habilitada = 0 OR (dominio_publicados != '' AND previa_segredo_enc IS NOT NULL)),
    CHECK (previa_estado_habilitado = 0 OR previa_isolada_habilitada = 1)
);

-- 2. Catálogo e estado operacional de apps hospedados (nucleo-app.json)
CREATE TABLE IF NOT EXISTS apps_hospedados (
    slug                        TEXT PRIMARY KEY
                                CHECK (
                                    length(slug) BETWEEN 1 AND 32
                                    AND slug NOT GLOB '*[^a-z0-9-]*'
                                    AND substr(slug, 1, 1) != '-'
                                    AND substr(slug, -1, 1) != '-'
                                    AND slug NOT IN ('portal', 'api', 'auth', 'www', 'previas')
                                    AND slug NOT LIKE 'pv%'
                                ),
    titulo                      TEXT NOT NULL CHECK (length(titulo) BETWEEN 1 AND 60),
    descricao                   TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 240),
    area_id                     TEXT REFERENCES areas(id) ON DELETE RESTRICT,
    pasta_rel                   TEXT NOT NULL
                                CHECK (pasta_rel != '' AND substr(pasta_rel, 1, 1) != '/' AND instr(pasta_rel, '..') = 0 AND instr(pasta_rel, '\') = 0),
    visibilidade_areas          TEXT NOT NULL DEFAULT 'area_origem'
                                CHECK (visibilidade_areas IN ('area_origem', 'todas_areas', 'explicita')),
    suporta_areas               INTEGER NOT NULL DEFAULT 0 CHECK (suporta_areas IN (0, 1)),
    acesso_padrao               TEXT NOT NULL DEFAULT 'area'
                                CHECK (acesso_padrao IN ('area', 'todos_completos', 'somente_admins', 'lista_explicita')),
    papeis_json                 TEXT NOT NULL DEFAULT '["administrador","operador","leitura"]',
    transporte_tipo             TEXT NOT NULL DEFAULT 'tcp_loopback'
                                CHECK (transporte_tipo IN ('tcp_loopback', 'uds')),
    porta_local                 INTEGER UNIQUE CHECK (porta_local IS NULL OR porta_local BETWEEN 1024 AND 65535),
    socket_nome                 TEXT CHECK (socket_nome IS NULL OR (length(socket_nome) BETWEEN 5 AND 64 AND instr(socket_nome, '/') = 0 AND instr(socket_nome, '..') = 0)),
    saude_caminho               TEXT NOT NULL DEFAULT '/saude' CHECK (substr(saude_caminho, 1, 1) = '/'),
    saude_timeout_s             INTEGER NOT NULL DEFAULT 60 CHECK (saude_timeout_s BETWEEN 5 AND 60),
    websocket_habilitado        INTEGER NOT NULL DEFAULT 0 CHECK (websocket_habilitado IN (0, 1)),
    palco_permitido_manifesto   INTEGER NOT NULL DEFAULT 0 CHECK (palco_permitido_manifesto IN (0, 1)),
    palco_liberado              INTEGER NOT NULL DEFAULT 0 CHECK (palco_liberado IN (0, 1)),
    cartoes_prefixos_json       TEXT NOT NULL DEFAULT '[]',
    rotas_publicas_json         TEXT NOT NULL DEFAULT '[]',
    coop_popups                 INTEGER NOT NULL DEFAULT 0 CHECK (coop_popups IN (0, 1)),
    cookies_proprios_json       TEXT NOT NULL DEFAULT '[]',
    pacotes_sistema_json        TEXT NOT NULL DEFAULT '[]',
    chaves_declaradas_json      TEXT NOT NULL DEFAULT '[]',
    memoria_max_mb              INTEGER NOT NULL DEFAULT 512 CHECK (memoria_max_mb BETWEEN 64 AND 4096),
    cpu_quota_pct               INTEGER NOT NULL DEFAULT 50 CHECK (cpu_quota_pct BETWEEN 10 AND 400),
    tarefas_max                 INTEGER NOT NULL DEFAULT 128 CHECK (tarefas_max BETWEEN 16 AND 512),
    dados_compartilhados_area   INTEGER NOT NULL DEFAULT 1 CHECK (dados_compartilhados_area IN (0, 1)),
    mcp_habilitado              INTEGER NOT NULL DEFAULT 0 CHECK (mcp_habilitado IN (0, 1)),
    mcp_caminho                 TEXT CHECK (mcp_caminho IS NULL OR substr(mcp_caminho, 1, 1) = '/'),
    mcp_instrucoes_rel          TEXT,
    segredo_hmac_enc            TEXT NOT NULL CHECK (segredo_hmac_enc LIKE 'v2:%'),
    versao_ativa                INTEGER NOT NULL DEFAULT 0 CHECK (versao_ativa >= 0),
    estado                      TEXT NOT NULL DEFAULT 'rascunho'
                                CHECK (estado IN ('rascunho', 'publicando', 'no_ar', 'parado', 'erro', 'arquivado')),
    erro_sanitizado             TEXT NOT NULL DEFAULT '',
    icone_rel                   TEXT,
    publicado_por               TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    publicado_em                INTEGER,
    dados_retidos_ate           INTEGER,
    criado_em                   INTEGER NOT NULL,
    atualizado_em               INTEGER NOT NULL,
    etag                        TEXT NOT NULL DEFAULT '',
    CHECK ((transporte_tipo = 'tcp_loopback' AND porta_local IS NOT NULL)
        OR (transporte_tipo = 'uds' AND socket_nome IS NOT NULL)),
    CHECK (palco_liberado = 0 OR palco_permitido_manifesto = 1),
    CHECK (mcp_habilitado = 0 OR mcp_caminho IS NOT NULL),
    CHECK (
        instr(lower(cartoes_prefixos_json), '/_nucleo') = 0
        AND instr(replace(replace(replace(replace(lower(cartoes_prefixos_json), ' ', ''), char(9), ''), char(10), ''), char(13), ''), '"/"') = 0
    ),
    CHECK (
        instr(lower(rotas_publicas_json), '/_nucleo') = 0
        AND instr(replace(replace(replace(replace(lower(rotas_publicas_json), ' ', ''), char(9), ''), char(10), ''), char(13), ''), '"/"') = 0
        AND instr(replace(replace(replace(replace(lower(rotas_publicas_json), ' ', ''), char(9), ''), char(10), ''), char(13), ''), '"/api"') = 0
        AND instr(replace(replace(replace(replace(lower(rotas_publicas_json), ' ', ''), char(9), ''), char(10), ''), char(13), ''), '"/api/"') = 0
    )
);
CREATE INDEX IF NOT EXISTS idx_apps_hosp_estado ON apps_hospedados(estado, slug);
CREATE INDEX IF NOT EXISTS idx_apps_hosp_area   ON apps_hospedados(area_id, estado);

-- 3. Histórico imutável de publicações e rollbacks de apps (APP-43, APP-44)
CREATE TABLE IF NOT EXISTS apps_publicacoes (
    id                      TEXT PRIMARY KEY,
    app_slug                TEXT NOT NULL REFERENCES apps_hospedados(slug) ON DELETE CASCADE,
    versao_num              INTEGER NOT NULL CHECK (versao_num >= 1),
    estado                  TEXT NOT NULL CHECK (estado IN ('publicando', 'ok', 'rollback', 'erro')),
    manifesto_sha256        TEXT NOT NULL CHECK (length(manifesto_sha256) = 64),
    manifesto_json          TEXT NOT NULL,
    chaves_faltantes_json   TEXT NOT NULL DEFAULT '[]',
    ajudante_op_id          TEXT,
    iniciado_por            TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    iniciado_em             INTEGER NOT NULL,
    concluido_em            INTEGER,
    duracao_ms              INTEGER CHECK (duracao_ms IS NULL OR duracao_ms >= 0),
    motivo_sanitizado       TEXT NOT NULL DEFAULT '',
    cauda_log_sanitizada    TEXT NOT NULL DEFAULT '' CHECK (length(cauda_log_sanitizada) <= 16384),
    UNIQUE (app_slug, versao_num)
);
CREATE INDEX IF NOT EXISTS idx_apps_pub_slug_inicio ON apps_publicacoes(app_slug, iniciado_em DESC);

-- 4. Confirmação dupla em 2 passos para remoção de app (TTL <= 15 min, APP-46)
CREATE TABLE IF NOT EXISTS apps_despublicacao_confirmacoes (
    codigo_hash             TEXT PRIMARY KEY CHECK (length(codigo_hash) = 64),
    app_slug                TEXT NOT NULL REFERENCES apps_hospedados(slug) ON DELETE CASCADE,
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    apagar_dados            INTEGER NOT NULL DEFAULT 0 CHECK (apagar_dados IN (0, 1)),
    resumo_json             TEXT NOT NULL DEFAULT '{}',
    desafio_n3_hash_passo1  TEXT CHECK (desafio_n3_hash_passo1 IS NULL OR length(desafio_n3_hash_passo1) = 64),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 900)
);
CREATE INDEX IF NOT EXISTS idx_apps_despub_exp ON apps_despublicacao_confirmacoes(expira_em);

-- 5. Papéis customizados opcionais por app e pessoa (APP-18)
CREATE TABLE IF NOT EXISTS apps_papeis_pessoa (
    app_slug                TEXT NOT NULL REFERENCES apps_hospedados(slug) ON DELETE CASCADE,
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    papel_custom            TEXT NOT NULL CHECK (length(papel_custom) BETWEEN 2 AND 32 AND papel_custom = lower(papel_custom) AND papel_custom != 'sem_acesso'),
    atualizado_por          TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    atualizado_em           INTEGER NOT NULL,
    PRIMARY KEY (app_slug, pessoa)
);
CREATE INDEX IF NOT EXISTS idx_apps_papeis_pessoa ON apps_papeis_pessoa(pessoa);

CREATE TRIGGER IF NOT EXISTS trg_apps_papeis_coerencia_ins
BEFORE INSERT ON apps_papeis_pessoa
WHEN EXISTS (
    SELECT 1 FROM pessoas_apps_acesso p
     WHERE p.pessoa = NEW.pessoa AND p.app_slug = NEW.app_slug AND p.papel_app = 'sem_acesso'
) OR (
    EXISTS (SELECT 1 FROM auth_contas c WHERE c.pessoa = NEW.pessoa AND c.escopo_acesso = 'so_apps')
    AND NOT EXISTS (
        SELECT 1 FROM pessoas_apps_acesso p
         WHERE p.pessoa = NEW.pessoa AND p.app_slug = NEW.app_slug AND p.papel_app != 'sem_acesso'
    )
)
BEGIN
    SELECT RAISE(ABORT, 'app.papel_custom_bloqueado');
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_papeis_coerencia_upd
BEFORE UPDATE OF app_slug, pessoa, papel_custom ON apps_papeis_pessoa
WHEN EXISTS (
    SELECT 1 FROM pessoas_apps_acesso p
     WHERE p.pessoa = NEW.pessoa AND p.app_slug = NEW.app_slug AND p.papel_app = 'sem_acesso'
) OR (
    EXISTS (SELECT 1 FROM auth_contas c WHERE c.pessoa = NEW.pessoa AND c.escopo_acesso = 'so_apps')
    AND NOT EXISTS (
        SELECT 1 FROM pessoas_apps_acesso p
         WHERE p.pessoa = NEW.pessoa AND p.app_slug = NEW.app_slug AND p.papel_app != 'sem_acesso'
    )
)
BEGIN
    SELECT RAISE(ABORT, 'app.papel_custom_bloqueado');
END;

CREATE TRIGGER IF NOT EXISTS trg_pessoas_apps_limpa_papel_custom_ins
AFTER INSERT ON pessoas_apps_acesso
WHEN NEW.papel_app = 'sem_acesso'
BEGIN
    DELETE FROM apps_papeis_pessoa
     WHERE app_slug = NEW.app_slug
       AND pessoa = NEW.pessoa;
END;

CREATE TRIGGER IF NOT EXISTS trg_pessoas_apps_limpa_papel_custom_upd
AFTER UPDATE OF papel_app ON pessoas_apps_acesso
WHEN NEW.papel_app = 'sem_acesso'
BEGIN
    DELETE FROM apps_papeis_pessoa
     WHERE app_slug = NEW.app_slug
       AND pessoa = NEW.pessoa;
END;

CREATE TRIGGER IF NOT EXISTS trg_pessoas_apps_limpa_papel_custom_del
AFTER DELETE ON pessoas_apps_acesso
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    DELETE FROM apps_papeis_pessoa
     WHERE app_slug = OLD.app_slug
       AND pessoa = OLD.pessoa;
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_so_apps_limpa_papel_custom
AFTER UPDATE OF escopo_acesso ON auth_contas
WHEN NEW.escopo_acesso = 'so_apps'
BEGIN
    DELETE FROM apps_papeis_pessoa
     WHERE pessoa = NEW.pessoa
       AND NOT EXISTS (
           SELECT 1 FROM pessoas_apps_acesso p
            WHERE p.pessoa = apps_papeis_pessoa.pessoa
              AND p.app_slug = apps_papeis_pessoa.app_slug
              AND p.papel_app != 'sem_acesso'
       );
END;

-- 6. Atalhos externos e páginas estáticas (teto 100 por instalação, APP-05 / APP-56)
CREATE TABLE IF NOT EXISTS apps_atalhos (
    id                      TEXT PRIMARY KEY,
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 60),
    descricao               TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 240),
    tipo                    TEXT NOT NULL CHECK (tipo IN ('pagina_estatica', 'url_externa')),
    destino                 TEXT NOT NULL CHECK (length(destino) BETWEEN 1 AND 1024),
    icone_rel               TEXT,
    ordem                   INTEGER NOT NULL DEFAULT 0,
    criado_por              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    CHECK (tipo != 'url_externa' OR (destino LIKE 'https://%' AND instr(destino, '@') = 0)),
    CHECK (tipo != 'pagina_estatica' OR (substr(destino, 1, 1) != '/' AND instr(destino, '..') = 0 AND instr(destino, '\') = 0))
);

CREATE TRIGGER IF NOT EXISTS trg_apps_atalhos_limite_100
BEFORE INSERT ON apps_atalhos
WHEN NOT EXISTS (SELECT 1 FROM apps_atalhos WHERE id = NEW.id)
 AND (SELECT COUNT(*) FROM apps_atalhos) >= 100
BEGIN
    SELECT RAISE(ABORT, 'app.limite_atalhos');
END;

-- 7. Serviços cadastrados manualmente fora do padrão (APP-55)
CREATE TABLE IF NOT EXISTS apps_manuais (
    slug                    TEXT PRIMARY KEY
                            CHECK (
                                length(slug) BETWEEN 1 AND 32
                                AND slug NOT GLOB '*[^a-z0-9-]*'
                                AND substr(slug, 1, 1) != '-'
                                AND substr(slug, -1, 1) != '-'
                                AND slug NOT IN ('portal', 'api', 'auth', 'www', 'previas')
                                AND slug NOT LIKE 'pv%'
                            ),
    titulo                  TEXT NOT NULL CHECK (length(titulo) BETWEEN 1 AND 60),
    descricao               TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 240),
    upstream_url            TEXT NOT NULL
                            CHECK (
                                upstream_url LIKE 'unix://%'
                                OR (
                                    upstream_url LIKE 'http://127.0.0.1:%'
                                    AND CAST(substr(upstream_url, 18) AS INTEGER) BETWEEN 1024 AND 65535
                                    AND (
                                        upstream_url = 'http://127.0.0.1:' || CAST(substr(upstream_url, 18) AS INTEGER)
                                        OR upstream_url LIKE 'http://127.0.0.1:' || CAST(substr(upstream_url, 18) AS INTEGER) || '/%'
                                    )
                                )
                            ),
    strip_prefix            INTEGER NOT NULL DEFAULT 0 CHECK (strip_prefix IN (0, 1)),
    acesso_padrao           TEXT NOT NULL DEFAULT 'somente_admins'
                            CHECK (acesso_padrao IN ('todos_completos', 'somente_admins', 'lista_explicita')),
    segredo_hmac_enc        TEXT CHECK (segredo_hmac_enc IS NULL OR segredo_hmac_enc LIKE 'v2:%'),
    websocket_habilitado    INTEGER NOT NULL DEFAULT 0 CHECK (websocket_habilitado IN (0, 1)),
    ativo                   INTEGER NOT NULL DEFAULT 1 CHECK (ativo IN (0, 1)),
    atualizado_em           INTEGER NOT NULL
);

-- 8. Apps fixados por pessoa (APP-02 — apps_hospedados e apps_manuais)
CREATE TABLE IF NOT EXISTS apps_fixados_pessoa (
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    app_slug                TEXT NOT NULL
                            CHECK (
                                length(app_slug) BETWEEN 1 AND 32
                                AND app_slug NOT GLOB '*[^a-z0-9-]*'
                                AND substr(app_slug, 1, 1) != '-'
                                AND substr(app_slug, -1, 1) != '-'
                            ),
    ordem                   INTEGER NOT NULL CHECK (ordem >= 0),
    atualizado_em           INTEGER NOT NULL,
    PRIMARY KEY (pessoa, app_slug)
);
CREATE INDEX IF NOT EXISTS idx_apps_fixados_ordem ON apps_fixados_pessoa(pessoa, ordem);

CREATE TRIGGER IF NOT EXISTS trg_apps_fixados_slug_valido_ins
BEFORE INSERT ON apps_fixados_pessoa
WHEN NOT EXISTS (SELECT 1 FROM apps_hospedados WHERE slug = NEW.app_slug)
 AND NOT EXISTS (SELECT 1 FROM apps_manuais WHERE slug = NEW.app_slug)
BEGIN
    SELECT RAISE(ABORT, 'app.slug_inexistente');
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_fixados_slug_valido_upd
BEFORE UPDATE OF app_slug ON apps_fixados_pessoa
WHEN NOT EXISTS (SELECT 1 FROM apps_hospedados WHERE slug = NEW.app_slug)
 AND NOT EXISTS (SELECT 1 FROM apps_manuais WHERE slug = NEW.app_slug)
BEGIN
    SELECT RAISE(ABORT, 'app.slug_inexistente');
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_hospedados_limpa_fixados
AFTER DELETE ON apps_hospedados
BEGIN
    DELETE FROM apps_fixados_pessoa WHERE app_slug = OLD.slug;
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_manuais_limpa_fixados
AFTER DELETE ON apps_manuais
BEGIN
    DELETE FROM apps_fixados_pessoa WHERE app_slug = OLD.slug;
END;

-- 9. Bilhetes One-Time POST Exchange unificados (app, publicado, prévia isolada — CM-19 / C5-15.2)
CREATE TABLE IF NOT EXISTS bilhetes_app (
    bilhete_hash            TEXT PRIMARY KEY CHECK (length(bilhete_hash) = 64),
    tipo_alvo               TEXT NOT NULL CHECK (tipo_alvo IN ('app', 'publicado', 'previa_isolada')),
    alvo_slug               TEXT NOT NULL CHECK (length(alvo_slug) BETWEEN 1 AND 64),
    host_exato_destino      TEXT NOT NULL CHECK (length(host_exato_destino) BETWEEN 3 AND 253 AND host_exato_destino = lower(host_exato_destino)),
    caminho_relativo        TEXT NOT NULL DEFAULT '/'
                            CHECK (
                                substr(caminho_relativo, 1, 1) = '/'
                                AND substr(caminho_relativo, 1, 2) != '//'
                                AND instr(caminho_relativo, '\') = 0
                                AND instr(caminho_relativo, '..') = 0
                            ),
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    origem_tipo             TEXT NOT NULL CHECK (origem_tipo IN ('web', 'aparelho')),
    sessao_origem_ref       TEXT NOT NULL CHECK (length(sessao_origem_ref) >= 16),
    modo_embutido           INTEGER NOT NULL DEFAULT 0 CHECK (modo_embutido IN (0, 1)),
    origem_fragmento        INTEGER NOT NULL DEFAULT 0 CHECK (origem_fragmento IN (0, 1)),
    area_previa_id          TEXT REFERENCES areas(id) ON DELETE CASCADE,
    pasta_previa_rel        TEXT,
    versao_seguranca        INTEGER NOT NULL CHECK (versao_seguranca >= 1),
    epoca_aparelhos         INTEGER NOT NULL DEFAULT 1 CHECK (epoca_aparelhos >= 1),
    epoca_seguranca_global  INTEGER NOT NULL DEFAULT 1 CHECK (epoca_seguranca_global >= 1),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER,
    revogado_em             INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 60),
    CHECK (tipo_alvo = 'app' OR modo_embutido = 0),
    CHECK (origem_fragmento = 0 OR origem_tipo = 'aparelho'),
    CHECK (tipo_alvo != 'previa_isolada' OR (area_previa_id IS NOT NULL AND pasta_previa_rel IS NOT NULL)),
    CHECK (consumido_em IS NULL OR revogado_em IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_bilhetes_app_expira ON bilhetes_app(expira_em);
CREATE INDEX IF NOT EXISTS idx_bilhetes_app_origem ON bilhetes_app(pessoa, origem_tipo, sessao_origem_ref);

-- 10. Sessões nos hosts isolados (__Host-app_<slug>, __Host-pub_<slug>, __Host-previa_<id>)
CREATE TABLE IF NOT EXISTS apps_sessoes (
    sessao_hash             TEXT PRIMARY KEY CHECK (length(sessao_hash) = 64),
    tipo_alvo               TEXT NOT NULL CHECK (tipo_alvo IN ('app', 'publicado', 'previa_isolada')),
    alvo_slug               TEXT NOT NULL CHECK (length(alvo_slug) BETWEEN 1 AND 64),
    host_exato              TEXT NOT NULL CHECK (length(host_exato) BETWEEN 3 AND 253 AND host_exato = lower(host_exato)),
    pessoa                  TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    origem_tipo             TEXT NOT NULL CHECK (origem_tipo IN ('web', 'aparelho', 'senha_pub')),
    sessao_origem_ref       TEXT NOT NULL DEFAULT '',
    modo_embutido           INTEGER NOT NULL DEFAULT 0 CHECK (modo_embutido IN (0, 1)),
    area_previa_id          TEXT REFERENCES areas(id) ON DELETE CASCADE,
    pasta_previa_rel        TEXT,
    versao_seguranca        INTEGER NOT NULL DEFAULT 1 CHECK (versao_seguranca >= 1),
    epoca_aparelhos         INTEGER NOT NULL DEFAULT 1 CHECK (epoca_aparelhos >= 1),
    epoca_seguranca_global  INTEGER NOT NULL DEFAULT 1 CHECK (epoca_seguranca_global >= 1),
    versao_senha_pub        INTEGER CHECK (versao_senha_pub IS NULL OR versao_senha_pub >= 1),
    criado_em               INTEGER NOT NULL,
    ultimo_uso_em           INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    revogada_em             INTEGER,
    CHECK (tipo_alvo = 'app' OR modo_embutido = 0),
    CHECK (origem_tipo = 'senha_pub' OR (pessoa IS NOT NULL AND sessao_origem_ref != '')),
    CHECK (origem_tipo != 'senha_pub' OR (tipo_alvo = 'publicado' AND pessoa IS NULL AND versao_senha_pub IS NOT NULL)),
    CHECK (tipo_alvo != 'previa_isolada' OR (area_previa_id IS NOT NULL AND pasta_previa_rel IS NOT NULL AND expira_em <= criado_em + 43200)),
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 1209600)
);
CREATE INDEX IF NOT EXISTS idx_apps_sess_pessoa ON apps_sessoes(pessoa, tipo_alvo, alvo_slug, revogada_em);
CREATE INDEX IF NOT EXISTS idx_apps_sess_origem ON apps_sessoes(origem_tipo, sessao_origem_ref, revogada_em);
CREATE INDEX IF NOT EXISTS idx_apps_sess_expira ON apps_sessoes(expira_em);

-- 11. Rascunhos criados pela ponte POST /_nucleo/ponte/rascunho (TTL <= 10 min, uso único, <= 16 KiB UTF-8)
CREATE TABLE IF NOT EXISTS apps_rascunhos (
    id                      TEXT PRIMARY KEY CHECK (length(id) >= 32),
    app_slug                TEXT NOT NULL REFERENCES apps_hospedados(slug) ON DELETE CASCADE,
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    texto                   TEXT NOT NULL CHECK (length(CAST(texto AS BLOB)) BETWEEN 1 AND 16384),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER,
    conversa_destino_id     TEXT,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 600)
);
CREATE INDEX IF NOT EXISTS idx_apps_rasc_pessoa_app ON apps_rascunhos(pessoa, app_slug, criado_em);
CREATE INDEX IF NOT EXISTS idx_apps_rasc_expira     ON apps_rascunhos(expira_em);

-- 12. Vínculos de ferramentas MCP de app por conversa (<= 5 ativos não vencidos/conversa, TTL 12 h, APP-31)
CREATE TABLE IF NOT EXISTS apps_mcp_vinculos (
    sessao_id               TEXT NOT NULL CHECK (length(sessao_id) BETWEEN 1 AND 128),
    app_slug                TEXT NOT NULL REFERENCES apps_hospedados(slug) ON DELETE CASCADE,
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    token_sessao_hash       TEXT NOT NULL UNIQUE CHECK (length(token_sessao_hash) = 64),
    instrucoes_injetadas    INTEGER NOT NULL DEFAULT 0 CHECK (instrucoes_injetadas IN (0, 1)),
    criado_em               INTEGER NOT NULL,
    renovado_em             INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    revogado_em             INTEGER,
    PRIMARY KEY (sessao_id, app_slug),
    CHECK (expira_em > renovado_em AND expira_em <= renovado_em + 43200)
);
CREATE INDEX IF NOT EXISTS idx_apps_mcp_expira ON apps_mcp_vinculos(expira_em);

CREATE TRIGGER IF NOT EXISTS trg_apps_mcp_limite_5
BEFORE INSERT ON apps_mcp_vinculos
WHEN NEW.revogado_em IS NULL
 AND NOT EXISTS (
     SELECT 1 FROM apps_mcp_vinculos
      WHERE sessao_id = NEW.sessao_id AND app_slug = NEW.app_slug
 )
 AND (SELECT COUNT(*) FROM apps_mcp_vinculos
       WHERE sessao_id = NEW.sessao_id
         AND revogado_em IS NULL
         AND expira_em > NEW.renovado_em) >= 5
BEGIN
    SELECT RAISE(ABORT, 'app.limite_mcp_conversa');
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_mcp_limite_5_upd
BEFORE UPDATE OF revogado_em, sessao_id, expira_em, renovado_em ON apps_mcp_vinculos
WHEN NEW.revogado_em IS NULL
 AND (
     OLD.revogado_em IS NOT NULL
     OR NEW.sessao_id != OLD.sessao_id
     OR OLD.expira_em <= NEW.renovado_em
 )
 AND (SELECT COUNT(*) FROM apps_mcp_vinculos
       WHERE sessao_id = NEW.sessao_id
         AND revogado_em IS NULL
         AND expira_em > NEW.renovado_em
         AND NOT (sessao_id = OLD.sessao_id AND app_slug = OLD.app_slug)) >= 5
BEGIN
    SELECT RAISE(ABORT, 'app.limite_mcp_conversa');
END;

-- 13. Anti-replay e janela de taxa (60/h, retenção >= 3600 s) para avisos assinados de app (APP-36)
CREATE TABLE IF NOT EXISTS apps_avisos_nonces (
    app_slug                TEXT NOT NULL REFERENCES apps_hospedados(slug) ON DELETE CASCADE,
    nonce_hash              TEXT NOT NULL CHECK (length(nonce_hash) = 64),
    assunto_id              TEXT,
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    PRIMARY KEY (app_slug, nonce_hash),
    CHECK (expira_em >= criado_em + 3600)
);
CREATE INDEX IF NOT EXISTS idx_apps_av_nonces_taxa   ON apps_avisos_nonces(app_slug, criado_em);
CREATE INDEX IF NOT EXISTS idx_apps_av_nonces_expira ON apps_avisos_nonces(expira_em);

-- 14. Catálogo de Publicados (modos foto, aovivo, docker e porta — PUB-01..19, EP11-03)
CREATE TABLE IF NOT EXISTS publicados (
    slug                        TEXT PRIMARY KEY
                                CHECK (
                                    length(slug) BETWEEN 1 AND 41
                                    AND slug NOT GLOB '*[^a-z0-9-]*'
                                    AND substr(slug, 1, 1) != '-'
                                    AND substr(slug, -1, 1) != '-'
                                    AND slug NOT IN ('portal', 'api', 'auth', 'www', 'previas')
                                    AND slug NOT LIKE 'pv%'
                                ),
    titulo                      TEXT NOT NULL CHECK (length(titulo) BETWEEN 1 AND 80),
    descricao                   TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 300),
    modo                        TEXT NOT NULL CHECK (modo IN ('foto', 'aovivo', 'docker', 'porta')),
    area_id                     TEXT NOT NULL REFERENCES areas(id) ON DELETE RESTRICT,
    origem_rel                  TEXT NOT NULL
                                CHECK (
                                    origem_rel != ''
                                    AND origem_rel != '.'
                                    AND substr(origem_rel, 1, 1) != '/'
                                    AND substr(origem_rel, 1, 2) != './'
                                    AND substr(origem_rel, 1, 3) != '../'
                                    AND instr(origem_rel, '..') = 0
                                    AND instr(origem_rel, '/./') = 0
                                    AND substr(origem_rel, -2) != '/.'
                                    AND instr(origem_rel, '\') = 0
                                ),
    arquivos_permitidos_json    TEXT NOT NULL DEFAULT '[]',
    itens_qtd                   INTEGER NOT NULL DEFAULT 1 CHECK (itens_qtd >= 0),
    tamanho_total_bytes         INTEGER NOT NULL DEFAULT 0 CHECK (tamanho_total_bytes >= 0),
    visibilidade                TEXT NOT NULL DEFAULT 'time'
                                CHECK (visibilidade IN ('time', 'senha', 'publico')),
    senha_hash                  TEXT CHECK (senha_hash IS NULL OR senha_hash LIKE '$argon2id$v=19$%'),
    versao_senha                INTEGER NOT NULL DEFAULT 1 CHECK (versao_senha >= 1),
    dominio_proprio             TEXT UNIQUE
                                CHECK (dominio_proprio IS NULL OR (length(dominio_proprio) BETWEEN 4 AND 253 AND dominio_proprio = lower(dominio_proprio) AND instr(dominio_proprio, '/') = 0 AND instr(dominio_proprio, ':') = 0)),
    dominio_tls_estado          TEXT NOT NULL DEFAULT 'nenhum'
                                CHECK (dominio_tls_estado IN ('nenhum', 'pendente_dns', 'ativo', 'erro')),
    porta_local                 INTEGER UNIQUE CHECK (porta_local IS NULL OR porta_local BETWEEN 1024 AND 65535),
    container_nome              TEXT,
    memoria_max_mb              INTEGER NOT NULL DEFAULT 512 CHECK (memoria_max_mb BETWEEN 64 AND 4096),
    cpu_quota_pct               INTEGER NOT NULL DEFAULT 100 CHECK (cpu_quota_pct BETWEEN 10 AND 400),
    hibernar_inativo            INTEGER NOT NULL DEFAULT 1 CHECK (hibernar_inativo IN (0, 1)),
    permitir_indexacao          INTEGER NOT NULL DEFAULT 0 CHECK (permitir_indexacao IN (0, 1)),
    permitir_embed_midia        INTEGER NOT NULL DEFAULT 0 CHECK (permitir_embed_midia IN (0, 1)),
    estado                      TEXT NOT NULL DEFAULT 'ativo'
                                CHECK (estado IN ('ativo', 'desligado', 'hibernado', 'erro_manifesto', 'orfao')),
    origem_sha256               TEXT NOT NULL DEFAULT '',
    origem_alterada             INTEGER NOT NULL DEFAULT 0 CHECK (origem_alterada IN (0, 1)),
    config_hash_sha256          TEXT NOT NULL CHECK (length(config_hash_sha256) = 64),
    aprovacao_hash_sha256       TEXT CHECK (aprovacao_hash_sha256 IS NULL OR length(aprovacao_hash_sha256) = 64),
    liberado_por                TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    liberado_em                 INTEGER,
    criado_por                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    ultimo_acesso_em            INTEGER,
    acessos_total               INTEGER NOT NULL DEFAULT 0 CHECK (acessos_total >= 0),
    erro_sanitizado             TEXT NOT NULL DEFAULT '',
    criado_em                   INTEGER NOT NULL,
    atualizado_em               INTEGER NOT NULL,
    etag                        TEXT NOT NULL DEFAULT '',
    CHECK (modo != 'foto' OR (itens_qtd <= 200 AND tamanho_total_bytes <= 52428800)),
    CHECK (modo != 'aovivo' OR (instr(origem_rel, '/') > 0 AND origem_rel NOT LIKE './%' AND origem_rel NOT LIKE '../%')),
    CHECK (modo != 'docker' OR (porta_local IS NOT NULL AND container_nome IS NOT NULL AND container_nome != '')),
    CHECK (modo != 'porta' OR (porta_local IS NOT NULL AND container_nome IS NULL)),
    CHECK (visibilidade != 'senha' OR senha_hash IS NOT NULL),
    CHECK (permitir_embed_midia = 0 OR visibilidade = 'publico'),
    CHECK (permitir_indexacao = 0 OR visibilidade = 'publico'),
    CHECK (dominio_proprio IS NOT NULL OR dominio_tls_estado = 'nenhum'),
    CHECK (aprovacao_hash_sha256 IS NULL OR aprovacao_hash_sha256 = config_hash_sha256),
    CHECK ((aprovacao_hash_sha256 IS NULL) = (liberado_por IS NULL) AND (aprovacao_hash_sha256 IS NULL) = (liberado_em IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_publicados_area_estado ON publicados(area_id, estado);
CREATE INDEX IF NOT EXISTS idx_publicados_hibernar    ON publicados(modo, estado, hibernar_inativo, ultimo_acesso_em);

CREATE TRIGGER IF NOT EXISTS trg_publicados_dominio_nao_interno_ins
BEFORE INSERT ON publicados
WHEN NEW.dominio_proprio IS NOT NULL
 AND EXISTS (
     SELECT 1 FROM hospedagem_config h
      WHERE NEW.dominio_proprio = h.dominio_portal
         OR NEW.dominio_proprio LIKE '%.' || h.dominio_portal
         OR h.dominio_portal LIKE '%.' || NEW.dominio_proprio
         OR (h.dominio_apps != '' AND (
             NEW.dominio_proprio = h.dominio_apps
             OR NEW.dominio_proprio LIKE '%.' || h.dominio_apps
             OR h.dominio_apps LIKE '%.' || NEW.dominio_proprio
         ))
         OR (h.dominio_publicados != '' AND (
             NEW.dominio_proprio = h.dominio_publicados
             OR NEW.dominio_proprio LIKE '%.' || h.dominio_publicados
             OR h.dominio_publicados LIKE '%.' || NEW.dominio_proprio
         ))
 )
BEGIN
    SELECT RAISE(ABORT, 'publicado.dominio_reservado');
END;

CREATE TRIGGER IF NOT EXISTS trg_publicados_dominio_nao_interno_upd
BEFORE UPDATE OF dominio_proprio ON publicados
WHEN NEW.dominio_proprio IS NOT NULL
 AND EXISTS (
     SELECT 1 FROM hospedagem_config h
      WHERE NEW.dominio_proprio = h.dominio_portal
         OR NEW.dominio_proprio LIKE '%.' || h.dominio_portal
         OR h.dominio_portal LIKE '%.' || NEW.dominio_proprio
         OR (h.dominio_apps != '' AND (
             NEW.dominio_proprio = h.dominio_apps
             OR NEW.dominio_proprio LIKE '%.' || h.dominio_apps
             OR h.dominio_apps LIKE '%.' || NEW.dominio_proprio
         ))
         OR (h.dominio_publicados != '' AND (
             NEW.dominio_proprio = h.dominio_publicados
             OR NEW.dominio_proprio LIKE '%.' || h.dominio_publicados
             OR h.dominio_publicados LIKE '%.' || NEW.dominio_proprio
         ))
 )
BEGIN
    SELECT RAISE(ABORT, 'publicado.dominio_reservado');
END;

CREATE TRIGGER IF NOT EXISTS trg_hospedagem_config_sem_colisao_pub_ins
BEFORE INSERT ON hospedagem_config
WHEN EXISTS (
    SELECT 1 FROM publicados p
     WHERE p.dominio_proprio IS NOT NULL
       AND (
           p.dominio_proprio = NEW.dominio_portal
           OR p.dominio_proprio LIKE '%.' || NEW.dominio_portal
           OR NEW.dominio_portal LIKE '%.' || p.dominio_proprio
           OR (NEW.dominio_apps != '' AND (
               p.dominio_proprio = NEW.dominio_apps
               OR p.dominio_proprio LIKE '%.' || NEW.dominio_apps
               OR NEW.dominio_apps LIKE '%.' || p.dominio_proprio
           ))
           OR (NEW.dominio_publicados != '' AND (
               p.dominio_proprio = NEW.dominio_publicados
               OR p.dominio_proprio LIKE '%.' || NEW.dominio_publicados
               OR NEW.dominio_publicados LIKE '%.' || p.dominio_proprio
           ))
       )
)
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_dominio_publicado');
END;

CREATE TRIGGER IF NOT EXISTS trg_hospedagem_config_sem_colisao_pub_upd
BEFORE UPDATE OF dominio_portal, dominio_apps, dominio_publicados ON hospedagem_config
WHEN EXISTS (
    SELECT 1 FROM publicados p
     WHERE p.dominio_proprio IS NOT NULL
       AND (
           p.dominio_proprio = NEW.dominio_portal
           OR p.dominio_proprio LIKE '%.' || NEW.dominio_portal
           OR NEW.dominio_portal LIKE '%.' || p.dominio_proprio
           OR (NEW.dominio_apps != '' AND (
               p.dominio_proprio = NEW.dominio_apps
               OR p.dominio_proprio LIKE '%.' || NEW.dominio_apps
               OR NEW.dominio_apps LIKE '%.' || p.dominio_proprio
           ))
           OR (NEW.dominio_publicados != '' AND (
               p.dominio_proprio = NEW.dominio_publicados
               OR p.dominio_proprio LIKE '%.' || NEW.dominio_publicados
               OR NEW.dominio_publicados LIKE '%.' || p.dominio_proprio
           ))
       )
)
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_dominio_publicado');
END;

CREATE TRIGGER IF NOT EXISTS trg_publicados_invalida_aprovacao
AFTER UPDATE OF modo, origem_rel, arquivos_permitidos_json, visibilidade, versao_senha,
                dominio_proprio, porta_local, permitir_indexacao, permitir_embed_midia,
                config_hash_sha256 ON publicados
WHEN NEW.aprovacao_hash_sha256 IS NOT NULL
 AND (
     NEW.modo != OLD.modo
     OR NEW.origem_rel != OLD.origem_rel
     OR NEW.arquivos_permitidos_json != OLD.arquivos_permitidos_json
     OR NEW.visibilidade != OLD.visibilidade
     OR NEW.versao_senha != OLD.versao_senha
     OR COALESCE(NEW.dominio_proprio, '') != COALESCE(OLD.dominio_proprio, '')
     OR COALESCE(NEW.porta_local, -1) != COALESCE(OLD.porta_local, -1)
     OR NEW.permitir_indexacao != OLD.permitir_indexacao
     OR NEW.permitir_embed_midia != OLD.permitir_embed_midia
     OR NEW.config_hash_sha256 != OLD.config_hash_sha256
 )
 AND (
     NEW.aprovacao_hash_sha256 = OLD.aprovacao_hash_sha256
     OR NEW.aprovacao_hash_sha256 != NEW.config_hash_sha256
 )
BEGIN
    UPDATE publicados
       SET aprovacao_hash_sha256 = NULL,
           liberado_por = NULL,
           liberado_em = NULL
     WHERE slug = NEW.slug;
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_sem_colisao_publicados
BEFORE INSERT ON apps_hospedados
WHEN EXISTS (SELECT 1 FROM publicados WHERE slug = NEW.slug)
  OR EXISTS (SELECT 1 FROM apps_manuais WHERE slug = NEW.slug)
  OR (NEW.porta_local IS NOT NULL AND (
      EXISTS (SELECT 1 FROM publicados WHERE porta_local = NEW.porta_local)
      OR EXISTS (
          SELECT 1 FROM apps_manuais
           WHERE upstream_url = 'http://127.0.0.1:' || NEW.porta_local
              OR upstream_url LIKE 'http://127.0.0.1:' || NEW.porta_local || '/%'
      )
  ))
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_slug_ou_porta');
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_sem_colisao_publicados_upd
BEFORE UPDATE OF slug, porta_local ON apps_hospedados
WHEN EXISTS (SELECT 1 FROM publicados WHERE slug = NEW.slug)
  OR EXISTS (SELECT 1 FROM apps_manuais WHERE slug = NEW.slug)
  OR (NEW.porta_local IS NOT NULL AND (
      EXISTS (SELECT 1 FROM publicados WHERE porta_local = NEW.porta_local)
      OR EXISTS (
          SELECT 1 FROM apps_manuais
           WHERE upstream_url = 'http://127.0.0.1:' || NEW.porta_local
              OR upstream_url LIKE 'http://127.0.0.1:' || NEW.porta_local || '/%'
      )
  ))
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_slug_ou_porta');
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_manuais_sem_colisao_ins
BEFORE INSERT ON apps_manuais
WHEN EXISTS (SELECT 1 FROM apps_hospedados WHERE slug = NEW.slug)
  OR EXISTS (SELECT 1 FROM publicados WHERE slug = NEW.slug)
  OR (NEW.upstream_url LIKE 'http://127.0.0.1:%' AND (
      EXISTS (SELECT 1 FROM apps_hospedados WHERE porta_local = CAST(substr(NEW.upstream_url, 18) AS INTEGER))
      OR EXISTS (SELECT 1 FROM publicados WHERE porta_local = CAST(substr(NEW.upstream_url, 18) AS INTEGER))
      OR EXISTS (
          SELECT 1 FROM apps_manuais m
           WHERE m.slug != NEW.slug
             AND m.upstream_url LIKE 'http://127.0.0.1:%'
             AND CAST(substr(m.upstream_url, 18) AS INTEGER) = CAST(substr(NEW.upstream_url, 18) AS INTEGER)
      )
  ))
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_slug_ou_porta');
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_manuais_sem_colisao_upd
BEFORE UPDATE OF slug, upstream_url ON apps_manuais
WHEN EXISTS (SELECT 1 FROM apps_hospedados WHERE slug = NEW.slug)
  OR EXISTS (SELECT 1 FROM publicados WHERE slug = NEW.slug)
  OR (NEW.upstream_url LIKE 'http://127.0.0.1:%' AND (
      EXISTS (SELECT 1 FROM apps_hospedados WHERE porta_local = CAST(substr(NEW.upstream_url, 18) AS INTEGER))
      OR EXISTS (SELECT 1 FROM publicados WHERE porta_local = CAST(substr(NEW.upstream_url, 18) AS INTEGER))
      OR EXISTS (
          SELECT 1 FROM apps_manuais m
           WHERE m.slug != OLD.slug
             AND m.upstream_url LIKE 'http://127.0.0.1:%'
             AND CAST(substr(m.upstream_url, 18) AS INTEGER) = CAST(substr(NEW.upstream_url, 18) AS INTEGER)
      )
  ))
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_slug_ou_porta');
END;

CREATE TRIGGER IF NOT EXISTS trg_publicados_sem_colisao_apps
BEFORE INSERT ON publicados
WHEN EXISTS (SELECT 1 FROM apps_hospedados WHERE slug = NEW.slug)
  OR EXISTS (SELECT 1 FROM apps_manuais WHERE slug = NEW.slug)
  OR (NEW.porta_local IS NOT NULL AND (
      EXISTS (SELECT 1 FROM apps_hospedados WHERE porta_local = NEW.porta_local)
      OR EXISTS (
          SELECT 1 FROM apps_manuais
           WHERE upstream_url = 'http://127.0.0.1:' || NEW.porta_local
              OR upstream_url LIKE 'http://127.0.0.1:' || NEW.porta_local || '/%'
      )
  ))
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_slug_ou_porta');
END;

CREATE TRIGGER IF NOT EXISTS trg_publicados_sem_colisao_apps_upd
BEFORE UPDATE OF slug, porta_local ON publicados
WHEN EXISTS (SELECT 1 FROM apps_hospedados WHERE slug = NEW.slug)
  OR EXISTS (SELECT 1 FROM apps_manuais WHERE slug = NEW.slug)
  OR (NEW.porta_local IS NOT NULL AND (
      EXISTS (SELECT 1 FROM apps_hospedados WHERE porta_local = NEW.porta_local)
      OR EXISTS (
          SELECT 1 FROM apps_manuais
           WHERE upstream_url = 'http://127.0.0.1:' || NEW.porta_local
              OR upstream_url LIKE 'http://127.0.0.1:' || NEW.porta_local || '/%'
      )
  ))
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_slug_ou_porta');
END;

-- 15. Contador de força bruta de senha em janela deslizante (10 erros / 900 s, C4-29.2 / #1215)
CREATE TABLE IF NOT EXISTS publicados_tentativas_senha (
    pub_slug                TEXT NOT NULL REFERENCES publicados(slug) ON DELETE CASCADE,
    ip_prefixo              TEXT NOT NULL CHECK (length(ip_prefixo) BETWEEN 3 AND 64),
    falhas_em_json          TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(falhas_em_json)),
    janela_inicio_em        INTEGER NOT NULL,
    falhas                  INTEGER NOT NULL DEFAULT 0 CHECK (falhas BETWEEN 0 AND 10),
    bloqueado_ate           INTEGER,
    atualizado_em           INTEGER NOT NULL,
    PRIMARY KEY (pub_slug, ip_prefixo)
);
CREATE INDEX IF NOT EXISTS idx_pub_tent_bloqueio ON publicados_tentativas_senha(bloqueado_ate);

-- 16. Cartões embutidos de confirmação em 2 passos (CAS idempotente e anti-replay, C4-25 / APP-34)
CREATE TABLE IF NOT EXISTS apps_cartoes_confirmacao (
    cartao_id               TEXT PRIMARY KEY CHECK (length(cartao_id) BETWEEN 1 AND 128),
    app_slug                TEXT NOT NULL REFERENCES apps_hospedados(slug) ON DELETE CASCADE,
    titular_pessoa          TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    conversa_id             TEXT NOT NULL CHECK (length(conversa_id) BETWEEN 1 AND 128),
    acao_resumo             TEXT NOT NULL CHECK (length(acao_resumo) BETWEEN 1 AND 140),
    estado                  TEXT NOT NULL DEFAULT 'pendente'
                            CHECK (estado IN ('pendente', 'confirmado', 'recusado', 'expirado')),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    decidido_em             INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 900),
    CHECK ((estado IN ('confirmado', 'recusado')) = (decidido_em IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_apps_cartoes_titular ON apps_cartoes_confirmacao(titular_pessoa, app_slug, estado);
CREATE INDEX IF NOT EXISTS idx_apps_cartoes_expira  ON apps_cartoes_confirmacao(expira_em);

-- 17. Provas criptográficas da última mensagem humana consumidas (CAS único anti-replay 409, C4-24 / APP-32..33)
CREATE TABLE IF NOT EXISTS apps_mcp_provas_humanas (
    prova_hash              TEXT PRIMARY KEY CHECK (length(prova_hash) = 64),
    conversa_id             TEXT NOT NULL CHECK (length(conversa_id) BETWEEN 1 AND 128),
    app_slug                TEXT NOT NULL REFERENCES apps_hospedados(slug) ON DELETE CASCADE,
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    ferramenta              TEXT NOT NULL CHECK (length(ferramenta) BETWEEN 1 AND 64),
    mensagem_humana_id      TEXT NOT NULL CHECK (length(mensagem_humana_id) BETWEEN 1 AND 128),
    evento_seq_global       TEXT NOT NULL CHECK (evento_seq_global LIKE 'g1:%'),
    emitido_em              INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER NOT NULL,
    retencao_ate            INTEGER NOT NULL,
    CHECK (expira_em > emitido_em AND expira_em <= emitido_em + 60),
    CHECK (retencao_ate >= expira_em + 60)
);
CREATE INDEX IF NOT EXISTS idx_apps_mcp_provas_ret ON apps_mcp_provas_humanas(retencao_ate);

-- 18. Outbox transacional canônico (CM-2.4, idêntico à migração 049-banco-unico.sql)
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

/// Esquema SQLite idempotente `2x` de `eventos.db` para auditoria append-only (`registro`) e
/// linha do tempo (`eventos_consumo` / `eventos_consumo_meta`) do Caderno 4 (`C4-36.2`).
pub const DDL_EVENTOS_C4: &str = r#"
CREATE TABLE IF NOT EXISTS registro (
    id      INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    email   TEXT NOT NULL,
    via     TEXT NOT NULL,
    acao    TEXT NOT NULL,
    alvo    TEXT DEFAULT '' NOT NULL,
    detalhe TEXT DEFAULT '' NOT NULL,
    em      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS registro_em         ON registro (em);
CREATE INDEX IF NOT EXISTS idx_registro_acao_em ON registro (acao, em);

CREATE TABLE IF NOT EXISTS eventos_consumo (
    seq_global          INTEGER PRIMARY KEY,
    evento_id           INTEGER UNIQUE,
    sessao_id           TEXT NOT NULL DEFAULT '',
    no_id               TEXT NOT NULL DEFAULT '',
    area_id             TEXT NOT NULL DEFAULT '',
    pessoa              TEXT NOT NULL DEFAULT '',
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 128),
    hora                TEXT NOT NULL DEFAULT '',
    envelope_json       TEXT NOT NULL,
    tamanho_bytes       INTEGER NOT NULL DEFAULT 0 CHECK (tamanho_bytes >= 0),
    criado_em           INTEGER NOT NULL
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
"#;

// ── Abertura, aplicação idempotente de esquema e transações `BEGIN IMMEDIATE` ───────────────

/// Abre um `SqlitePool` configurado conforme `C4-36` (`WAL`, `busy_timeout = 15 s`,
/// `PRAGMA foreign_keys = ON`, `PRAGMA recursive_triggers = ON`), fechando qualquer conexão
/// liberada ainda dentro de transação.
pub async fn abrir_pool_sqlite_c4(caminho: &Path, max_conexoes: u32) -> Result<SqlitePool, ErroC4> {
    let opcoes = SqliteConnectOptions::new()
        .filename(caminho)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(15))
        .foreign_keys(true)
        .pragma("recursive_triggers", "ON");

    SqlitePoolOptions::new()
        .max_connections(max_conexoes.max(1))
        .after_release(|conn, _meta| {
            Box::pin(async move { Ok(!sqlx::Connection::is_in_transaction(conn)) })
        })
        .connect_with(opcoes)
        .await
        .map_err(mapear_erro_sqlx)
}

/// Guarda RAII sobre `PoolConnection<Sqlite>` que marca `close_on_drop()` caso o future seja
/// cancelado/dropado antes do `commit`/`rollback` limpo (inclusive na janela entre
/// `worker.begin()` e `lock_handle()` de `sqlx-sqlite::begin_with`), impedindo vazamento de
/// transação aberta para o pool ou travamento de outras conexões.
struct GuardaConexaoImediata {
    conn: sqlx::pool::PoolConnection<sqlx::Sqlite>,
    desarmada: bool,
}

impl GuardaConexaoImediata {
    fn nova(conn: sqlx::pool::PoolConnection<sqlx::Sqlite>) -> Self {
        Self {
            conn,
            desarmada: false,
        }
    }

    fn desarmar_se_limpa(&mut self) {
        if !sqlx::Connection::is_in_transaction(&*self.conn) {
            self.desarmada = true;
        }
    }
}

impl Drop for GuardaConexaoImediata {
    fn drop(&mut self) {
        if !self.desarmada || sqlx::Connection::is_in_transaction(&*self.conn) {
            self.conn.close_on_drop();
        }
    }
}

/// Recusa o DDL embutido em banco oficial (`PRAGMA user_version != 0` ou tabela sentinela do
/// caminho oficial presente, ver `nucleo_fundacao::esquema::motivo_banco_oficial`): o esquema oficial vem só
/// das migrações versionadas da fundação (`nucleo_fundacao::esquema`). O DDL embutido serve
/// apenas ao caminho de teste isolado (banco vazio).
async fn recusar_ddl_embutido_em_banco_oficial(
    pool: &SqlitePool,
    contexto: &str,
) -> Result<(), ErroC4> {
    let motivo = nucleo_fundacao::esquema::motivo_banco_oficial(pool)
        .await
        .map_err(|e| {
            ErroC4::conflito("esquema.versao_ilegivel", e.to_string()).com_regra("C4-36")
        })?;
    if let Some(motivo) = motivo {
        return Err(ErroC4::conflito(
            "esquema.oficial_sem_ddl_embutido",
            format!(
                "{contexto}: banco do esquema oficial ({motivo}); DDL embutido só vale para teste isolado."
            ),
        )
        .com_regra("C4-36"));
    }
    Ok(())
}

/// Aplica de forma idempotente (`2x`) o esquema canônico `DDL_NUCLEO_C4` em `nucleo.db`,
/// garantindo `PRAGMA foreign_keys = ON` e `PRAGMA recursive_triggers = ON` (`C4-36`).
pub async fn aplicar_esquema_nucleo_c4(pool: &SqlitePool) -> Result<(), ErroC4> {
    recusar_ddl_embutido_em_banco_oficial(pool, "aplicar_esquema_nucleo_c4").await?;
    aplicar_ddl_com_pragmas(pool, DDL_NUCLEO_C4).await
}

/// Aplica de forma idempotente (`2x`) o esquema canônico `DDL_EVENTOS_C4` em `eventos.db`,
/// garantindo `PRAGMA foreign_keys = ON` e `PRAGMA recursive_triggers = ON` (`C4-36.2`).
pub async fn aplicar_esquema_eventos_c4(pool: &SqlitePool) -> Result<(), ErroC4> {
    recusar_ddl_embutido_em_banco_oficial(pool, "aplicar_esquema_eventos_c4").await?;
    aplicar_ddl_com_pragmas(pool, DDL_EVENTOS_C4).await
}

async fn aplicar_ddl_com_pragmas(pool: &SqlitePool, ddl: &str) -> Result<(), ErroC4> {
    let mut guarda = GuardaConexaoImediata::nova(pool.acquire().await.map_err(mapear_erro_sqlx)?);
    sqlx::Executor::execute(
        &mut *guarda.conn,
        sqlx::raw_sql("PRAGMA foreign_keys = ON;"),
    )
    .await
    .map_err(mapear_erro_sqlx)?;
    sqlx::Executor::execute(
        &mut *guarda.conn,
        sqlx::raw_sql("PRAGMA recursive_triggers = ON;"),
    )
    .await
    .map_err(mapear_erro_sqlx)?;

    let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut *guarda.conn)
        .await
        .map_err(mapear_erro_sqlx)?;
    if fk != 1 {
        return Err(ErroC4::erro_interno(
            ERRO_REPOSITORIO_SQLITE,
            "PRAGMA foreign_keys não pôde ser habilitado.",
        )
        .com_regra("C4-36"));
    }

    let mut tx = sqlx::Connection::begin_with(&mut *guarda.conn, "BEGIN IMMEDIATE")
        .await
        .map_err(mapear_erro_sqlx)?;
    match sqlx::Executor::execute(&mut *tx, sqlx::raw_sql(ddl)).await {
        Ok(_) => {
            tx.commit().await.map_err(mapear_erro_sqlx)?;
            guarda.desarmar_se_limpa();
            Ok(())
        }
        Err(e) => {
            if tx.rollback().await.is_ok() {
                guarda.desarmar_se_limpa();
            }
            Err(mapear_erro_sqlx(e))
        }
    }
}

/// Valida `PRAGMA integrity_check == "ok"` e `PRAGMA foreign_key_check` sem violações (`C4-36`).
pub async fn verificar_integridade_sqlite(pool: &SqlitePool) -> Result<(), ErroC4> {
    let mut conn = pool.acquire().await.map_err(mapear_erro_sqlx)?;
    let ic: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;
    if ic != "ok" {
        return Err(ErroC4::erro_interno(
            ERRO_REPOSITORIO_SQLITE,
            format!("PRAGMA integrity_check falhou: {ic}."),
        )
        .com_regra("C4-36"));
    }

    struct ViolacaoFk {
        table: String,
    }
    impl_from_row_sqlite!(ViolacaoFk { table });
    let violacoes: Vec<ViolacaoFk> = sqlx::query_as("PRAGMA foreign_key_check")
        .fetch_all(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;
    if let Some(primeira) = violacoes.first() {
        return Err(ErroC4::erro_interno(
            ERRO_REPOSITORIO_SQLITE,
            format!(
                "PRAGMA foreign_key_check encontrou {} violação(ões), primeira em \"{}\".",
                violacoes.len(),
                primeira.table
            ),
        )
        .com_regra("C4-36"));
    }
    Ok(())
}

type FutTxErro<'c, T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'c>>;
type FutTx<'c, T> = FutTxErro<'c, T, ErroC4>;
/// `email, nome, papel, usuario_so, uid_so` de `auth_contas` para a identidade do app.
type LinhaContaIdentidade = (String, String, String, Option<String>, Option<i64>);

fn em_transacao_imediata_erro<'a, T, E, F, M>(
    pool: &'a SqlitePool,
    map_sqlx: M,
    operacao: F,
) -> Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'a>>
where
    T: Send + 'a,
    E: Send + 'a,
    F: for<'c> FnOnce(&'c mut SqliteConnection) -> FutTxErro<'c, T, E> + Send + 'a,
    M: Fn(sqlx::Error) -> E + Send + Sync + 'a,
{
    Box::pin(async move {
        let mut guarda = GuardaConexaoImediata::nova(pool.acquire().await.map_err(&map_sqlx)?);
        sqlx::Executor::execute(
            &mut *guarda.conn,
            sqlx::raw_sql("PRAGMA foreign_keys = ON;"),
        )
        .await
        .map_err(&map_sqlx)?;
        sqlx::Executor::execute(
            &mut *guarda.conn,
            sqlx::raw_sql("PRAGMA recursive_triggers = ON;"),
        )
        .await
        .map_err(&map_sqlx)?;

        let mut tx = sqlx::Connection::begin_with(&mut *guarda.conn, "BEGIN IMMEDIATE")
            .await
            .map_err(&map_sqlx)?;
        match operacao(&mut tx).await {
            Ok(valor) => {
                tx.commit().await.map_err(&map_sqlx)?;
                guarda.desarmar_se_limpa();
                Ok(valor)
            }
            Err(erro) => {
                if tx.rollback().await.is_ok() {
                    guarda.desarmar_se_limpa();
                }
                Err(erro)
            }
        }
    })
}

fn em_transacao_imediata<'a, T, F>(
    pool: &'a SqlitePool,
    operacao: F,
) -> Pin<Box<dyn Future<Output = Result<T, ErroC4>> + Send + 'a>>
where
    T: Send + 'a,
    F: for<'c> FnOnce(&'c mut SqliteConnection) -> FutTx<'c, T> + Send + 'a,
{
    em_transacao_imediata_erro(pool, mapear_erro_sqlx, operacao)
}

fn mapear_erro_sqlx(err: sqlx::Error) -> ErroC4 {
    if let sqlx::Error::Database(ref db_err) = err {
        let msg = db_err.message();
        if msg.contains("hospedagem.colisao_slug_ou_porta") {
            return ErroC4::conflito(
                ERRO_HOSPEDAGEM_COLISAO_SLUG_OU_PORTA,
                "Slug ou porta loopback já está em uso por outro app ou publicado.",
            )
            .com_regra("C4-36");
        }
        if msg.contains("hospedagem.colisao_dominio_publicado") {
            return ErroC4::conflito(
                ERRO_HOSPEDAGEM_COLISAO_DOMINIO_PUBLICADO,
                "Domínio interno colide com domínio próprio de publicado existente.",
            )
            .com_regra("C4-02.4");
        }
        if msg.contains("publicado.dominio_reservado") {
            return ErroC4::entrada_invalida(
                ERRO_PUBLICADO_DOMINIO_RESERVADO,
                "Domínio próprio colide com domínio interno do núcleo.",
            )
            .com_regra("C4-31.1");
        }
        if msg.contains("app.limite_atalhos") {
            return ErroC4::entidade_improcesavel(
                ERRO_APP_LIMITE_ATALHOS,
                "Limite de 100 atalhos por instalação atingido.",
            )
            .com_regra("C4-19.1");
        }
        if msg.contains("app.limite_mcp_conversa") {
            return ErroC4::entidade_improcesavel(
                ERRO_APP_LIMITE_MCP_CONVERSA,
                "Conversa atingiu o limite de 5 apps MCP vinculados simultaneamente.",
            )
            .com_regra("C4-23.2");
        }
        if msg.contains("app.papel_custom_bloqueado") {
            return ErroC4::proibido(
                ERRO_APP_ACESSO_NEGADO,
                "Papel customizado proibido para conta sem_acesso ou so_apps sem concessão.",
            )
            .com_regra("C4-12.1");
        }
        if msg.contains("app.slug_inexistente") {
            return ErroC4::entrada_invalida(
                ERRO_APP_FIXADOS_NAO_AUTORIZADO,
                "Slug de app inexistente em apps_hospedados e apps_manuais.",
            )
            .com_regra("C4-19.4");
        }
        if msg.contains("UNIQUE constraint failed: publicados.slug") {
            return ErroC4::conflito(
                ERRO_PUBLICADO_COLISAO_SLUG,
                "Slug já está em uso por outro publicado.",
            )
            .com_regra("C4-27.1");
        }
        if msg.contains("UNIQUE constraint failed: publicados.dominio_proprio") {
            return ErroC4::conflito(
                ERRO_PUBLICADO_DOMINIO_EM_USO,
                "Domínio próprio já atribuído a outro publicado.",
            )
            .com_regra("C4-31.1");
        }
        if msg.contains("UNIQUE constraint failed: publicados.porta_local") {
            return ErroC4::conflito(
                ERRO_PUBLICADO_COLISAO_PORTA,
                "Porta loopback já em uso por outro publicado.",
            )
            .com_regra("C4-28.1");
        }
        if msg.contains("UNIQUE constraint failed: apps_hospedados.porta_local") {
            return ErroC4::conflito(
                ERRO_HOSPEDAGEM_COLISAO_SLUG_OU_PORTA,
                "Porta loopback já em uso por outro app hospedado.",
            )
            .com_regra("C4-09.3");
        }
    }
    ErroC4::erro_interno(
        ERRO_REPOSITORIO_SQLITE,
        "Falha ao executar operação SQLite no repositório do Caderno 4.",
    )
    .com_regra("C4-36")
}

// ── Modelos tipados `FromRow` e entradas do repositório ─────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct HospedagemConfigLinha {
    pub id: i64,
    pub dominio_portal: String,
    pub dominio_apps: String,
    pub dominio_publicados: String,
    pub modo_dev_loopback: i64,
    pub bilhete_ttl_s: i64,
    pub previa_isolada_habilitada: i64,
    pub previa_estado_habilitado: i64,
    pub previa_segredo_enc: Option<String>,
    pub etag: String,
    pub atualizado_em: i64,
    /// Opção explícita `mesmo_site_aceito` (migração 105): 1 aceita portal, apps e
    /// publicados irmãos no mesmo eTLD+1.
    pub mesmo_site_aceito: i64,
    /// Host da hospedagem por caminho (migração 106); `None` é o modo subdomínio.
    pub host_hospedagem: Option<String>,
}
impl_from_row_sqlite!(HospedagemConfigLinha {
    id,
    dominio_portal,
    dominio_apps,
    dominio_publicados,
    modo_dev_loopback,
    bilhete_ttl_s,
    previa_isolada_habilitada,
    previa_estado_habilitado,
    previa_segredo_enc,
    etag,
    atualizado_em,
    mesmo_site_aceito,
    host_hospedagem,
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EntradaHospedagemConfig {
    pub dominio_portal: String,
    pub dominio_apps: String,
    #[serde(default)]
    pub dominio_publicados: Option<String>,
    #[serde(default)]
    pub modo_dev_loopback: bool,
    pub bilhete_ttl_s: u16,
    #[serde(default)]
    pub previa_isolada_habilitada: bool,
    #[serde(default)]
    pub previa_estado_habilitado: bool,
    #[serde(default)]
    pub previa_segredo_enc: Option<String>,
    pub etag: String,
    pub ator_pessoa: String,
    /// Opção explícita `mesmo_site_aceito`; desligada por padrão.
    #[serde(default)]
    pub mesmo_site_aceito: bool,
    /// Hospedagem por caminho: `Some(host)` serve apps e publicados em
    /// `https://<host>/<nome>/` e exige `dominio_apps` e `dominio_publicados` vazios.
    #[serde(default)]
    pub host_hospedagem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AppHospedadoLinha {
    pub slug: String,
    pub titulo: String,
    pub descricao: String,
    pub area_id: Option<String>,
    pub pasta_rel: String,
    pub visibilidade_areas: String,
    pub suporta_areas: i64,
    pub acesso_padrao: String,
    pub papeis_json: String,
    pub transporte_tipo: String,
    pub porta_local: Option<i64>,
    pub socket_nome: Option<String>,
    pub saude_caminho: String,
    pub saude_timeout_s: i64,
    pub websocket_habilitado: i64,
    pub palco_permitido_manifesto: i64,
    pub palco_liberado: i64,
    pub cartoes_prefixos_json: String,
    pub rotas_publicas_json: String,
    pub coop_popups: i64,
    pub cookies_proprios_json: String,
    pub pacotes_sistema_json: String,
    pub chaves_declaradas_json: String,
    pub memoria_max_mb: i64,
    pub cpu_quota_pct: i64,
    pub tarefas_max: i64,
    pub dados_compartilhados_area: i64,
    pub mcp_habilitado: i64,
    pub mcp_caminho: Option<String>,
    pub mcp_instrucoes_rel: Option<String>,
    pub versao_ativa: i64,
    pub estado: String,
    pub erro_sanitizado: String,
    pub icone_rel: Option<String>,
    pub publicado_por: Option<String>,
    pub publicado_em: Option<i64>,
    pub dados_retidos_ate: Option<i64>,
    pub criado_em: i64,
    pub atualizado_em: i64,
    pub etag: String,
}
impl_from_row_sqlite!(AppHospedadoLinha {
    slug,
    titulo,
    descricao,
    area_id,
    pasta_rel,
    visibilidade_areas,
    suporta_areas,
    acesso_padrao,
    papeis_json,
    transporte_tipo,
    porta_local,
    socket_nome,
    saude_caminho,
    saude_timeout_s,
    websocket_habilitado,
    palco_permitido_manifesto,
    palco_liberado,
    cartoes_prefixos_json,
    rotas_publicas_json,
    coop_popups,
    cookies_proprios_json,
    pacotes_sistema_json,
    chaves_declaradas_json,
    memoria_max_mb,
    cpu_quota_pct,
    tarefas_max,
    dados_compartilhados_area,
    mcp_habilitado,
    mcp_caminho,
    mcp_instrucoes_rel,
    versao_ativa,
    estado,
    erro_sanitizado,
    icone_rel,
    publicado_por,
    publicado_em,
    dados_retidos_ate,
    criado_em,
    atualizado_em,
    etag,
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EntradaAppHospedado {
    pub manifesto: ManifestoApp,
    pub area_id: Option<String>,
    pub pasta_rel: String,
    pub palco_liberado: bool,
    pub segredo_hmac_enc: String,
    pub etag: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PublicacaoAppLinha {
    pub id: String,
    pub app_slug: String,
    pub versao_num: i64,
    pub estado: String,
    pub manifesto_sha256: String,
    pub manifesto_json: String,
    pub chaves_faltantes_json: String,
    pub ajudante_op_id: Option<String>,
    pub iniciado_por: String,
    pub iniciado_em: i64,
    pub concluido_em: Option<i64>,
    pub duracao_ms: Option<i64>,
    pub motivo_sanitizado: String,
    pub cauda_log_sanitizada: String,
}
impl_from_row_sqlite!(PublicacaoAppLinha {
    id,
    app_slug,
    versao_num,
    estado,
    manifesto_sha256,
    manifesto_json,
    chaves_faltantes_json,
    ajudante_op_id,
    iniciado_por,
    iniciado_em,
    concluido_em,
    duracao_ms,
    motivo_sanitizado,
    cauda_log_sanitizada,
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EntradaIniciarPublicacaoApp {
    pub id: String,
    pub app_slug: String,
    pub manifesto: ManifestoApp,
    pub chaves_faltantes: Vec<String>,
    pub ajudante_op_id: Option<String>,
    pub iniciado_por: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoPublicacaoPersistida {
    pub app: AppHospedadoLinha,
    pub publicacao: PublicacaoAppLinha,
    pub versoes_mantidas: Vec<i64>,
    pub versoes_remover: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoRollbackPersistido {
    pub app: AppHospedadoLinha,
    pub publicacao: PublicacaoAppLinha,
    pub versao_restaurada: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AtalhoAppLinha {
    pub id: String,
    pub nome: String,
    pub descricao: String,
    pub tipo: String,
    pub destino: String,
    pub icone_rel: Option<String>,
    pub ordem: i64,
    pub criado_por: String,
    pub criado_em: i64,
    pub atualizado_em: i64,
}
impl_from_row_sqlite!(AtalhoAppLinha {
    id,
    nome,
    descricao,
    tipo,
    destino,
    icone_rel,
    ordem,
    criado_por,
    criado_em,
    atualizado_em,
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AppManualLinha {
    pub slug: String,
    pub titulo: String,
    pub descricao: String,
    pub upstream_url: String,
    pub strip_prefix: i64,
    pub acesso_padrao: String,
    pub websocket_habilitado: i64,
    pub ativo: i64,
    pub atualizado_em: i64,
}
impl_from_row_sqlite!(AppManualLinha {
    slug,
    titulo,
    descricao,
    upstream_url,
    strip_prefix,
    acesso_padrao,
    websocket_habilitado,
    ativo,
    atualizado_em,
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemBilhete {
    Web,
    Aparelho,
}

impl OrigemBilhete {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Aparelho => "aparelho",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EntradaEmitirBilhete {
    pub tipo_alvo: TipoAlvoBilhete,
    pub alvo_slug: String,
    pub host_exato_destino: String,
    pub caminho_relativo: Option<String>,
    pub pessoa: String,
    pub origem_tipo: OrigemBilhete,
    pub sessao_origem_ref: String,
    pub modo_embutido: bool,
    pub origem_fragmento: bool,
    pub area_previa_id: Option<String>,
    pub pasta_previa_rel: Option<String>,
    pub epoca_seguranca_global: i64,
    pub ttl_s: Option<u16>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BilhetePersistidoEmitido {
    pub bilhete_claro: SegredoZeroizado,
    pub bilhete_hash_sha256: String,
    pub host_destino: String,
    pub caminho_relativo: String,
    pub criado_em: i64,
    pub expira_em: i64,
}

impl fmt::Debug for BilhetePersistidoEmitido {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BilhetePersistidoEmitido")
            .field("bilhete_claro", &"[REDACTED]")
            .field("bilhete_hash_sha256", &self.bilhete_hash_sha256)
            .field("host_destino", &self.host_destino)
            .field("caminho_relativo", &self.caminho_relativo)
            .field("criado_em", &self.criado_em)
            .field("expira_em", &self.expira_em)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct EntradaConsumirBilhete {
    pub bilhete_claro: String,
    pub host_requisicao: String,
    pub modo_embutido_esperado: bool,
    pub epoca_seguranca_global_atual: i64,
    pub ttl_sessao_s: Option<u32>,
}

impl fmt::Debug for EntradaConsumirBilhete {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntradaConsumirBilhete")
            .field("bilhete_claro", &"[REDACTED]")
            .field("host_requisicao", &self.host_requisicao)
            .field("modo_embutido_esperado", &self.modo_embutido_esperado)
            .field(
                "epoca_seguranca_global_atual",
                &self.epoca_seguranca_global_atual,
            )
            .field("ttl_sessao_s", &self.ttl_sessao_s)
            .finish()
    }
}

/// Conta vista pelo proxy para assinar a identidade que vai ao app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContaIdentidadeApp {
    pub email: String,
    pub nome: String,
    pub papel: PapelConta,
    /// Conta Linux da pessoa neste host (`auth_contas.usuario_so`), quando tem ambiente próprio.
    pub usuario_so: Option<String>,
    /// `auth_contas.uid_so` gravado, para conferir contra o `uid` do host.
    pub uid_so: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SessaoIsoladaLinha {
    pub sessao_hash: String,
    pub tipo_alvo: String,
    pub alvo_slug: String,
    pub host_exato: String,
    pub pessoa: Option<String>,
    pub origem_tipo: String,
    pub sessao_origem_ref: String,
    pub modo_embutido: i64,
    pub area_previa_id: Option<String>,
    pub pasta_previa_rel: Option<String>,
    pub versao_seguranca: i64,
    pub epoca_aparelhos: i64,
    pub epoca_seguranca_global: i64,
    pub versao_senha_pub: Option<i64>,
    pub criado_em: i64,
    pub ultimo_uso_em: i64,
    pub expira_em: i64,
    pub revogada_em: Option<i64>,
}
impl_from_row_sqlite!(SessaoIsoladaLinha {
    sessao_hash,
    tipo_alvo,
    alvo_slug,
    host_exato,
    pessoa,
    origem_tipo,
    sessao_origem_ref,
    modo_embutido,
    area_previa_id,
    pasta_previa_rel,
    versao_seguranca,
    epoca_aparelhos,
    epoca_seguranca_global,
    versao_senha_pub,
    criado_em,
    ultimo_uso_em,
    expira_em,
    revogada_em,
});

#[derive(Clone, PartialEq, Eq)]
pub struct SessaoIsoladaEmitida {
    pub sid_claro: SegredoZeroizado,
    pub set_cookie: String,
    pub caminho_relativo: String,
    pub sessao: SessaoIsoladaLinha,
}

impl fmt::Debug for SessaoIsoladaEmitida {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessaoIsoladaEmitida")
            .field("sid_claro", &"[REDACTED]")
            .field("set_cookie", &"[REDACTED]")
            .field("caminho_relativo", &self.caminho_relativo)
            .field("sessao", &self.sessao)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "escopo", rename_all = "snake_case")]
pub enum EscopoRevogacaoSessoes {
    PorSessaoOrigem {
        origem_tipo: String,
        sessao_origem_ref: String,
    },
    PorPessoa {
        pessoa: String,
    },
    PorApp {
        app_slug: String,
    },
    PorAppEPessoa {
        app_slug: String,
        pessoa: String,
    },
    PorArea {
        area_id: String,
    },
    PorAreaEPessoa {
        area_id: String,
        pessoa: String,
    },
    PorPublicado {
        pub_slug: String,
    },
    PorPublicadoSenha {
        pub_slug: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoRevogacaoLote {
    pub sessoes_revogadas: u64,
    pub bilhetes_revogados: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct VinculoMcpLinha {
    pub sessao_id: String,
    pub app_slug: String,
    pub pessoa: String,
    pub token_sessao_hash: String,
    pub instrucoes_injetadas: i64,
    pub criado_em: i64,
    pub renovado_em: i64,
    pub expira_em: i64,
    pub revogado_em: Option<i64>,
}
impl_from_row_sqlite!(VinculoMcpLinha {
    sessao_id,
    app_slug,
    pessoa,
    token_sessao_hash,
    instrucoes_injetadas,
    criado_em,
    renovado_em,
    expira_em,
    revogado_em,
});

#[derive(Clone, PartialEq, Eq)]
pub struct VinculoMcpPersistidoEmitido {
    pub token_sessao_claro: SegredoZeroizado,
    pub vinculo: VinculoMcpLinha,
    pub papel_app_efetivo: String,
    /// As instruções de app são conteúdo de terceiro: quem consumir esta marca e injetar as
    /// instruções no turno tem de passar o texto por `nucleo_codemode::cercar_conteudo_terceiro`
    /// (F0b,; guarda em `crates/servico/tests/f0b_guarda_cerca.rs`).
    pub injetar_instrucoes_neste_turno: bool,
}

impl fmt::Debug for VinculoMcpPersistidoEmitido {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VinculoMcpPersistidoEmitido")
            .field("token_sessao_claro", &"[REDACTED]")
            .field("vinculo", &self.vinculo)
            .field("papel_app_efetivo", &self.papel_app_efetivo)
            .field(
                "injetar_instrucoes_neste_turno",
                &self.injetar_instrucoes_neste_turno,
            )
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PublicadoLinha {
    pub slug: String,
    pub titulo: String,
    pub descricao: String,
    pub modo: String,
    pub area_id: String,
    pub origem_rel: String,
    pub arquivos_permitidos_json: String,
    pub itens_qtd: i64,
    pub tamanho_total_bytes: i64,
    pub visibilidade: String,
    pub versao_senha: i64,
    pub dominio_proprio: Option<String>,
    pub dominio_tls_estado: String,
    pub porta_local: Option<i64>,
    pub container_nome: Option<String>,
    pub memoria_max_mb: i64,
    pub cpu_quota_pct: i64,
    pub hibernar_inativo: i64,
    pub permitir_indexacao: i64,
    pub permitir_embed_midia: i64,
    pub estado: String,
    pub origem_sha256: String,
    pub origem_alterada: i64,
    pub config_hash_sha256: String,
    pub aprovacao_hash_sha256: Option<String>,
    pub liberado_por: Option<String>,
    pub liberado_em: Option<i64>,
    pub criado_por: String,
    pub ultimo_acesso_em: Option<i64>,
    pub acessos_total: i64,
    pub erro_sanitizado: String,
    pub criado_em: i64,
    pub atualizado_em: i64,
    pub etag: String,
}
impl_from_row_sqlite!(PublicadoLinha {
    slug,
    titulo,
    descricao,
    modo,
    area_id,
    origem_rel,
    arquivos_permitidos_json,
    itens_qtd,
    tamanho_total_bytes,
    visibilidade,
    versao_senha,
    dominio_proprio,
    dominio_tls_estado,
    porta_local,
    container_nome,
    memoria_max_mb,
    cpu_quota_pct,
    hibernar_inativo,
    permitir_indexacao,
    permitir_embed_midia,
    estado,
    origem_sha256,
    origem_alterada,
    config_hash_sha256,
    aprovacao_hash_sha256,
    liberado_por,
    liberado_em,
    criado_por,
    ultimo_acesso_em,
    acessos_total,
    erro_sanitizado,
    criado_em,
    atualizado_em,
    etag,
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EntradaCriarPublicado {
    pub slug: String,
    pub titulo: String,
    #[serde(default)]
    pub descricao: String,
    pub modo: ModoPublicado,
    pub area_id: String,
    pub origem_rel: String,
    #[serde(default)]
    pub arquivos_permitidos: Vec<String>,
    #[serde(default)]
    pub itens_snapshot_foto: Vec<ItemSnapshotFoto>,
    pub visibilidade: VisibilidadePublicado,
    #[serde(default)]
    pub senha_hash: Option<String>,
    #[serde(default)]
    pub dominio_proprio: Option<String>,
    #[serde(default)]
    pub ips_resolvidos_dominio: Vec<IpAddr>,
    #[serde(default)]
    pub porta_local: Option<u16>,
    #[serde(default)]
    pub container_nome: Option<String>,
    #[serde(default)]
    pub memoria_max_mb: Option<u32>,
    #[serde(default)]
    pub cpu_quota_pct: Option<u16>,
    #[serde(default)]
    pub hibernar_inativo: Option<bool>,
    #[serde(default)]
    pub confirmar_servico_proprio_ou_publico: Option<bool>,
    #[serde(default)]
    pub portas_nucleo_reservadas: Vec<u16>,
    #[serde(default)]
    pub permitir_indexacao: bool,
    #[serde(default)]
    pub permitir_embed_midia: bool,
    pub criado_por: String,
    pub aprovado_por_admin_nivel3: bool,
    #[serde(default)]
    pub origem_sha256: String,
    pub etag: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AlteracaoPublicado {
    pub visibilidade: VisibilidadePublicado,
    #[serde(default)]
    pub senha_hash_nova: Option<String>,
    #[serde(default)]
    pub dominio_proprio: Option<String>,
    #[serde(default)]
    pub ips_resolvidos_dominio: Vec<IpAddr>,
    #[serde(default)]
    pub arquivos_permitidos: Vec<String>,
    #[serde(default)]
    pub permitir_indexacao: bool,
    #[serde(default)]
    pub permitir_embed_midia: bool,
    #[serde(default)]
    pub confirmar_servico_proprio_ou_publico: Option<bool>,
    pub ator_pessoa: String,
    pub aprovado_por_admin_nivel3: bool,
    pub etag_base: String,
    pub etag: String,
}

/// Resultado de [`RepositorioC4::alternar_ligado_publicado`]: a linha depois da transação, o
/// estado que ela tinha e se mudou (pedir o estado em que já está não grava nada).
#[derive(Debug, Clone)]
pub struct LigadoPublicado {
    pub linha: PublicadoLinha,
    pub estado_anterior: String,
    pub mudou: bool,
}

/// Resultado de [`RepositorioC4::substituir_foto_publicado`]: a linha depois da transação e o
/// `origem_sha256` que ela tinha (a cópia antiga, que quem chama apaga depois do commit).
#[derive(Debug, Clone)]
pub struct FotoSubstituida {
    pub linha: PublicadoLinha,
    pub sha_anterior: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RegistroAuditoriaLinha {
    pub id: i64,
    pub email: String,
    pub via: String,
    pub acao: String,
    pub alvo: String,
    pub detalhe: String,
    pub em: i64,
}
impl_from_row_sqlite!(RegistroAuditoriaLinha {
    id,
    email,
    via,
    acao,
    alvo,
    detalhe,
    em,
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EventoConsumoLinha {
    pub seq_global: i64,
    pub area_id: String,
    pub pessoa: String,
    pub nome: String,
    pub envelope_json: String,
    pub tamanho_bytes: i64,
    pub criado_em: i64,
}
impl_from_row_sqlite!(EventoConsumoLinha {
    seq_global,
    area_id,
    pessoa,
    nome,
    envelope_json,
    tamanho_bytes,
    criado_em,
});

// ── Structs internas `FromRow` para consultas SQL tipadas ───────────────────────────────────

struct ContaSql {
    pessoa: String,
    papel: String,
    escopo_acesso: String,
    estado: String,
    versao_seguranca: i64,
    epoca_aparelhos: i64,
}
impl_from_row_sqlite!(ContaSql {
    pessoa,
    papel,
    escopo_acesso,
    estado,
    versao_seguranca,
    epoca_aparelhos,
});

struct AreaAcessoSql {
    arquivada: i64,
    politica_acesso: String,
}
impl_from_row_sqlite!(AreaAcessoSql {
    arquivada,
    politica_acesso,
});

struct PreviaFlagsSql {
    previa_isolada_habilitada: i64,
    previa_estado_habilitado: i64,
}
impl_from_row_sqlite!(PreviaFlagsSql {
    previa_isolada_habilitada,
    previa_estado_habilitado,
});

struct PublicadoBilheteInfoSql {
    estado: String,
    area_id: String,
    visibilidade: String,
    dominio_proprio: Option<String>,
    config_hash_sha256: String,
    aprovacao_hash_sha256: Option<String>,
}
impl_from_row_sqlite!(PublicadoBilheteInfoSql {
    estado,
    area_id,
    visibilidade,
    dominio_proprio,
    config_hash_sha256,
    aprovacao_hash_sha256,
});

/// Colunas de `PublicadoBilheteInfoSql`, na ordem dos campos.
const SQL_PUBLICADO_BILHETE_INFO: &str = "SELECT estado, area_id, visibilidade, dominio_proprio, \
     config_hash_sha256, aprovacao_hash_sha256 FROM publicados WHERE slug = ?1";

impl PublicadoBilheteInfoSql {
    /// `PUB-15` no bilhete (Z12b item 2): publicado visível fora do time (senha, público ou
    /// domínio próprio) só entra liberado (`aprovacao_hash_sha256 = config_hash_sha256`), o mesmo
    /// teste do `resumo_senha_publicado` do servico. Publicado só do time não exige liberação.
    fn liberado_para_bilhete(&self) -> bool {
        let externo = self.visibilidade != "time" || self.dominio_proprio.is_some();
        !externo || self.aprovacao_hash_sha256.as_deref() == Some(self.config_hash_sha256.as_str())
    }
}

struct EventoOutboxSql {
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
impl_from_row_sqlite!(EventoOutboxSql {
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

struct BilheteSql {
    tipo_alvo: String,
    alvo_slug: String,
    host_exato_destino: String,
    caminho_relativo: String,
    pessoa: String,
    origem_tipo: String,
    sessao_origem_ref: String,
    modo_embutido: i64,
    area_previa_id: Option<String>,
    pasta_previa_rel: Option<String>,
    versao_seguranca: i64,
    epoca_aparelhos: i64,
    epoca_seguranca_global: i64,
    criado_em: i64,
    expira_em: i64,
    consumido_em: Option<i64>,
    revogado_em: Option<i64>,
}
impl_from_row_sqlite!(BilheteSql {
    tipo_alvo,
    alvo_slug,
    host_exato_destino,
    caminho_relativo,
    pessoa,
    origem_tipo,
    sessao_origem_ref,
    modo_embutido,
    area_previa_id,
    pasta_previa_rel,
    versao_seguranca,
    epoca_aparelhos,
    epoca_seguranca_global,
    criado_em,
    expira_em,
    consumido_em,
    revogado_em,
});

struct DespubConfirmacaoSql {
    codigo_hash: String,
    app_slug: String,
    pessoa: String,
    apagar_dados: i64,
    resumo_json: String,
    desafio_n3_hash_passo1: Option<String>,
    criado_em: i64,
    expira_em: i64,
    consumido_em: Option<i64>,
}
impl_from_row_sqlite!(DespubConfirmacaoSql {
    codigo_hash,
    app_slug,
    pessoa,
    apagar_dados,
    resumo_json,
    desafio_n3_hash_passo1,
    criado_em,
    expira_em,
    consumido_em,
});

struct CartaoConfirmacaoSql {
    cartao_id: String,
    app_slug: String,
    titular_pessoa: String,
    conversa_id: String,
    acao_resumo: String,
    estado: String,
    criado_em: i64,
    expira_em: i64,
    decidido_em: Option<i64>,
}
impl_from_row_sqlite!(CartaoConfirmacaoSql {
    cartao_id,
    app_slug,
    titular_pessoa,
    conversa_id,
    acao_resumo,
    estado,
    criado_em,
    expira_em,
    decidido_em,
});

struct RascunhoSql {
    app_slug: String,
    texto: String,
}
impl_from_row_sqlite!(RascunhoSql { app_slug, texto });

struct TentativasSenhaSql {
    falhas_em_json: String,
}
impl_from_row_sqlite!(TentativasSenhaSql { falhas_em_json });

struct EstadoPreviaSql {
    dados_blob: Vec<u8>,
    atualizado_em: i64,
    expira_em: i64,
}
impl_from_row_sqlite!(EstadoPreviaSql {
    dados_blob,
    atualizado_em,
    expira_em,
});

struct PublicadoSenhaInfoSql {
    visibilidade: String,
    versao_senha: i64,
    estado: String,
    config_hash_sha256: String,
    aprovacao_hash_sha256: Option<String>,
}
impl_from_row_sqlite!(PublicadoSenhaInfoSql {
    visibilidade,
    versao_senha,
    estado,
    config_hash_sha256,
    aprovacao_hash_sha256,
});

// ── Repositório SQLite canônico do Caderno 4 (`RepositorioC4`) ──────────────────────────────

/// Camada de persistência SQLite tipada (`sqlx`) do Caderno 4 sobre `nucleo.db` e `eventos.db`.
#[derive(Debug, Clone)]
pub struct RepositorioC4 {
    nucleo: SqlitePool,
    eventos: SqlitePool,
    trava_outbox: Arc<tokio::sync::Mutex<()>>,
}

impl RepositorioC4 {
    /// Construtor de produção: confere que `nucleo.db` e `eventos.db` estão exatamente na versão do
    /// esquema oficial da fundação (`VERSAO_ESQUEMA_NUCLEO` / `VERSAO_ESQUEMA_EVENTOS`) e falha
    /// fechado se não estiverem. Não roda DDL: todos os objetos do caderno vêm da migração oficial.
    pub async fn abrir_sobre_esquema_oficial(
        nucleo: SqlitePool,
        eventos: SqlitePool,
    ) -> Result<Self, ErroC4> {
        nucleo_fundacao::esquema::conferir_esquema_oficial(&nucleo, Some(&eventos))
            .await
            .map_err(|e| {
                ErroC4::conflito("esquema.versao_inesperada", e.to_string()).com_regra("C4-36")
            })?;
        Ok(Self::novo(nucleo, eventos))
    }

    pub fn novo(nucleo: SqlitePool, eventos: SqlitePool) -> Self {
        Self {
            nucleo,
            eventos,
            trava_outbox: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub fn nucleo(&self) -> &SqlitePool {
        &self.nucleo
    }

    pub fn eventos(&self) -> &SqlitePool {
        &self.eventos
    }

    // ── A. Configuração global de hospedagem (`hospedagem_config` · `C4-02`) ────────────────

    pub async fn obter_hospedagem_config(&self) -> Result<Option<HospedagemConfigLinha>, ErroC4> {
        sqlx::query_as::<_, HospedagemConfigLinha>(
            "SELECT id, dominio_portal, dominio_apps, dominio_publicados, modo_dev_loopback, \
             bilhete_ttl_s, previa_isolada_habilitada, previa_estado_habilitado, \
             previa_segredo_enc, etag, atualizado_em, mesmo_site_aceito, host_hospedagem \
             FROM hospedagem_config WHERE id = 1",
        )
        .fetch_optional(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)
    }

    pub async fn salvar_hospedagem_config(
        &self,
        entrada: &EntradaHospedagemConfig,
        agora_unix_s: i64,
    ) -> Result<HospedagemConfigLinha, ErroC4> {
        let ttl = validar_ttl_bilhete(Some(entrada.bilhete_ttl_s))?;
        if let Some(ref enc) = entrada.previa_segredo_enc
            && !enc.starts_with("v2:")
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                "previa_segredo_enc deve estar cifrado no formato v2:.",
            )
            .com_regra("C4-36"));
        }
        if entrada.previa_estado_habilitado && !entrada.previa_isolada_habilitada {
            return Err(ErroC4::entrada_invalida(
                ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                "previa_estado_habilitado exige previa_isolada_habilitada = true.",
            )
            .com_regra("C4-33.3"));
        }
        if entrada.previa_isolada_habilitada
            && (entrada
                .dominio_publicados
                .as_deref()
                .is_none_or(|d| d.trim().is_empty())
                || entrada.previa_segredo_enc.is_none())
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_HOSPEDAGEM_DOMINIO_PUBLICADOS_AUSENTE,
                "previa_isolada_habilitada exige dominio_publicados e previa_segredo_enc.",
            )
            .com_regra("C4-33.1"));
        }

        let host_caminho = entrada
            .host_hospedagem
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .map(str::to_owned);
        if host_caminho.is_some() {
            // : no modo caminho apps e publicados moram no host único; os domínios separados
            // e a prévia isolada (que exige o domínio de publicados) ficam desligados.
            if !entrada.dominio_apps.trim().is_empty()
                || entrada
                    .dominio_publicados
                    .as_deref()
                    .is_some_and(|d| !d.trim().is_empty())
            {
                return Err(ErroC4::entrada_invalida(
                    ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
                    "No modo caminho, dominio_apps e dominio_publicados ficam vazios (host_hospedagem serve os dois).",
                )
                .com_regra("C4-02.4"));
            }
            if entrada.previa_isolada_habilitada {
                return Err(ErroC4::entrada_invalida(
                    ERRO_HOSPEDAGEM_DOMINIO_PUBLICADOS_AUSENTE,
                    "Prévia isolada exige domínio de publicados separado; não existe no modo caminho.",
                )
                .com_regra("C4-33.1"));
            }
        }

        let entrada_clone = entrada.clone();
        let linha = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let dominios_pub: Vec<String> = sqlx::query_scalar(
                    "SELECT dominio_proprio FROM publicados WHERE dominio_proprio IS NOT NULL",
                )
                .fetch_all(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                // No modo caminho, no banco `dominio_apps` e `dominio_publicados` ficam vazios.
                let (validados, dom_apps, dom_pub) = match host_caminho.as_deref() {
                    Some(host) => (
                        validar_hospedagem_por_caminho(
                            &entrada_clone.dominio_portal,
                            host,
                            entrada_clone.mesmo_site_aceito,
                            &[],
                            &dominios_pub,
                        )?,
                        String::new(),
                        String::new(),
                    ),
                    None => {
                        let v = validar_dominios_hospedagem_com(
                            &ConfiguracaoDominiosHospedagem {
                                dominio_portal: entrada_clone.dominio_portal,
                                dominio_apps: entrada_clone.dominio_apps,
                                dominio_publicados: entrada_clone.dominio_publicados,
                            },
                            &dominios_pub,
                            entrada_clone.mesmo_site_aceito,
                        )?;
                        let apps = v.dominio_apps.clone();
                        let publ = v.dominio_publicados.clone().unwrap_or_default();
                        (v, apps, publ)
                    }
                };
                let modo_dev = i64::from(entrada_clone.modo_dev_loopback);
                let prev_iso = i64::from(entrada_clone.previa_isolada_habilitada);
                let prev_est = i64::from(entrada_clone.previa_estado_habilitado);
                let mesmo_site = i64::from(entrada_clone.mesmo_site_aceito);

                sqlx::query(
                    "INSERT INTO hospedagem_config ( \
                         id, dominio_portal, dominio_apps, dominio_publicados, modo_dev_loopback, \
                         bilhete_ttl_s, previa_isolada_habilitada, previa_estado_habilitado, \
                         previa_segredo_enc, etag, atualizado_em, mesmo_site_aceito, host_hospedagem \
                     ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
                     ON CONFLICT(id) DO UPDATE SET \
                         dominio_portal = excluded.dominio_portal, \
                         dominio_apps = excluded.dominio_apps, \
                         dominio_publicados = excluded.dominio_publicados, \
                         modo_dev_loopback = excluded.modo_dev_loopback, \
                         bilhete_ttl_s = excluded.bilhete_ttl_s, \
                         previa_isolada_habilitada = excluded.previa_isolada_habilitada, \
                         previa_estado_habilitado = excluded.previa_estado_habilitado, \
                         previa_segredo_enc = excluded.previa_segredo_enc, \
                         etag = excluded.etag, \
                         atualizado_em = excluded.atualizado_em, \
                         mesmo_site_aceito = excluded.mesmo_site_aceito, \
                         host_hospedagem = excluded.host_hospedagem",
                )
                .bind(&validados.dominio_portal)
                .bind(&dom_apps)
                .bind(&dom_pub)
                .bind(modo_dev)
                .bind(i64::from(ttl))
                .bind(prev_iso)
                .bind(prev_est)
                .bind(&entrada_clone.previa_segredo_enc)
                .bind(&entrada_clone.etag)
                .bind(agora_unix_s)
                .bind(mesmo_site)
                .bind(&validados.host_caminho)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                sqlx::query_as::<_, HospedagemConfigLinha>(
                    "SELECT id, dominio_portal, dominio_apps, dominio_publicados, modo_dev_loopback, \
                     bilhete_ttl_s, previa_isolada_habilitada, previa_estado_habilitado, \
                     previa_segredo_enc, etag, atualizado_em, mesmo_site_aceito, host_hospedagem \
                     FROM hospedagem_config WHERE id = 1",
                )
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)
            })
        })
        .await?;

        // Quem gravou (e, com isso, quem ligou ou desligou `mesmo_site_aceito`) é o ator
        // desta auditoria; o detalhe leva o valor gravado.
        let detalhe = format!(
            "portal={} apps={} publicados={} ttl_s={} mesmo_site_aceito={} host_hospedagem={}",
            linha.dominio_portal,
            linha.dominio_apps,
            linha.dominio_publicados,
            linha.bilhete_ttl_s,
            linha.mesmo_site_aceito,
            linha.host_hospedagem.as_deref().unwrap_or("")
        );
        self.registrar_auditoria(
            &entrada.ator_pessoa,
            "c4.repositorio",
            "hospedagem.config.salvar",
            "hospedagem_config",
            &detalhe,
            agora_unix_s,
        )
        .await?;

        Ok(linha)
    }

    // ── B. Apps hospedados, Publicações, Versões e Rollback Atômico (`C4-09`, `C4-15`) ──────

    pub async fn registrar_ou_atualizar_app(
        &self,
        entrada: &EntradaAppHospedado,
        agora_unix_s: i64,
    ) -> Result<AppHospedadoLinha, ErroC4> {
        validar_manifesto_app(&entrada.manifesto)?;
        if !entrada.segredo_hmac_enc.starts_with("v2:") {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANIFESTO_INVALIDO,
                "segredo_hmac_enc deve estar cifrado no formato v2:.",
            )
            .com_regra("C4-36"));
        }
        if entrada.palco_liberado && !entrada.manifesto.palco_permitido {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANIFESTO_INVALIDO,
                "palco_liberado requer manifesto.palco_permitido == true.",
            )
            .com_regra("C4-06.1"));
        }

        let m = &entrada.manifesto;
        let papeis_json = serializar_json(&m.papeis)?;
        let cartoes_json = serializar_json(&m.cartoes_prefixos)?;
        let rotas_json = serializar_json(&m.rotas_publicas)?;
        let cookies_json = serializar_json(&m.cookies_proprios)?;
        let pacotes_json = serializar_json(&m.pacotes_sistema)?;
        let chaves_json = serializar_json(&m.chaves)?;

        let visibilidade_areas = visibilidade_areas_str(m.visibilidade_areas);
        let acesso_padrao = acesso_padrao_str(m.acesso_padrao);
        let transporte_tipo = transporte_tipo_str(m.transporte.tipo);
        let porta_local = m.transporte.porta.map(i64::from);
        let socket_nome = m.transporte.socket_nome.clone();
        let mcp_habilitado = m.mcp.as_ref().is_some_and(|x| x.habilitado);
        let mcp_caminho = m.mcp.as_ref().and_then(|x| x.caminho.clone());
        let mcp_instrucoes_rel = m.mcp.as_ref().and_then(|x| x.instrucoes_rel.clone());
        let dados_compartilhados = m.dados_compartilhados_area_efetivo();
        let descricao = m.descricao.clone().unwrap_or_default();

        let slug = m.nome.clone();
        let titulo = m.titulo.clone();
        let area_id = entrada.area_id.clone();
        let pasta_rel = entrada.pasta_rel.clone();
        let suporta_areas = i64::from(m.suporta_areas);
        let saude_caminho = m.saude.caminho.clone();
        let saude_timeout_s = i64::from(m.saude.timeout_inicial_s);
        let ws = i64::from(m.websocket);
        let palco_perm = i64::from(m.palco_permitido);
        let palco_lib = i64::from(entrada.palco_liberado);
        let coop_popups = i64::from(m.coop_popups);
        let mem_mb = i64::from(m.recursos.memoria_max_mb);
        let cpu_pct = i64::from(m.recursos.cpu_quota_pct);
        let tarefas_max = i64::from(m.recursos.tarefas_max);
        let dados_comp = i64::from(dados_compartilhados);
        let mcp_hab = i64::from(mcp_habilitado);
        let segredo_enc = entrada.segredo_hmac_enc.clone();
        let icone_rel = m.icone.clone();
        let etag = entrada.etag.clone();

        em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                sqlx::query(
                    "INSERT INTO apps_hospedados ( \
                         slug, titulo, descricao, area_id, pasta_rel, visibilidade_areas, \
                         suporta_areas, acesso_padrao, papeis_json, transporte_tipo, porta_local, \
                         socket_nome, saude_caminho, saude_timeout_s, websocket_habilitado, \
                         palco_permitido_manifesto, palco_liberado, cartoes_prefixos_json, \
                         rotas_publicas_json, coop_popups, cookies_proprios_json, \
                         pacotes_sistema_json, chaves_declaradas_json, memoria_max_mb, \
                         cpu_quota_pct, tarefas_max, dados_compartilhados_area, mcp_habilitado, \
                         mcp_caminho, mcp_instrucoes_rel, segredo_hmac_enc, icone_rel, \
                         criado_em, atualizado_em, etag \
                     ) VALUES ( \
                         ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, \
                         ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, \
                         ?29, ?30, ?31, ?32, ?33, ?33, ?34 \
                     ) \
                     ON CONFLICT(slug) DO UPDATE SET \
                         titulo = excluded.titulo, \
                         descricao = excluded.descricao, \
                         area_id = excluded.area_id, \
                         pasta_rel = excluded.pasta_rel, \
                         visibilidade_areas = excluded.visibilidade_areas, \
                         suporta_areas = excluded.suporta_areas, \
                         acesso_padrao = excluded.acesso_padrao, \
                         papeis_json = excluded.papeis_json, \
                         transporte_tipo = excluded.transporte_tipo, \
                         porta_local = excluded.porta_local, \
                         socket_nome = excluded.socket_nome, \
                         saude_caminho = excluded.saude_caminho, \
                         saude_timeout_s = excluded.saude_timeout_s, \
                         websocket_habilitado = excluded.websocket_habilitado, \
                         palco_permitido_manifesto = excluded.palco_permitido_manifesto, \
                         palco_liberado = excluded.palco_liberado, \
                         cartoes_prefixos_json = excluded.cartoes_prefixos_json, \
                         rotas_publicas_json = excluded.rotas_publicas_json, \
                         coop_popups = excluded.coop_popups, \
                         cookies_proprios_json = excluded.cookies_proprios_json, \
                         pacotes_sistema_json = excluded.pacotes_sistema_json, \
                         chaves_declaradas_json = excluded.chaves_declaradas_json, \
                         memoria_max_mb = excluded.memoria_max_mb, \
                         cpu_quota_pct = excluded.cpu_quota_pct, \
                         tarefas_max = excluded.tarefas_max, \
                         dados_compartilhados_area = excluded.dados_compartilhados_area, \
                         mcp_habilitado = excluded.mcp_habilitado, \
                         mcp_caminho = excluded.mcp_caminho, \
                         mcp_instrucoes_rel = excluded.mcp_instrucoes_rel, \
                         segredo_hmac_enc = excluded.segredo_hmac_enc, \
                         icone_rel = excluded.icone_rel, \
                         atualizado_em = excluded.atualizado_em, \
                         etag = excluded.etag",
                )
                .bind(&slug)
                .bind(&titulo)
                .bind(&descricao)
                .bind(&area_id)
                .bind(&pasta_rel)
                .bind(visibilidade_areas)
                .bind(suporta_areas)
                .bind(acesso_padrao)
                .bind(&papeis_json)
                .bind(transporte_tipo)
                .bind(porta_local)
                .bind(&socket_nome)
                .bind(&saude_caminho)
                .bind(saude_timeout_s)
                .bind(ws)
                .bind(palco_perm)
                .bind(palco_lib)
                .bind(&cartoes_json)
                .bind(&rotas_json)
                .bind(coop_popups)
                .bind(&cookies_json)
                .bind(&pacotes_json)
                .bind(&chaves_json)
                .bind(mem_mb)
                .bind(cpu_pct)
                .bind(tarefas_max)
                .bind(dados_comp)
                .bind(mcp_hab)
                .bind(&mcp_caminho)
                .bind(&mcp_instrucoes_rel)
                .bind(&segredo_enc)
                .bind(&icone_rel)
                .bind(agora_unix_s)
                .bind(&etag)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                obter_app_conn(&mut *conn, &slug).await?.ok_or_else(|| {
                    ErroC4::erro_interno(
                        ERRO_REPOSITORIO_SQLITE,
                        "App recém-gravado não encontrado.",
                    )
                })
            })
        })
        .await
    }

    pub async fn obter_app(&self, slug: &str) -> Result<Option<AppHospedadoLinha>, ErroC4> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sqlx)?;
        obter_app_conn(&mut conn, slug).await
    }

    /// Leitor tipado do segredo HMAC de aviso do app (`C4-26.2`, PLANO-Z R7): devolve
    /// `segredo_hmac_enc` **ainda cifrado** (`v2:…`, aberto por quem chama no escopo do app) e se
    /// o app está `no_ar`. `None` quando o slug não tem formato de slug ou o app não existe; quem
    /// chama responde a mesma recusa nos dois casos. Não valida a lista de reservados: um app
    /// antigo com nome hoje reservado continua legível.
    pub async fn obter_segredo_hmac_app(
        &self,
        slug: &str,
    ) -> Result<Option<(String, bool)>, ErroC4> {
        if !slug_formato_basico(slug, MAX_SLUG_ALVO_SQL) {
            return Ok(None);
        }
        let linha: Option<SegredoHmacAppSql> = sqlx::query_as::<_, SegredoHmacAppSql>(
            "SELECT segredo_hmac_enc, estado FROM apps_hospedados WHERE slug = ?1",
        )
        .bind(slug)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)?;
        Ok(linha.map(|l| {
            let no_ar = l.estado == "no_ar";
            (l.segredo_hmac_enc, no_ar)
        }))
    }

    /// Inicia uma publicação em transação `BEGIN IMMEDIATE`, impedindo duas publicações
    /// simultâneas (`409 app.publicacao_em_curso`) e preservando `versao_ativa` anterior (`C4-15`).
    pub async fn iniciar_publicacao_app(
        &self,
        entrada: &EntradaIniciarPublicacaoApp,
        agora_unix_s: i64,
    ) -> Result<PublicacaoAppLinha, ErroC4> {
        validar_manifesto_app(&entrada.manifesto)?;
        if entrada.manifesto.nome != entrada.app_slug {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANIFESTO_INVALIDO,
                "manifesto.nome diverge de app_slug.",
            )
            .com_regra("C4-15.2.1"));
        }
        if entrada.id.trim().is_empty() || tem_controle_ou_m73(&entrada.id) {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANIFESTO_INVALIDO,
                "id de publicação inválido.",
            )
            .com_regra("C4-15"));
        }

        let manifesto_json = serializar_json(&entrada.manifesto)?;
        let manifesto_sha256 = sha256_hex(manifesto_json.as_bytes());
        let chaves_faltantes_json = serializar_json(&entrada.chaves_faltantes)?;

        let pub_id = entrada.id.clone();
        let slug = entrada.app_slug.clone();
        let op_id = entrada.ajudante_op_id.clone();
        let iniciado_por = entrada.iniciado_por.clone();

        let publicacao = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let Some(app) = obter_app_conn(&mut *conn, &slug).await? else {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_APP_MANIFESTO_INVALIDO,
                        format!("App \"{slug}\" não encontrado."),
                    )
                    .com_regra("C4-15"));
                };
                //  (caça DeepSeek 1214, achado 2): o serviço confere o estado antes do Nível 3,
                // fora desta transação; uma exclusão nesse meio tempo não pode voltar ao ar aqui.
                if app.estado == "arquivado" {
                    return Err(ErroC4::conflito(
                        ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                        "Não é possível publicar app arquivado/excluído.",
                    )
                    .com_regra("C4-16.2"));
                }

                let em_curso: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM apps_publicacoes \
                     WHERE app_slug = ?1 AND estado = 'publicando'",
                )
                .bind(&slug)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if app.estado == "publicando" || em_curso > 0 {
                    return Err(ErroC4::conflito(
                        ERRO_APP_PUBLICACAO_EM_CURSO,
                        format!("Já existe publicação em andamento para o app \"{slug}\"."),
                    )
                    .com_regra("C4-15.1"));
                }

                let ultima_versao: i64 = sqlx::query_scalar(
                    "SELECT COALESCE(MAX(versao_num), 0) FROM apps_publicacoes WHERE app_slug = ?1",
                )
                .bind(&slug)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                let proxima_versao = ultima_versao.saturating_add(1);

                sqlx::query(
                    "INSERT INTO apps_publicacoes ( \
                         id, app_slug, versao_num, estado, manifesto_sha256, manifesto_json, \
                         chaves_faltantes_json, ajudante_op_id, iniciado_por, iniciado_em \
                     ) VALUES (?1, ?2, ?3, 'publicando', ?4, ?5, ?6, ?7, ?8, ?9)",
                )
                .bind(&pub_id)
                .bind(&slug)
                .bind(proxima_versao)
                .bind(&manifesto_sha256)
                .bind(&manifesto_json)
                .bind(&chaves_faltantes_json)
                .bind(&op_id)
                .bind(&iniciado_por)
                .bind(agora_unix_s)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                // Mantém `versao_ativa` anterior intacta até a conclusão atômica.
                sqlx::query(
                    "UPDATE apps_hospedados \
                        SET estado = 'publicando', atualizado_em = ?1 \
                      WHERE slug = ?2",
                )
                .bind(agora_unix_s)
                .bind(&slug)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                let linha = sqlx::query_as::<_, PublicacaoAppLinha>(
                    "SELECT id, app_slug, versao_num, estado, manifesto_sha256, manifesto_json, \
                     chaves_faltantes_json, ajudante_op_id, iniciado_por, iniciado_em, \
                     concluido_em, duracao_ms, motivo_sanitizado, cauda_log_sanitizada \
                     FROM apps_publicacoes WHERE id = ?1",
                )
                .bind(&pub_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                emitir_evento_app_estado_conn(
                    &mut *conn,
                    &slug,
                    app.area_id.as_deref().unwrap_or(""),
                    &iniciado_por,
                    "publicando",
                    app.versao_ativa,
                    Some(&linha.id),
                    None,
                    agora_unix_s,
                )
                .await?;

                Ok(linha)
            })
        })
        .await?;

        self.registrar_auditoria(
            &entrada.iniciado_por,
            "c4.publicacao",
            "app.publicacao.iniciar",
            &entrada.app_slug,
            &format!("pub_id={} versao={}", publicacao.id, publicacao.versao_num),
            agora_unix_s,
        )
        .await?;

        Ok(publicacao)
    }

    /// Conclui atomicamente a publicação (`publicando -> ok`) promovendo `versao_ativa` (`C4-15`).
    pub async fn concluir_publicacao_app(
        &self,
        app_slug: &str,
        publicacao_id: &str,
        agora_unix_s: i64,
    ) -> Result<ResultadoPublicacaoPersistida, ErroC4> {
        enum ConcluirPublicacaoTx {
            Sucesso(Box<ResultadoPublicacaoPersistida>),
            ConflitoEstado {
                iniciador: String,
                estado_atual: String,
            },
        }

        let slug = app_slug.to_owned();
        let pub_id = publicacao_id.to_owned();

        let tx_res = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let Some(pub_atual) = sqlx::query_as::<_, PublicacaoAppLinha>(
                    "SELECT id, app_slug, versao_num, estado, manifesto_sha256, manifesto_json, \
                     chaves_faltantes_json, ajudante_op_id, iniciado_por, iniciado_em, \
                     concluido_em, duracao_ms, motivo_sanitizado, cauda_log_sanitizada \
                     FROM apps_publicacoes WHERE id = ?1 AND app_slug = ?2",
                )
                .bind(&pub_id)
                .bind(&slug)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                else {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                        "Publicação não encontrada.",
                    )
                    .com_regra("C4-15.2.7"));
                };

                if pub_atual.estado != "publicando" {
                    return Err(ErroC4::conflito(
                        ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                        "Publicação não está mais no estado publicando.",
                    )
                    .com_regra("C4-15.2.7"));
                }

                let duracao_ms = agora_unix_s
                    .saturating_sub(pub_atual.iniciado_em)
                    .max(0)
                    .saturating_mul(1_000);

                // CAS estrito em `apps_hospedados`: nunca ressuscitar app `parado` ou `arquivado`.
                let upd_app = sqlx::query(
                    "UPDATE apps_hospedados \
                        SET versao_ativa = ?1, \
                            estado = 'no_ar', \
                            erro_sanitizado = '', \
                            publicado_por = ?2, \
                            publicado_em = ?3, \
                            atualizado_em = ?3 \
                      WHERE slug = ?4 AND estado = 'publicando'",
                )
                .bind(pub_atual.versao_num)
                .bind(&pub_atual.iniciado_por)
                .bind(agora_unix_s)
                .bind(&slug)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if upd_app.rows_affected() != 1 {
                    let estado_atual = obter_app_conn(&mut *conn, &slug)
                        .await?
                        .map(|a| a.estado)
                        .unwrap_or_else(|| "ausente".to_owned());
                    let motivo_conflito =
                        format!("conflito_estado_app: esperado=publicando atual={estado_atual}");
                    sqlx::query(
                        "UPDATE apps_publicacoes \
                            SET estado = 'erro', \
                                concluido_em = ?1, \
                                duracao_ms = ?2, \
                                motivo_sanitizado = ?3 \
                          WHERE id = ?4 AND app_slug = ?5 AND estado = 'publicando'",
                    )
                    .bind(agora_unix_s)
                    .bind(duracao_ms)
                    .bind(&motivo_conflito)
                    .bind(&pub_id)
                    .bind(&slug)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;

                    return Ok(ConcluirPublicacaoTx::ConflitoEstado {
                        iniciador: pub_atual.iniciado_por,
                        estado_atual,
                    });
                }

                let upd = sqlx::query(
                    "UPDATE apps_publicacoes \
                        SET estado = 'ok', concluido_em = ?1, duracao_ms = ?2 \
                      WHERE id = ?3 AND app_slug = ?4 AND estado = 'publicando'",
                )
                .bind(agora_unix_s)
                .bind(duracao_ms)
                .bind(&pub_id)
                .bind(&slug)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if upd.rows_affected() != 1 {
                    return Err(ErroC4::conflito(
                        ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                        "Publicação não está mais no estado publicando.",
                    )
                    .com_regra("C4-15.2.7"));
                }

                let versoes_ok: Vec<i64> = sqlx::query_scalar(
                    "SELECT versao_num FROM apps_publicacoes \
                     WHERE app_slug = ?1 AND estado = 'ok' \
                     ORDER BY versao_num DESC",
                )
                .bind(&slug)
                .fetch_all(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                let versoes_mantidas: Vec<i64> = versoes_ok
                    .iter()
                    .copied()
                    .take(VERSOES_MANTIDAS_DISCO)
                    .collect();
                let versoes_remover: Vec<i64> = versoes_ok
                    .iter()
                    .copied()
                    .skip(VERSOES_MANTIDAS_DISCO)
                    .collect();

                let app = obter_app_conn(&mut *conn, &slug).await?.ok_or_else(|| {
                    ErroC4::erro_interno(ERRO_REPOSITORIO_SQLITE, "App não encontrado pós-update.")
                })?;
                let publicacao = sqlx::query_as::<_, PublicacaoAppLinha>(
                    "SELECT id, app_slug, versao_num, estado, manifesto_sha256, manifesto_json, \
                     chaves_faltantes_json, ajudante_op_id, iniciado_por, iniciado_em, \
                     concluido_em, duracao_ms, motivo_sanitizado, cauda_log_sanitizada \
                     FROM apps_publicacoes WHERE id = ?1",
                )
                .bind(&pub_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                emitir_evento_app_estado_conn(
                    &mut *conn,
                    &app.slug,
                    app.area_id.as_deref().unwrap_or(""),
                    &publicacao.iniciado_por,
                    "no_ar",
                    app.versao_ativa,
                    Some(&publicacao.id),
                    None,
                    agora_unix_s,
                )
                .await?;

                Ok(ConcluirPublicacaoTx::Sucesso(Box::new(
                    ResultadoPublicacaoPersistida {
                        app,
                        publicacao,
                        versoes_mantidas,
                        versoes_remover,
                    },
                )))
            })
        })
        .await?;

        match tx_res {
            ConcluirPublicacaoTx::ConflitoEstado {
                iniciador,
                estado_atual,
            } => {
                self.registrar_auditoria(
                    &iniciador,
                    "c4.publicacao",
                    "app.publicacao.conflito",
                    app_slug,
                    &format!("pub_id={publicacao_id} estado_app={estado_atual}"),
                    agora_unix_s,
                )
                .await?;
                Err(ErroC4::conflito(
                    ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                    format!(
                        "App \"{app_slug}\" deixou o estado publicando (estado atual: {estado_atual}); publicação encerrada como erro."
                    ),
                )
                .com_regra("C4-15.2.7"))
            }
            ConcluirPublicacaoTx::Sucesso(res) => {
                let res = *res;
                self.registrar_auditoria(
                    &res.publicacao.iniciado_por,
                    "c4.publicacao",
                    "app.publicacao.ok",
                    &res.app.slug,
                    &format!(
                        "pub_id={} versao_ativa={}",
                        res.publicacao.id, res.app.versao_ativa
                    ),
                    agora_unix_s,
                )
                .await?;

                Ok(res)
            }
        }
    }

    /// Reverte atomicamente uma publicação que falhou na sonda `/saude` (`C4-15.2.7`),
    /// preservando `versao_ativa` anterior saudável (`rollback`) ou marcando `erro` no 1º deploy.
    pub async fn reverter_publicacao_app(
        &self,
        app_slug: &str,
        publicacao_id: &str,
        motivo: &str,
        cauda_log_bruta: &str,
        redator: &RedatorSegredos,
        agora_unix_s: i64,
    ) -> Result<ResultadoRollbackPersistido, ErroC4> {
        enum ReverterPublicacaoTx {
            Sucesso(Box<ResultadoRollbackPersistido>),
            ConflitoEstado {
                iniciador: String,
                estado_atual: String,
            },
        }

        let motivo_limpo = sanitizar_texto_curto(redator, motivo, 240);
        let red_log = redator.redigir(cauda_log_bruta);
        let cauda_sanitizada = cauda_utf8_bytes(&red_log.texto, MAX_CAUDA_LOG_PUBLICACAO_BYTES);

        let slug = app_slug.to_owned();
        let pub_id = publicacao_id.to_owned();
        let motivo_db = motivo_limpo.clone();
        let cauda_db = cauda_sanitizada.to_owned();

        let tx_res = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let Some(app_antes) = obter_app_conn(&mut *conn, &slug).await? else {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                        "App não encontrado para rollback.",
                    )
                    .com_regra("C4-15.2.7"));
                };
                let Some(pub_atual) = sqlx::query_as::<_, PublicacaoAppLinha>(
                    "SELECT id, app_slug, versao_num, estado, manifesto_sha256, manifesto_json, \
                     chaves_faltantes_json, ajudante_op_id, iniciado_por, iniciado_em, \
                     concluido_em, duracao_ms, motivo_sanitizado, cauda_log_sanitizada \
                     FROM apps_publicacoes WHERE id = ?1 AND app_slug = ?2",
                )
                .bind(&pub_id)
                .bind(&slug)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                else {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                        "Publicação não encontrada para rollback.",
                    )
                    .com_regra("C4-15.2.7"));
                };

                if pub_atual.estado != "publicando" {
                    return Err(ErroC4::conflito(
                        ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                        "Publicação já foi concluída ou revertida.",
                    )
                    .com_regra("C4-15.2.7"));
                }

                let duracao_ms = agora_unix_s
                    .saturating_sub(pub_atual.iniciado_em)
                    .max(0)
                    .saturating_mul(1_000);
                let tem_anterior = app_antes.versao_ativa > 0;
                let estado_pub = if tem_anterior { "rollback" } else { "erro" };
                let estado_app = if tem_anterior { "no_ar" } else { "erro" };

                // CAS estrito em `apps_hospedados`: nunca ressuscitar app `parado` ou `arquivado`.
                let upd_app = sqlx::query(
                    "UPDATE apps_hospedados \
                        SET estado = ?1, erro_sanitizado = ?2, atualizado_em = ?3 \
                      WHERE slug = ?4 AND estado = 'publicando'",
                )
                .bind(estado_app)
                .bind(&motivo_db)
                .bind(agora_unix_s)
                .bind(&slug)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if upd_app.rows_affected() != 1 {
                    let motivo_conflito = sanitizar_texto_curto(
                        &RedatorSegredos::novo(),
                        &format!(
                            "conflito_estado_app: esperado=publicando atual={}; {}",
                            app_antes.estado, motivo_db
                        ),
                        240,
                    );
                    sqlx::query(
                        "UPDATE apps_publicacoes \
                            SET estado = 'erro', \
                                concluido_em = ?1, \
                                duracao_ms = ?2, \
                                motivo_sanitizado = ?3, \
                                cauda_log_sanitizada = ?4 \
                          WHERE id = ?5 AND app_slug = ?6 AND estado = 'publicando'",
                    )
                    .bind(agora_unix_s)
                    .bind(duracao_ms)
                    .bind(&motivo_conflito)
                    .bind(&cauda_db)
                    .bind(&pub_id)
                    .bind(&slug)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;

                    return Ok(ReverterPublicacaoTx::ConflitoEstado {
                        iniciador: pub_atual.iniciado_por,
                        estado_atual: app_antes.estado,
                    });
                }

                let upd = sqlx::query(
                    "UPDATE apps_publicacoes \
                        SET estado = ?1, \
                            concluido_em = ?2, \
                            duracao_ms = ?3, \
                            motivo_sanitizado = ?4, \
                            cauda_log_sanitizada = ?5 \
                      WHERE id = ?6 AND app_slug = ?7 AND estado = 'publicando'",
                )
                .bind(estado_pub)
                .bind(agora_unix_s)
                .bind(duracao_ms)
                .bind(&motivo_db)
                .bind(&cauda_db)
                .bind(&pub_id)
                .bind(&slug)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if upd.rows_affected() != 1 {
                    return Err(ErroC4::conflito(
                        ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                        "Publicação já foi concluída ou revertida.",
                    )
                    .com_regra("C4-15.2.7"));
                }

                let app = obter_app_conn(&mut *conn, &slug).await?.ok_or_else(|| {
                    ErroC4::erro_interno(
                        ERRO_REPOSITORIO_SQLITE,
                        "App não encontrado pós-rollback.",
                    )
                })?;
                let publicacao = sqlx::query_as::<_, PublicacaoAppLinha>(
                    "SELECT id, app_slug, versao_num, estado, manifesto_sha256, manifesto_json, \
                     chaves_faltantes_json, ajudante_op_id, iniciado_por, iniciado_em, \
                     concluido_em, duracao_ms, motivo_sanitizado, cauda_log_sanitizada \
                     FROM apps_publicacoes WHERE id = ?1",
                )
                .bind(&pub_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                emitir_evento_app_estado_conn(
                    &mut *conn,
                    &app.slug,
                    app.area_id.as_deref().unwrap_or(""),
                    &publicacao.iniciado_por,
                    &app.estado,
                    app.versao_ativa,
                    Some(&publicacao.id),
                    Some(&motivo_db),
                    agora_unix_s,
                )
                .await?;

                Ok(ReverterPublicacaoTx::Sucesso(Box::new(
                    ResultadoRollbackPersistido {
                        versao_restaurada: if tem_anterior {
                            Some(app.versao_ativa)
                        } else {
                            None
                        },
                        app,
                        publicacao,
                    },
                )))
            })
        })
        .await?;

        match tx_res {
            ReverterPublicacaoTx::ConflitoEstado {
                iniciador,
                estado_atual,
            } => {
                self.registrar_auditoria(
                    &iniciador,
                    "c4.publicacao",
                    "app.publicacao.conflito",
                    app_slug,
                    &format!("pub_id={publicacao_id} estado_app={estado_atual}"),
                    agora_unix_s,
                )
                .await?;
                Err(ErroC4::conflito(
                    ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                    format!(
                        "App \"{app_slug}\" deixou o estado publicando (estado atual: {estado_atual}); publicação encerrada como erro."
                    ),
                )
                .com_regra("C4-15.2.7"))
            }
            ReverterPublicacaoTx::Sucesso(res) => {
                let res = *res;
                self.registrar_auditoria(
                    &res.publicacao.iniciado_por,
                    "c4.publicacao",
                    "app.publicacao.rollback",
                    &res.app.slug,
                    &format!(
                        "pub_id={} estado={} versao_ativa={} motivo={}",
                        res.publicacao.id,
                        res.publicacao.estado,
                        res.app.versao_ativa,
                        motivo_limpo
                    ),
                    agora_unix_s,
                )
                .await?;

                Ok(res)
            }
        }
    }

    /// Alterna atomicamente (`BEGIN IMMEDIATE`) `versao_ativa` para uma versão anterior com
    /// `estado = 'ok'` preservando o histórico imutável de publicações (`C4-15`).
    pub async fn alternar_versao_ativa_rollback(
        &self,
        app_slug: &str,
        versao_destino: i64,
        motivo: &str,
        ator_pessoa: &str,
        agora_unix_s: i64,
    ) -> Result<AppHospedadoLinha, ErroC4> {
        if versao_destino < 1 {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                "versao_destino deve ser >= 1.",
            )
            .com_regra("C4-15"));
        }
        let redator = RedatorSegredos::novo();
        let motivo_limpo = sanitizar_texto_curto(&redator, motivo, 240);
        let slug = app_slug.to_owned();
        let ator = ator_pessoa.to_owned();
        let motivo_db = motivo_limpo.clone();

        let (app, versao_anterior) = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let Some(atual) = obter_app_conn(&mut *conn, &slug).await? else {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                        "App não encontrado.",
                    )
                    .com_regra("C4-15"));
                };
                if atual.estado == "publicando"
                    || existe_publicacao_em_curso_conn(&mut *conn, &slug).await?
                {
                    return Err(ErroC4::conflito(
                        ERRO_APP_PUBLICACAO_EM_CURSO,
                        "Não é possível alternar versão enquanto há publicação em curso.",
                    )
                    .com_regra("C4-15.1"));
                }
                if atual.estado == "arquivado" {
                    return Err(ErroC4::conflito(
                        ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                        "Não é possível fazer rollback em app arquivado/excluído.",
                    )
                    .com_regra("C4-16.2"));
                }
                let alvo_existe: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM apps_publicacoes \
                     WHERE app_slug = ?1 AND versao_num = ?2 AND estado = 'ok'",
                )
                .bind(&slug)
                .bind(versao_destino)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                if alvo_existe == 0 {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                        "Versão de destino não existe ou não foi concluída com sucesso.",
                    )
                    .com_regra("C4-15.2.7"));
                }

                let upd = sqlx::query(
                    "UPDATE apps_hospedados \
                        SET versao_ativa = ?1, \
                            estado = 'no_ar', \
                            erro_sanitizado = ?2, \
                            publicado_por = ?3, \
                            publicado_em = ?4, \
                            atualizado_em = ?4 \
                      WHERE slug = ?5 AND estado NOT IN ('publicando', 'arquivado')",
                )
                .bind(versao_destino)
                .bind(&motivo_db)
                .bind(&ator)
                .bind(agora_unix_s)
                .bind(&slug)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if upd.rows_affected() != 1 {
                    return Err(ErroC4::conflito(
                        ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                        "Estado do app impede rollback manual.",
                    )
                    .com_regra("C4-16.2"));
                }

                let atualizado = obter_app_conn(&mut *conn, &slug).await?.ok_or_else(|| {
                    ErroC4::erro_interno(
                        ERRO_REPOSITORIO_SQLITE,
                        "App não encontrado pós-rollback.",
                    )
                })?;
                emitir_evento_app_estado_conn(
                    &mut *conn,
                    &atualizado.slug,
                    atualizado.area_id.as_deref().unwrap_or(""),
                    &ator,
                    "no_ar",
                    atualizado.versao_ativa,
                    None,
                    Some(&motivo_db),
                    agora_unix_s,
                )
                .await?;
                Ok((atualizado, atual.versao_ativa))
            })
        })
        .await?;

        self.registrar_auditoria(
            ator_pessoa,
            "c4.publicacao",
            "app.versao.rollback",
            &app.slug,
            &format!(
                "de_versao={} para_versao={} motivo={}",
                versao_anterior, app.versao_ativa, motivo_limpo
            ),
            agora_unix_s,
        )
        .await?;

        Ok(app)
    }

    pub async fn listar_publicacoes_app(
        &self,
        app_slug: &str,
        limite: i64,
    ) -> Result<Vec<PublicacaoAppLinha>, ErroC4> {
        sqlx::query_as::<_, PublicacaoAppLinha>(
            "SELECT id, app_slug, versao_num, estado, manifesto_sha256, manifesto_json, \
             chaves_faltantes_json, ajudante_op_id, iniciado_por, iniciado_em, concluido_em, \
             duracao_ms, motivo_sanitizado, cauda_log_sanitizada \
             FROM apps_publicacoes WHERE app_slug = ?1 \
             ORDER BY versao_num DESC LIMIT ?2",
        )
        .bind(app_slug)
        .bind(limite.clamp(1, 200))
        .fetch_all(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)
    }

    /// Para um app preservando código, dados e histórico, revogando sessões, bilhetes e vínculos
    /// MCP ativos atomicamente (`C4-16.1`).
    pub async fn parar_app(
        &self,
        app_slug: &str,
        ator_pessoa: &str,
        agora_unix_s: i64,
    ) -> Result<ResultadoRevogacaoLote, ErroC4> {
        let slug = app_slug.to_owned();
        let ator = ator_pessoa.to_owned();
        let revogacao = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let Some(app) = obter_app_conn(&mut *conn, &slug).await? else {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_APP_MANIFESTO_INVALIDO,
                        format!("App \"{slug}\" não encontrado."),
                    )
                    .com_regra("C4-16.1"));
                };
                if app.estado == "publicando"
                    || existe_publicacao_em_curso_conn(&mut *conn, &slug).await?
                {
                    return Err(ErroC4::conflito(
                        ERRO_APP_PUBLICACAO_EM_CURSO,
                        "Não é possível parar app enquanto há publicação em curso.",
                    )
                    .com_regra("C4-15.1"));
                }
                if app.estado == "arquivado" {
                    return Err(ErroC4::conflito(
                        ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                        "Não é possível parar app arquivado/excluído.",
                    )
                    .com_regra("C4-16.2"));
                }

                let upd = sqlx::query(
                    "UPDATE apps_hospedados \
                        SET estado = 'parado', atualizado_em = ?1 \
                      WHERE slug = ?2 AND estado NOT IN ('publicando', 'arquivado')",
                )
                .bind(agora_unix_s)
                .bind(&slug)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if upd.rows_affected() != 1 {
                    return Err(ErroC4::conflito(
                        ERRO_APP_PUBLICACAO_EM_CURSO,
                        "Estado do app impediu parada atômica.",
                    )
                    .com_regra("C4-15.1"));
                }

                let sess = sqlx::query(
                    "UPDATE apps_sessoes SET revogada_em = ?1 \
                      WHERE tipo_alvo = 'app' AND alvo_slug = ?2 AND revogada_em IS NULL",
                )
                .bind(agora_unix_s)
                .bind(&slug)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                .rows_affected();

                let bilh = sqlx::query(
                    "UPDATE bilhetes_app SET revogado_em = ?1 \
                      WHERE tipo_alvo = 'app' AND alvo_slug = ?2 \
                        AND consumido_em IS NULL AND revogado_em IS NULL",
                )
                .bind(agora_unix_s)
                .bind(&slug)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                .rows_affected();

                sqlx::query(
                    "UPDATE apps_mcp_vinculos SET revogado_em = ?1 \
                      WHERE app_slug = ?2 AND revogado_em IS NULL",
                )
                .bind(agora_unix_s)
                .bind(&slug)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                emitir_evento_app_estado_conn(
                    &mut *conn,
                    &slug,
                    app.area_id.as_deref().unwrap_or(""),
                    &ator,
                    "parado",
                    app.versao_ativa,
                    None,
                    None,
                    agora_unix_s,
                )
                .await?;

                Ok(ResultadoRevogacaoLote {
                    sessoes_revogadas: sess,
                    bilhetes_revogados: bilh,
                })
            })
        })
        .await?;

        self.registrar_auditoria(
            ator_pessoa,
            "c4.ciclo_vida",
            "app.parar",
            app_slug,
            &format!(
                "sessoes_revogadas={} bilhetes_revogados={}",
                revogacao.sessoes_revogadas, revogacao.bilhetes_revogados
            ),
            agora_unix_s,
        )
        .await?;

        Ok(revogacao)
    }

    // ── C. Permissões, `so_apps`, Atalhos, Manuais e Fixados (`C4-12`, `C4-19`) ─────────────

    /// Define acesso base em `pessoas_apps_acesso` e papel customizado opcional em
    /// `apps_papeis_pessoa` (`C4-12`). Ao revogar (`sem_acesso`), derruba atomicamente sessões,
    /// bilhetes e vínculos MCP da pessoa naquele app.
    pub async fn definir_acesso_app_pessoa(
        &self,
        app_slug: &str,
        pessoa: &str,
        papel_base: PapelBaseApp,
        papel_custom: Option<&str>,
        concedido_por: &str,
        agora_unix_s: i64,
    ) -> Result<ResultadoRevogacaoLote, ErroC4> {
        if !validar_slug_com_max(app_slug, 32) {
            return Err(
                ErroC4::entrada_invalida(ERRO_APP_ACESSO_NEGADO, "Slug de app inválido.")
                    .com_regra("C4-12"),
            );
        }
        if papel_base == PapelBaseApp::SemAcesso && papel_custom.is_some() {
            return Err(ErroC4::proibido(
                ERRO_APP_ACESSO_NEGADO,
                "Papel customizado proibido quando papel_app == sem_acesso.",
            )
            .com_regra("C4-12.1"));
        }

        let slug = app_slug.to_owned();
        let alvo_pessoa = pessoa.to_owned();
        let papel_custom_opt = papel_custom.map(str::to_owned);
        let concedente = concedido_por.to_owned();

        let revogacao = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let app_opt = obter_app_conn(&mut *conn, &slug).await?;
                let manual_existe: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM apps_manuais WHERE slug = ?1")
                        .bind(&slug)
                        .fetch_one(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                if app_opt.is_none() && manual_existe == 0 {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_APP_ACESSO_NEGADO,
                        format!("App \"{slug}\" não encontrado."),
                    )
                    .com_regra("C4-12"));
                }

                if let Some(ref pc) = papel_custom_opt {
                    let Some(ref app) = app_opt else {
                        return Err(ErroC4::entrada_invalida(
                            ERRO_APP_ACESSO_NEGADO,
                            "Papel customizado só é suportado para apps hospedados.",
                        )
                        .com_regra("C4-12.1"));
                    };
                    let papeis: Vec<String> =
                        serde_json::from_str(&app.papeis_json).map_err(|_| {
                            ErroC4::erro_interno(
                                ERRO_REPOSITORIO_SQLITE,
                                "papeis_json inválido em apps_hospedados.",
                            )
                        })?;
                    if !papeis.iter().any(|p| p == pc) {
                        return Err(ErroC4::entrada_invalida(
                            ERRO_APP_ACESSO_NEGADO,
                            format!("Papel customizado \"{pc}\" não consta no manifesto do app."),
                        )
                        .com_regra("C4-12.1"));
                    }
                }

                sqlx::query(
                    "INSERT INTO pessoas_apps_acesso ( \
                         pessoa, app_slug, papel_app, concedido_por, concedido_em, atualizado_em \
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?5) \
                     ON CONFLICT(pessoa, app_slug) DO UPDATE SET \
                         papel_app = excluded.papel_app, \
                         concedido_por = excluded.concedido_por, \
                         atualizado_em = excluded.atualizado_em",
                )
                .bind(&alvo_pessoa)
                .bind(&slug)
                .bind(papel_base.as_str())
                .bind(&concedente)
                .bind(agora_unix_s)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if papel_base == PapelBaseApp::SemAcesso {
                    let sess = sqlx::query(
                        "UPDATE apps_sessoes SET revogada_em = ?1 \
                          WHERE tipo_alvo = 'app' AND alvo_slug = ?2 AND pessoa = ?3 \
                            AND revogada_em IS NULL",
                    )
                    .bind(agora_unix_s)
                    .bind(&slug)
                    .bind(&alvo_pessoa)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?
                    .rows_affected();

                    let bilh = sqlx::query(
                        "UPDATE bilhetes_app SET revogado_em = ?1 \
                          WHERE tipo_alvo = 'app' AND alvo_slug = ?2 AND pessoa = ?3 \
                            AND consumido_em IS NULL AND revogado_em IS NULL",
                    )
                    .bind(agora_unix_s)
                    .bind(&slug)
                    .bind(&alvo_pessoa)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?
                    .rows_affected();

                    sqlx::query(
                        "UPDATE apps_mcp_vinculos SET revogado_em = ?1 \
                          WHERE app_slug = ?2 AND pessoa = ?3 AND revogado_em IS NULL",
                    )
                    .bind(agora_unix_s)
                    .bind(&slug)
                    .bind(&alvo_pessoa)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;

                    return Ok(ResultadoRevogacaoLote {
                        sessoes_revogadas: sess,
                        bilhetes_revogados: bilh,
                    });
                }

                if let Some(ref pc) = papel_custom_opt {
                    sqlx::query(
                        "INSERT INTO apps_papeis_pessoa ( \
                             app_slug, pessoa, papel_custom, atualizado_por, atualizado_em \
                         ) VALUES (?1, ?2, ?3, ?4, ?5) \
                         ON CONFLICT(app_slug, pessoa) DO UPDATE SET \
                             papel_custom = excluded.papel_custom, \
                             atualizado_por = excluded.atualizado_por, \
                             atualizado_em = excluded.atualizado_em",
                    )
                    .bind(&slug)
                    .bind(&alvo_pessoa)
                    .bind(pc)
                    .bind(&concedente)
                    .bind(agora_unix_s)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                } else {
                    sqlx::query(
                        "DELETE FROM apps_papeis_pessoa WHERE app_slug = ?1 AND pessoa = ?2",
                    )
                    .bind(&slug)
                    .bind(&alvo_pessoa)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                }

                Ok(ResultadoRevogacaoLote {
                    sessoes_revogadas: 0,
                    bilhetes_revogados: 0,
                })
            })
        })
        .await?;

        self.registrar_auditoria(
            concedido_por,
            "c4.acesso",
            "app.acesso.definir",
            app_slug,
            &format!(
                "pessoa={} papel_base={} papel_custom={} sessoes_revogadas={}",
                pessoa,
                papel_base.as_str(),
                papel_custom.unwrap_or("-"),
                revogacao.sessoes_revogadas
            ),
            agora_unix_s,
        )
        .await?;

        Ok(revogacao)
    }

    /// E-mail, nome e papel da conta para a identidade assinada que o proxy manda ao app
    /// (`C4-11.2` e o cabeçalho de identidade de compatibilidade dos apps). `None` quando a conta não
    /// existe ou não está `ativa`.
    pub async fn conta_para_identidade(
        &self,
        pessoa: &str,
    ) -> Result<Option<ContaIdentidadeApp>, ErroC4> {
        let linha: Option<LinhaContaIdentidade> = sqlx::query_as(
            "SELECT email, nome, papel, usuario_so, uid_so FROM auth_contas \
             WHERE pessoa = ?1 AND estado = 'ativa'",
        )
        .bind(pessoa)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)?;
        match linha {
            Some((email, nome, papel, usuario_so, uid_so)) => Ok(Some(ContaIdentidadeApp {
                email,
                nome,
                papel: parsear_papel_conta(&papel)?,
                usuario_so,
                uid_so,
            })),
            None => Ok(None),
        }
    }

    /// Resolve o `papel_app` efetivo de uma pessoa num app usando o motor determinístico puro
    /// [`resolver_papel_app`] sobre o estado real em `nucleo.db` (`C4-12.2`).
    pub async fn resolver_acesso_app_efetivo(
        &self,
        app_slug: &str,
        pessoa: &str,
    ) -> Result<String, ErroC4> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sqlx)?;
        resolver_acesso_app_conn(&mut conn, app_slug, pessoa).await
    }

    /// Lista os slugs autorizados (entre `apps_hospedados` e `apps_manuais`) para uma pessoa,
    /// impondo default-deny absoluto para contas `so_apps` (`C4-12`, `C4-19.4`).
    pub async fn listar_apps_autorizados_pessoa(
        &self,
        pessoa: &str,
    ) -> Result<Vec<String>, ErroC4> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sqlx)?;
        listar_apps_autorizados_conn(&mut conn, pessoa).await
    }

    /// Cria ou atualiza um atalho respeitando o teto rígido de `100` atalhos por instalação,
    /// `W-2`/`R12` e compatibilidade `ON CONFLICT DO UPDATE` na 100ª linha (`C4-19.1`).
    #[allow(clippy::too_many_arguments)]
    pub async fn salvar_atalho(
        &self,
        id: &str,
        entrada: &EntradaAtalhoApp,
        icone_rel: Option<&str>,
        ordem: i64,
        criado_por: &str,
        dominios_nucleo: &DominiosHospedagemValidados,
        ips_resolvidos_se_externo: Option<&[IpAddr]>,
        agora_unix_s: i64,
    ) -> Result<AtalhoAppLinha, ErroC4> {
        if id.trim().is_empty() || id.len() > 128 || tem_controle_ou_m73(id) {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANIFESTO_INVALIDO,
                "id de atalho inválido.",
            )
            .com_regra("C4-19.1"));
        }
        let id_owned = id.to_owned();
        let entrada_clone = entrada.clone();
        let icone_owned = icone_rel.map(str::to_owned);
        let criador = criado_por.to_owned();
        let dom_clone = dominios_nucleo.clone();
        let ips_opt = ips_resolvidos_se_externo.map(|s| s.to_vec());

        em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let existe: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM apps_atalhos WHERE id = ?1")
                        .bind(&id_owned)
                        .fetch_one(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM apps_atalhos")
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                let total_usize = usize::try_from(total).unwrap_or(usize::MAX);

                let validado = validar_atalho_app(
                    &entrada_clone,
                    total_usize,
                    existe > 0,
                    &dom_clone,
                    ips_opt.as_deref(),
                )?;

                let tipo_str = match validado.tipo {
                    TipoAtalhoApp::PaginaEstatica => "pagina_estatica",
                    TipoAtalhoApp::UrlExterna => "url_externa",
                };

                sqlx::query(
                    "INSERT INTO apps_atalhos ( \
                         id, nome, descricao, tipo, destino, icone_rel, ordem, \
                         criado_por, criado_em, atualizado_em \
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9) \
                     ON CONFLICT(id) DO UPDATE SET \
                         nome = excluded.nome, \
                         descricao = excluded.descricao, \
                         tipo = excluded.tipo, \
                         destino = excluded.destino, \
                         icone_rel = excluded.icone_rel, \
                         ordem = excluded.ordem, \
                         atualizado_em = excluded.atualizado_em",
                )
                .bind(&id_owned)
                .bind(&validado.nome)
                .bind(&validado.descricao)
                .bind(tipo_str)
                .bind(&validado.destino_normalizado)
                .bind(&icone_owned)
                .bind(ordem)
                .bind(&criador)
                .bind(agora_unix_s)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                sqlx::query_as::<_, AtalhoAppLinha>(
                    "SELECT id, nome, descricao, tipo, destino, icone_rel, ordem, \
                     criado_por, criado_em, atualizado_em \
                     FROM apps_atalhos WHERE id = ?1",
                )
                .bind(&id_owned)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)
            })
        })
        .await
    }

    pub async fn listar_atalhos(&self) -> Result<Vec<AtalhoAppLinha>, ErroC4> {
        sqlx::query_as::<_, AtalhoAppLinha>(
            "SELECT id, nome, descricao, tipo, destino, icone_rel, ordem, \
             criado_por, criado_em, atualizado_em \
             FROM apps_atalhos ORDER BY ordem ASC, id ASC",
        )
        .fetch_all(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)
    }

    pub async fn remover_atalho(&self, id: &str) -> Result<bool, ErroC4> {
        let res = sqlx::query("DELETE FROM apps_atalhos WHERE id = ?1")
            .bind(id)
            .execute(&self.nucleo)
            .await
            .map_err(mapear_erro_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    /// Registra app manual administrativo (`APP-55`, `C4-19.2`), respeitando unicidade de slug e
    /// porta loopback contra `apps_hospedados`, `publicados` e outros `apps_manuais`.
    pub async fn registrar_app_manual(
        &self,
        cfg: &ConfigAppManual,
        segredo_hmac_enc: Option<&str>,
        agora_unix_s: i64,
    ) -> Result<AppManualLinha, ErroC4> {
        if let Some(enc) = segredo_hmac_enc
            && !enc.starts_with("v2:")
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANUAL_INVALIDO,
                "segredo_hmac_enc deve estar cifrado no formato v2:.",
            )
            .com_regra("C4-19.2"));
        }

        let cfg_clone = cfg.clone();
        let segredo_owned = segredo_hmac_enc.map(str::to_owned);

        em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let slugs_hosp: Vec<String> =
                    sqlx::query_scalar("SELECT slug FROM apps_hospedados")
                        .fetch_all(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                let slugs_pub: Vec<String> = sqlx::query_scalar("SELECT slug FROM publicados")
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                let mut slugs_existentes = slugs_hosp;
                slugs_existentes.extend(slugs_pub);

                let portas_em_uso =
                    coletar_portas_em_uso_conn(&mut *conn, Some(&cfg_clone.slug)).await?;
                let _validado = validar_app_manual(&cfg_clone, &slugs_existentes, &portas_em_uso)?;

                sqlx::query(
                    "INSERT INTO apps_manuais ( \
                         slug, titulo, descricao, upstream_url, strip_prefix, acesso_padrao, \
                         segredo_hmac_enc, websocket_habilitado, ativo, atualizado_em \
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9) \
                     ON CONFLICT(slug) DO UPDATE SET \
                         titulo = excluded.titulo, \
                         descricao = excluded.descricao, \
                         upstream_url = excluded.upstream_url, \
                         strip_prefix = excluded.strip_prefix, \
                         acesso_padrao = excluded.acesso_padrao, \
                         segredo_hmac_enc = excluded.segredo_hmac_enc, \
                         websocket_habilitado = excluded.websocket_habilitado, \
                         ativo = excluded.ativo, \
                         atualizado_em = excluded.atualizado_em",
                )
                .bind(&cfg_clone.slug)
                .bind(&cfg_clone.titulo)
                .bind(&cfg_clone.descricao)
                .bind(&cfg_clone.upstream_url)
                .bind(i64::from(cfg_clone.strip_prefix))
                .bind(acesso_padrao_str(cfg_clone.acesso_padrao))
                .bind(&segredo_owned)
                .bind(i64::from(cfg_clone.websocket_habilitado))
                .bind(agora_unix_s)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                sqlx::query_as::<_, AppManualLinha>(
                    "SELECT slug, titulo, descricao, upstream_url, strip_prefix, acesso_padrao, \
                     websocket_habilitado, ativo, atualizado_em \
                     FROM apps_manuais WHERE slug = ?1",
                )
                .bind(&cfg_clone.slug)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)
            })
        })
        .await
    }

    /// Salva atomicamente os apps fixados por pessoa (`apps_fixados_pessoa` · `C4-19.4`, `C4-12.4`),
    /// cobrindo tanto `apps_hospedados` quanto `apps_manuais` e aplicando a guarda `so_apps`.
    pub async fn salvar_fixados_pessoa(
        &self,
        pessoa: &str,
        escopo_aparelho: Option<EscopoAparelho>,
        slugs_solicitados: &[String],
        agora_unix_s: i64,
    ) -> Result<Vec<String>, ErroC4> {
        let pessoa_owned = pessoa.to_owned();
        let slugs_owned = slugs_solicitados.to_vec();

        em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let conta = carregar_conta_conn(&mut *conn, &pessoa_owned).await?;
                if conta.estado != "ativa" {
                    return Err(ErroC4::nao_autenticado(
                        ERRO_ACESSO_NAO_AUTENTICADO,
                        "Conta inativa ou suspensa.",
                    )
                    .com_regra("C4-12.2.1"));
                }
                let escopo_conta = parsear_escopo_acesso(&conta.escopo_acesso)?;
                let autorizados = listar_apps_autorizados_conn(&mut *conn, &pessoa_owned).await?;

                let mut existentes: Vec<String> =
                    sqlx::query_scalar("SELECT slug FROM apps_hospedados")
                        .fetch_all(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                let manuais: Vec<String> = sqlx::query_scalar("SELECT slug FROM apps_manuais")
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                existentes.extend(manuais);

                let normalizados = validar_fixados_pessoa(
                    escopo_conta,
                    escopo_aparelho,
                    &slugs_owned,
                    &autorizados,
                    &existentes,
                )?;

                sqlx::query("DELETE FROM apps_fixados_pessoa WHERE pessoa = ?1")
                    .bind(&pessoa_owned)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;

                for (idx, slug) in normalizados.iter().enumerate() {
                    let ordem = i64::try_from(idx).unwrap_or(i64::MAX);
                    sqlx::query(
                        "INSERT INTO apps_fixados_pessoa (pessoa, app_slug, ordem, atualizado_em) \
                         VALUES (?1, ?2, ?3, ?4)",
                    )
                    .bind(&pessoa_owned)
                    .bind(slug)
                    .bind(ordem)
                    .bind(agora_unix_s)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                }

                Ok(normalizados)
            })
        })
        .await
    }

    pub async fn listar_fixados_pessoa(&self, pessoa: &str) -> Result<Vec<String>, ErroC4> {
        sqlx::query_scalar(
            "SELECT app_slug FROM apps_fixados_pessoa WHERE pessoa = ?1 ORDER BY ordem ASC",
        )
        .bind(pessoa)
        .fetch_all(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)
    }

    // ── D. Confirmações de despublicação/exclusão em 2 passos (`C4-16.2`) ───────────────────

    /// Passo 1 (`POST /api/v1/apps/{slug}/apagar/preparar`): gera código CSPRNG de `128 bits` e
    /// persiste exclusivamente `SHA-256(codigo)` e `desafio_n3_hash_passo1` (`TTL = 900 s`).
    #[allow(clippy::too_many_arguments)]
    pub async fn preparar_exclusao_app(
        &self,
        app_slug: &str,
        ator_pessoa: &str,
        apagar_dados: bool,
        timers_ativos_qtd: usize,
        nivel3_validado: bool,
        desafio_n3_hash_passo1: &str,
        agora_unix_s: i64,
    ) -> Result<ConfirmacaoDespublicacaoEmitida, ErroC4> {
        let emitida = preparar_exclusao_app_com_desafio_n3(
            app_slug,
            ator_pessoa,
            apagar_dados,
            timers_ativos_qtd,
            nivel3_validado,
            desafio_n3_hash_passo1,
            agora_unix_s,
        )?;
        let resumo_json = serializar_json(&emitida.registro.resumo_impacto)?;
        let slug = app_slug.to_owned();
        let codigo_hash = emitida.registro.codigo_hash_sha256.clone();
        let ator = ator_pessoa.to_owned();
        let n3_p1 = desafio_n3_hash_passo1.to_owned();
        let criado_em = emitida.registro.criado_em;
        let expira_em = emitida.registro.expira_em;

        em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let existe: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM apps_hospedados WHERE slug = ?1")
                        .bind(&slug)
                        .fetch_one(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                if existe == 0 {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_APP_CONFIRMACAO_INVALIDA,
                        format!("App \"{slug}\" não encontrado."),
                    )
                    .com_regra("C4-16.2"));
                }

                sqlx::query(
                    "INSERT INTO apps_despublicacao_confirmacoes ( \
                         codigo_hash, app_slug, pessoa, apagar_dados, resumo_json, \
                         desafio_n3_hash_passo1, criado_em, expira_em \
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )
                .bind(&codigo_hash)
                .bind(&slug)
                .bind(&ator)
                .bind(i64::from(apagar_dados))
                .bind(&resumo_json)
                .bind(&n3_p1)
                .bind(criado_em)
                .bind(expira_em)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                Ok(())
            })
        })
        .await?;

        self.registrar_auditoria(
            ator_pessoa,
            "c4.exclusao",
            "app.exclusao.preparar",
            app_slug,
            &format!("apagar_dados={apagar_dados} expira_em={expira_em}"),
            agora_unix_s,
        )
        .await?;

        Ok(emitida)
    }

    /// Passo 2 (`DELETE /api/v1/apps/{slug}`): consumo CAS atômico (`WHERE consumido_em IS NULL
    /// AND expira_em > ?`) validando `desafio_n3_hash` distinto do passo 1 e revogando sessões.
    pub async fn confirmar_exclusao_app(
        &self,
        app_slug: &str,
        ator_pessoa: &str,
        req: &RequisicaoConfirmarExclusao,
        id_operacao: &str,
        agora_unix_s: i64,
    ) -> Result<PlanoExclusaoApp, ErroC4> {
        if !req.nivel3_validado || !eh_hex_minusculo_exato(&req.desafio_n3_hash, 64) {
            return Err(ErroC4::proibido(
                ERRO_ACESSO_NIVEL3_OBRIGATORIO,
                "Confirmação de exclusão exige novo desafio Nível 3 administrativo.",
            )
            .com_regra("C4-16.2"));
        }

        let codigo_hash = sha256_hex(req.confirmacao_codigo.as_bytes());
        let slug = app_slug.to_owned();
        let ator = ator_pessoa.to_owned();
        let req_clone = req.clone();
        let op_id = id_operacao.to_owned();

        let plano = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let Some(row) = sqlx::query_as::<_, DespubConfirmacaoSql>(
                    "SELECT codigo_hash, app_slug, pessoa, apagar_dados, resumo_json, \
                     desafio_n3_hash_passo1, criado_em, expira_em, consumido_em \
                     FROM apps_despublicacao_confirmacoes WHERE codigo_hash = ?1",
                )
                .bind(&codigo_hash)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                else {
                    return Err(ErroC4::entrada_invalida(
                        ERRO_APP_CONFIRMACAO_INVALIDA,
                        "Código de confirmação inválido ou inexistente.",
                    )
                    .com_regra("C4-16.2"));
                };

                let resumo: ResumoImpactoExclusao = serde_json::from_str(&row.resumo_json)
                    .map_err(|_| {
                        ErroC4::erro_interno(
                            ERRO_REPOSITORIO_SQLITE,
                            "resumo_json inválido em apps_despublicacao_confirmacoes.",
                        )
                    })?;

                let mut reg = RegistroConfirmacaoDespublicacao {
                    codigo_hash_sha256: row.codigo_hash,
                    app_slug: row.app_slug,
                    ator_pessoa: row.pessoa,
                    apagar_dados: row.apagar_dados != 0,
                    resumo_impacto: resumo,
                    criado_em: row.criado_em,
                    expira_em: row.expira_em,
                    consumido_em: row.consumido_em,
                    desafio_n3_hash_passo1: row.desafio_n3_hash_passo1,
                };

                // Validação completa de domínio (incluindo recusa de reuso do N3 do passo 1).
                let plano = validar_confirmar_exclusao_app_puro(
                    &mut reg,
                    &slug,
                    &ator,
                    &req_clone,
                    &op_id,
                    agora_unix_s,
                )?;

                // Impede exclusão enquanto há publicação em curso (antes de consumir o código).
                let Some(app_atual) = obter_app_conn(&mut *conn, &slug).await? else {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_APP_CONFIRMACAO_INVALIDA,
                        format!("App \"{slug}\" não encontrado."),
                    )
                    .com_regra("C4-16.2"));
                };
                if app_atual.estado == "publicando"
                    || existe_publicacao_em_curso_conn(&mut *conn, &slug).await?
                {
                    return Err(ErroC4::conflito(
                        ERRO_APP_PUBLICACAO_EM_CURSO,
                        "Não é possível excluir app enquanto há publicação em curso.",
                    )
                    .com_regra("C4-15.1"));
                }

                // CAS atômico único no SQLite.
                let upd = sqlx::query(
                    "UPDATE apps_despublicacao_confirmacoes \
                        SET consumido_em = ?1 \
                      WHERE codigo_hash = ?2 \
                        AND app_slug = ?3 \
                        AND pessoa = ?4 \
                        AND apagar_dados = ?5 \
                        AND consumido_em IS NULL \
                        AND criado_em <= ?1 \
                        AND expira_em > ?1 \
                        AND (desafio_n3_hash_passo1 IS NULL OR desafio_n3_hash_passo1 != ?6)",
                )
                .bind(agora_unix_s)
                .bind(&codigo_hash)
                .bind(&slug)
                .bind(&ator)
                .bind(i64::from(req_clone.apagar_dados))
                .bind(&req_clone.desafio_n3_hash)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if upd.rows_affected() != 1 {
                    return Err(ErroC4::conflito(
                        ERRO_APP_CONFIRMACAO_REUTILIZADA,
                        "Código de confirmação já consumido ou inválido.",
                    )
                    .com_regra("C4-16.2"));
                }

                let area_id = app_atual.area_id;
                // O UPDATE abaixo não zera `versao_ativa`: o evento leva a da linha, como
                // `parar_app` e `concluir_publicacao_app` (DeepSeek 1214 #39).
                let versao_ativa = app_atual.versao_ativa;

                // Revoga sessões, bilhetes e vínculos MCP do app e arquiva registro operacional.
                sqlx::query(
                    "UPDATE apps_sessoes SET revogada_em = ?1 \
                      WHERE tipo_alvo = 'app' AND alvo_slug = ?2 AND revogada_em IS NULL",
                )
                .bind(agora_unix_s)
                .bind(&slug)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                sqlx::query(
                    "UPDATE bilhetes_app SET revogado_em = ?1 \
                      WHERE tipo_alvo = 'app' AND alvo_slug = ?2 \
                        AND consumido_em IS NULL AND revogado_em IS NULL",
                )
                .bind(agora_unix_s)
                .bind(&slug)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                sqlx::query(
                    "UPDATE apps_mcp_vinculos SET revogado_em = ?1 \
                      WHERE app_slug = ?2 AND revogado_em IS NULL",
                )
                .bind(agora_unix_s)
                .bind(&slug)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                let upd_app = sqlx::query(
                    "UPDATE apps_hospedados \
                        SET estado = 'arquivado', dados_retidos_ate = ?1, atualizado_em = ?2 \
                      WHERE slug = ?3 AND estado != 'publicando'",
                )
                .bind(plano.dados_retidos_ate)
                .bind(agora_unix_s)
                .bind(&slug)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if upd_app.rows_affected() != 1 {
                    return Err(ErroC4::conflito(
                        ERRO_APP_PUBLICACAO_EM_CURSO,
                        "Não é possível excluir app enquanto há publicação em curso.",
                    )
                    .com_regra("C4-15.1"));
                }

                emitir_evento_app_estado_conn(
                    &mut *conn,
                    &slug,
                    area_id.as_deref().unwrap_or(""),
                    &ator,
                    "arquivado",
                    versao_ativa,
                    None,
                    None,
                    agora_unix_s,
                )
                .await?;

                Ok(plano)
            })
        })
        .await?;

        self.registrar_auditoria(
            ator_pessoa,
            "c4.exclusao",
            "app.exclusao.confirmar",
            app_slug,
            &format!(
                "apagar_dados={} dados_retidos_ate={}",
                req.apagar_dados,
                plano
                    .dados_retidos_ate
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "none".to_owned())
            ),
            agora_unix_s,
        )
        .await?;

        Ok(plano)
    }

    // ── E. Bilhetes `One-Time POST Exchange` e Sessões `__Host-*` (`C4-03`, `C4-04`, `C4-07`, `C4-33`) ──

    /// Emite bilhete `One-Time POST Exchange` (`256 bits` CSPRNG, TTL `30..=60 s`) para app,
    /// publicado ou prévia isolada, gravando **exclusivamente** `SHA-256(bilhete)` em `bilhetes_app`.
    pub async fn emitir_bilhete(
        &self,
        entrada: &EntradaEmitirBilhete,
        agora_unix_s: i64,
    ) -> Result<BilhetePersistidoEmitido, ErroC4> {
        let host_norm = validar_fqdn_ascii(&entrada.host_exato_destino)?;
        let caminho = validar_caminho_relativo(entrada.caminho_relativo.as_deref())?;
        if entrada.sessao_origem_ref.len() < 16 || tem_controle_ou_m73(&entrada.sessao_origem_ref) {
            return Err(ErroC4::entrada_invalida(
                ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
                "sessao_origem_ref deve conter ao menos 16 caracteres válidos.",
            )
            .com_regra("C4-03.2"));
        }
        if entrada.origem_fragmento && entrada.origem_tipo != OrigemBilhete::Aparelho {
            return Err(ErroC4::proibido(
                ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
                "origem_fragmento só é permitido para aparelho pareado (Bearer + DPoP).",
            )
            .com_regra("C4-03.4"));
        }
        if entrada.epoca_seguranca_global < 1 {
            return Err(ErroC4::entrada_invalida(
                ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
                "epoca_seguranca_global deve ser >= 1.",
            )
            .com_regra("C4-03.2"));
        }

        let bilhete_gerado = gerar_bilhete_troca(agora_unix_s, entrada.ttl_s)?;
        let entrada_clone = entrada.clone();
        let host_db = host_norm.clone();
        let caminho_db = caminho.clone();
        let hash_db = bilhete_gerado.bilhete_hash_sha256.clone();
        let expira_em = bilhete_gerado.expira_em;

        em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let conta = carregar_conta_conn(&mut *conn, &entrada_clone.pessoa).await?;
                if conta.estado != "ativa" {
                    return Err(ErroC4::nao_autenticado(
                        ERRO_ACESSO_NAO_AUTENTICADO,
                        "Conta inativa ou suspensa.",
                    )
                    .com_regra("C4-03.2"));
                }
                let escopo = parsear_escopo_acesso(&conta.escopo_acesso)?;

                match entrada_clone.tipo_alvo {
                    TipoAlvoBilhete::App => {
                        let _papel = resolver_acesso_app_conn(
                            &mut *conn,
                            &entrada_clone.alvo_slug,
                            &entrada_clone.pessoa,
                        )
                        .await?;
                        if let Some(app) =
                            obter_app_conn(&mut *conn, &entrada_clone.alvo_slug).await?
                        {
                            if app.estado != "no_ar" {
                                return Err(ErroC4::indisponivel(
                                    ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
                                    "App não está no ar.",
                                )
                                .com_regra("C4-03.2"));
                            }
                            let cartoes_prefixos: Vec<String> =
                                serde_json::from_str(&app.cartoes_prefixos_json)
                                    .unwrap_or_default();
                            let palco_efetivo = if app.palco_liberado != 0 {
                                true
                            } else {
                                sqlx::query_scalar::<_, Option<String>>(
                                    "SELECT host_hospedagem FROM hospedagem_config WHERE id = 1",
                                )
                                .fetch_optional(&mut *conn)
                                .await
                                .map_err(mapear_erro_sqlx)?
                                .flatten()
                                .is_some_and(|h| h.trim().eq_ignore_ascii_case(&host_db))
                            };
                            validar_emissao_bilhete_embutido(
                                TipoAlvoBilhete::App,
                                entrada_clone.modo_embutido,
                                palco_efetivo,
                                &cartoes_prefixos,
                                &caminho_db,
                            )?;
                        } else {
                            let manual_ativo: Option<i64> = sqlx::query_scalar(
                                "SELECT ativo FROM apps_manuais WHERE slug = ?1",
                            )
                            .bind(&entrada_clone.alvo_slug)
                            .fetch_optional(&mut *conn)
                            .await
                            .map_err(mapear_erro_sqlx)?;
                            if manual_ativo != Some(1) {
                                return Err(ErroC4::nao_encontrado(
                                    ERRO_APP_ACESSO_NEGADO,
                                    "App não encontrado ou inativo.",
                                )
                                .com_regra("C4-03.2"));
                            }
                            validar_emissao_bilhete_embutido(
                                TipoAlvoBilhete::App,
                                entrada_clone.modo_embutido,
                                false,
                                &[],
                                &caminho_db,
                            )?;
                        }
                    }
                    TipoAlvoBilhete::Publicado => {
                        if escopo == EscopoAcesso::SoApps {
                            return Err(ErroC4::proibido(
                                ERRO_ACESSO_SOMENTE_APPS,
                                "Conta somente_apps não pode emitir bilhete para publicado.",
                            )
                            .com_regra("C4-03.2"));
                        }
                        validar_emissao_bilhete_embutido(
                            TipoAlvoBilhete::Publicado,
                            entrada_clone.modo_embutido,
                            false,
                            &[],
                            &caminho_db,
                        )?;
                        let Some(info_pub) = sqlx::query_as::<_, PublicadoBilheteInfoSql>(
                            SQL_PUBLICADO_BILHETE_INFO,
                        )
                        .bind(&entrada_clone.alvo_slug)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        else {
                            return Err(ErroC4::nao_encontrado(
                                ERRO_PUBLICADO_NAO_ENCONTRADO,
                                "Publicado inexistente ou desligado.",
                            )
                            .com_regra("C4-03.2"));
                        };
                        if !matches!(info_pub.estado.as_str(), "ativo" | "hibernado") {
                            return Err(ErroC4::nao_encontrado(
                                ERRO_PUBLICADO_NAO_ENCONTRADO,
                                "Publicado inexistente ou desligado.",
                            )
                            .com_regra("C4-03.2"));
                        }
                        if !info_pub.liberado_para_bilhete() {
                            return Err(ErroC4::nao_encontrado(
                                ERRO_PUBLICADO_NAO_ENCONTRADO,
                                "Publicado externo ainda não liberado por admin.",
                            )
                            .com_regra("PUB-15"));
                        }
                        if !verificar_acesso_area_conn(&mut *conn, &conta, &info_pub.area_id)
                            .await?
                        {
                            return Err(ErroC4::proibido(
                                ERRO_APP_ACESSO_NEGADO,
                                "Pessoa sem acesso ativo à área do publicado.",
                            )
                            .com_regra("C4-07.3"));
                        }
                    }
                    TipoAlvoBilhete::PreviaIsolada => {
                        if escopo == EscopoAcesso::SoApps {
                            return Err(ErroC4::proibido(
                                ERRO_ACESSO_SOMENTE_APPS,
                                "Conta somente_apps não pode emitir bilhete de prévia isolada.",
                            )
                            .com_regra("C4-03.2"));
                        }
                        let flags = carregar_flags_previa_conn(&mut *conn).await?;
                        if flags.previa_isolada_habilitada != 1 {
                            return Err(ErroC4::nao_encontrado(
                                ERRO_PREVIA_INDISPONIVEL,
                                "Prévia HTML isolada está desabilitada na instalação.",
                            )
                            .com_regra("C4-33.1"));
                        }
                        validar_emissao_bilhete_embutido(
                            TipoAlvoBilhete::PreviaIsolada,
                            entrada_clone.modo_embutido,
                            false,
                            &[],
                            &caminho_db,
                        )?;
                        let (Some(area_id), Some(pasta_rel)) = (
                            entrada_clone.area_previa_id.as_deref(),
                            entrada_clone.pasta_previa_rel.as_deref(),
                        ) else {
                            return Err(ErroC4::entrada_invalida(
                                ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
                                "Prévia isolada exige area_previa_id e pasta_previa_rel.",
                            )
                            .com_regra("C4-33.1"));
                        };
                        validar_pasta_previa_rel(pasta_rel)?;
                        let slugs_pub: Vec<String> =
                            sqlx::query_scalar("SELECT slug FROM publicados")
                                .fetch_all(&mut *conn)
                                .await
                                .map_err(mapear_erro_sqlx)?;
                        let slugs_apps: Vec<String> =
                            sqlx::query_scalar("SELECT slug FROM apps_hospedados")
                                .fetch_all(&mut *conn)
                                .await
                                .map_err(mapear_erro_sqlx)?;
                        validar_rotulo_previa_sem_colisao(
                            &entrada_clone.alvo_slug,
                            &slugs_pub,
                            &slugs_apps,
                        )?;
                        if !verificar_acesso_area_conn(&mut *conn, &conta, area_id).await? {
                            return Err(ErroC4::proibido(
                                ERRO_APP_ACESSO_NEGADO,
                                "Pessoa sem acesso ativo à área da prévia isolada.",
                            )
                            .com_regra("C4-07.3"));
                        }
                    }
                }

                sqlx::query(
                    "INSERT INTO bilhetes_app ( \
                         bilhete_hash, tipo_alvo, alvo_slug, host_exato_destino, caminho_relativo, \
                         pessoa, origem_tipo, sessao_origem_ref, modo_embutido, origem_fragmento, \
                         area_previa_id, pasta_previa_rel, versao_seguranca, epoca_aparelhos, \
                         epoca_seguranca_global, criado_em, expira_em \
                     ) VALUES ( \
                         ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17 \
                     )",
                )
                .bind(&hash_db)
                .bind(tipo_alvo_str(entrada_clone.tipo_alvo))
                .bind(&entrada_clone.alvo_slug)
                .bind(&host_db)
                .bind(&caminho_db)
                .bind(&entrada_clone.pessoa)
                .bind(entrada_clone.origem_tipo.as_str())
                .bind(&entrada_clone.sessao_origem_ref)
                .bind(i64::from(entrada_clone.modo_embutido))
                .bind(i64::from(entrada_clone.origem_fragmento))
                .bind(&entrada_clone.area_previa_id)
                .bind(&entrada_clone.pasta_previa_rel)
                .bind(conta.versao_seguranca)
                .bind(conta.epoca_aparelhos)
                .bind(entrada_clone.epoca_seguranca_global)
                .bind(agora_unix_s)
                .bind(expira_em)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                Ok(())
            })
        })
        .await?;

        self.registrar_auditoria(
            &entrada.pessoa,
            "c4.bilhete",
            "bilhete.emitir",
            &entrada.alvo_slug,
            &format!(
                "tipo={} host={} modo_embutido={} expira_em={}",
                tipo_alvo_str(entrada.tipo_alvo),
                host_norm,
                entrada.modo_embutido,
                expira_em
            ),
            agora_unix_s,
        )
        .await?;

        Ok(BilhetePersistidoEmitido {
            bilhete_claro: SegredoZeroizado::novo(bilhete_gerado.bilhete_claro.expor().to_owned()),
            bilhete_hash_sha256: bilhete_gerado.bilhete_hash_sha256,
            host_destino: host_norm,
            caminho_relativo: caminho,
            criado_em: agora_unix_s,
            expira_em,
        })
    }

    /// Troca atômica `POST /_nucleo/entrar` (`C4-04`, `C4-33`): consome o bilhete via CAS único
    /// (`rows_affected() == 1`, zero TOCTOU), emite sessão `__Host-{app,pub,previa}_*` gravando
    /// apenas `SHA-256(sid)` em `apps_sessoes` e devolve `401` uniforme em qualquer recusa.
    pub async fn consumir_bilhete_e_emitir_sessao(
        &self,
        req: &EntradaConsumirBilhete,
        agora_unix_s: i64,
    ) -> Result<SessaoIsoladaEmitida, ErroC4> {
        self.consumir_bilhete_interno(req, None, agora_unix_s).await
    }

    /// : a mesma troca em `POST /<nome>/_nucleo/entrar` da hospedagem por caminho. Além de
    /// tudo o que [`Self::consumir_bilhete_e_emitir_sessao`] confere, o bilhete tem de ser de app
    /// ou publicado com `alvo_slug == nome` e não embutido; a sessão sai em
    /// `__Secure-{app,pub}_<nome>` com `Path=/<nome>/`
    /// ([`formatar_set_cookie_sessao_caminho`]). O `caminho_relativo` devolvido é o do bilhete,
    /// relativo ao prefixo (quem responde o `303` põe o `/<nome>` na frente).
    pub async fn consumir_bilhete_e_emitir_sessao_por_caminho(
        &self,
        req: &EntradaConsumirBilhete,
        nome: &str,
        agora_unix_s: i64,
    ) -> Result<SessaoIsoladaEmitida, ErroC4> {
        self.consumir_bilhete_interno(req, Some(nome.to_owned()), agora_unix_s)
            .await
    }

    async fn consumir_bilhete_interno(
        &self,
        req: &EntradaConsumirBilhete,
        caminho: Option<String>,
        agora_unix_s: i64,
    ) -> Result<SessaoIsoladaEmitida, ErroC4> {
        let erro_401 = || {
            ErroC4::nao_autenticado(
                ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
                "Bilhete inválido, expirado, reutilizado ou revogado.",
            )
            .com_regra("C4-04.5")
        };

        if req.bilhete_claro.is_empty() || req.bilhete_claro.len() > 256 {
            return Err(erro_401());
        }
        let bilhete_hash = sha256_hex(req.bilhete_claro.as_bytes());
        let host_norm = req.host_requisicao.trim().to_ascii_lowercase();
        let modo_emb_esp = req.modo_embutido_esperado;
        let epoca_global = req.epoca_seguranca_global_atual;
        let ttl_req = req.ttl_sessao_s;

        // Gera sid CSPRNG de 256 bits antes de abrir lock SQLite para minimizar tempo em transação.
        let mut sid_entropia = [0u8; 32];
        getrandom::fill(&mut sid_entropia).map_err(|_| {
            ErroC4::erro_interno(
                ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL,
                "Falha de entropia CSPRNG ao emitir sessão isolada.",
            )
            .com_regra("C4-04.4")
        })?;
        let sid_str = codificar_base64url_sem_padding(&sid_entropia);
        zerar_array_anti_dse(&mut sid_entropia);
        let sessao_hash = sha256_hex(sid_str.as_bytes());
        let sid_para_cookie = sid_str.clone();
        let sessao_hash_db = sessao_hash.clone();

        let resultado = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let Some(b) = sqlx::query_as::<_, BilheteSql>(
                    "SELECT tipo_alvo, alvo_slug, host_exato_destino, caminho_relativo, pessoa, \
                     origem_tipo, sessao_origem_ref, modo_embutido, area_previa_id, \
                     pasta_previa_rel, versao_seguranca, epoca_aparelhos, epoca_seguranca_global, \
                     criado_em, expira_em, consumido_em, revogado_em \
                     FROM bilhetes_app WHERE bilhete_hash = ?1",
                )
                .bind(&bilhete_hash)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                else {
                    return Err(erro_401());
                };

                // Validações fail-closed antes e durante o CAS.
                let modo_emb_row = b.modo_embutido != 0;
                if b.consumido_em.is_some()
                    || b.revogado_em.is_some()
                    || agora_unix_s < b.criado_em
                    || agora_unix_s >= b.expira_em
                    || b.host_exato_destino != host_norm
                    || modo_emb_row != modo_emb_esp
                    || b.epoca_seguranca_global != epoca_global
                {
                    return Err(erro_401());
                }
                // : no caminho, o bilhete é do nome do prefixo, de app (topo ou embutido) ou
                // publicado (sempre topo).
                if let Some(nome) = caminho.as_deref()
                    && (b.alvo_slug != nome
                        || !matches!(b.tipo_alvo.as_str(), "app" | "publicado")
                        || (modo_emb_row && b.tipo_alvo != "app"))
                {
                    return Err(erro_401());
                }

                let Ok(conta) = carregar_conta_conn(&mut *conn, &b.pessoa).await else {
                    return Err(erro_401());
                };
                if conta.estado != "ativa"
                    || conta.versao_seguranca != b.versao_seguranca
                    || conta.epoca_aparelhos != b.epoca_aparelhos
                {
                    return Err(erro_401());
                }

                // Revalida permissão, estado e área atuais do alvo (`C4-04`, `C4-07.3`, `C4-33`).
                match b.tipo_alvo.as_str() {
                    "app" => {
                        if resolver_acesso_app_conn(&mut *conn, &b.alvo_slug, &b.pessoa)
                            .await
                            .is_err()
                        {
                            return Err(erro_401());
                        }
                        if let Some(app) = obter_app_conn(&mut *conn, &b.alvo_slug).await? {
                            if app.estado != "no_ar" {
                                return Err(erro_401());
                            }
                        } else {
                            let manual_ativo: Option<i64> = sqlx::query_scalar(
                                "SELECT ativo FROM apps_manuais WHERE slug = ?1",
                            )
                            .bind(&b.alvo_slug)
                            .fetch_optional(&mut *conn)
                            .await
                            .map_err(mapear_erro_sqlx)?;
                            if manual_ativo != Some(1) {
                                return Err(erro_401());
                            }
                        }
                    }
                    "publicado" => {
                        if conta.escopo_acesso != "completo" {
                            return Err(erro_401());
                        }
                        let Some(info_pub) = sqlx::query_as::<_, PublicadoBilheteInfoSql>(
                            SQL_PUBLICADO_BILHETE_INFO,
                        )
                        .bind(&b.alvo_slug)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        else {
                            return Err(erro_401());
                        };
                        if !matches!(info_pub.estado.as_str(), "ativo" | "hibernado")
                            || !info_pub.liberado_para_bilhete()
                            || !verificar_acesso_area_conn(&mut *conn, &conta, &info_pub.area_id)
                                .await?
                        {
                            return Err(erro_401());
                        }
                    }
                    "previa_isolada" => {
                        let Ok(flags) = carregar_flags_previa_conn(&mut *conn).await else {
                            return Err(erro_401());
                        };
                        if flags.previa_isolada_habilitada != 1 {
                            return Err(erro_401());
                        }
                        let (Some(aid), Some(pasta_rel)) =
                            (b.area_previa_id.as_deref(), b.pasta_previa_rel.as_deref())
                        else {
                            return Err(erro_401());
                        };
                        if validar_pasta_previa_rel(pasta_rel).is_err()
                            || !verificar_acesso_area_conn(&mut *conn, &conta, aid).await?
                        {
                            return Err(erro_401());
                        }
                    }
                    _ => return Err(erro_401()),
                }

                // Consumo CAS atômico de uso único (`rows_affected() == 1`).
                let cas = sqlx::query(
                    "UPDATE bilhetes_app \
                        SET consumido_em = ?1 \
                      WHERE bilhete_hash = ?2 \
                        AND consumido_em IS NULL \
                        AND revogado_em IS NULL \
                        AND criado_em <= ?1 \
                        AND expira_em > ?1 \
                        AND host_exato_destino = ?3",
                )
                .bind(agora_unix_s)
                .bind(&bilhete_hash)
                .bind(&host_norm)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if cas.rows_affected() != 1 {
                    return Err(erro_401());
                }

                let (ttl_s, alvo_cookie) = match b.tipo_alvo.as_str() {
                    "app" => {
                        let t = ttl_req
                            .unwrap_or(MAX_AGE_COOKIE_PUBLICADO_S)
                            .clamp(1, MAX_AGE_COOKIE_PUBLICADO_S);
                        let alvo = if modo_emb_row {
                            AlvoCookieSessao::AppEmbutido {
                                slug: b.alvo_slug.clone(),
                            }
                        } else {
                            AlvoCookieSessao::AppTopo {
                                slug: b.alvo_slug.clone(),
                            }
                        };
                        (t, alvo)
                    }
                    "publicado" => {
                        let t = ttl_req
                            .unwrap_or(MAX_AGE_COOKIE_PUBLICADO_S)
                            .clamp(1, MAX_AGE_COOKIE_PUBLICADO_S);
                        (
                            t,
                            AlvoCookieSessao::Publicado {
                                slug: b.alvo_slug.clone(),
                                max_age_s: Some(t),
                            },
                        )
                    }
                    "previa_isolada" => {
                        let t = ttl_req
                            .unwrap_or(MAX_AGE_COOKIE_PREVIA_S)
                            .clamp(1, MAX_AGE_COOKIE_PREVIA_S);
                        (
                            t,
                            AlvoCookieSessao::PreviaIsolada {
                                id: b.alvo_slug.clone(),
                                max_age_s: Some(t),
                            },
                        )
                    }
                    _ => return Err(erro_401()),
                };

                let set_cookie = if caminho.is_some() {
                    formatar_set_cookie_sessao_caminho(&alvo_cookie, &sid_para_cookie)?
                } else {
                    formatar_set_cookie_sessao(&alvo_cookie, &sid_para_cookie)?
                };
                let sess_expira_em = agora_unix_s.saturating_add(i64::from(ttl_s));

                sqlx::query(
                    "INSERT INTO apps_sessoes ( \
                         sessao_hash, tipo_alvo, alvo_slug, host_exato, pessoa, origem_tipo, \
                         sessao_origem_ref, modo_embutido, area_previa_id, pasta_previa_rel, \
                         versao_seguranca, epoca_aparelhos, epoca_seguranca_global, \
                         criado_em, ultimo_uso_em, expira_em \
                     ) VALUES ( \
                         ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14, ?15 \
                     )",
                )
                .bind(&sessao_hash_db)
                .bind(&b.tipo_alvo)
                .bind(&b.alvo_slug)
                .bind(&host_norm)
                .bind(&b.pessoa)
                .bind(&b.origem_tipo)
                .bind(&b.sessao_origem_ref)
                .bind(b.modo_embutido)
                .bind(&b.area_previa_id)
                .bind(&b.pasta_previa_rel)
                .bind(b.versao_seguranca)
                .bind(b.epoca_aparelhos)
                .bind(b.epoca_seguranca_global)
                .bind(agora_unix_s)
                .bind(sess_expira_em)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                let sessao = sqlx::query_as::<_, SessaoIsoladaLinha>(
                    "SELECT sessao_hash, tipo_alvo, alvo_slug, host_exato, pessoa, origem_tipo, \
                     sessao_origem_ref, modo_embutido, area_previa_id, pasta_previa_rel, \
                     versao_seguranca, epoca_aparelhos, epoca_seguranca_global, versao_senha_pub, \
                     criado_em, ultimo_uso_em, expira_em, revogada_em \
                     FROM apps_sessoes WHERE sessao_hash = ?1",
                )
                .bind(&sessao_hash_db)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                Ok((sessao, set_cookie, b.caminho_relativo, b.pessoa))
            })
        })
        .await;

        let (sessao, set_cookie, caminho_relativo, pessoa_aud) = match resultado {
            Ok(v) => v,
            Err(e) => {
                let _ = self
                    .registrar_auditoria(
                        "anonimo",
                        "c4.bilhete",
                        "bilhete.troca.recusada",
                        &req.host_requisicao,
                        &format!("codigo={}", e.codigo),
                        agora_unix_s,
                    )
                    .await;
                return Err(e);
            }
        };

        self.registrar_auditoria(
            &pessoa_aud,
            "c4.bilhete",
            "bilhete.troca.ok",
            &sessao.alvo_slug,
            &format!(
                "tipo={} host={} modo_embutido={}",
                sessao.tipo_alvo, sessao.host_exato, sessao.modo_embutido
            ),
            agora_unix_s,
        )
        .await?;

        Ok(SessaoIsoladaEmitida {
            sid_claro: SegredoZeroizado::novo(sid_str),
            set_cookie,
            caminho_relativo,
            sessao,
        })
    }

    /// Emite sessão `__Host-pub_<slug>` após validação Argon2id de publicado `visibilidade = 'senha'`
    /// (`origem_tipo = 'senha_pub'`, vinculada a `versao_senha`, `C4-29.2`).
    pub async fn emitir_sessao_senha_publicado(
        &self,
        pub_slug: &str,
        host_exato: &str,
        ttl_s: Option<u32>,
        agora_unix_s: i64,
    ) -> Result<SessaoIsoladaEmitida, ErroC4> {
        let host_norm = validar_fqdn_ascii(host_exato)?;
        let ttl = ttl_s
            .unwrap_or(MAX_AGE_COOKIE_PUBLICADO_S)
            .clamp(1, MAX_AGE_COOKIE_PUBLICADO_S);

        let mut sid_entropia = [0u8; 32];
        getrandom::fill(&mut sid_entropia).map_err(|_| {
            ErroC4::erro_interno(
                ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL,
                "Falha de entropia CSPRNG ao emitir sessão de publicado.",
            )
            .com_regra("C4-29.2")
        })?;
        let sid_str = codificar_base64url_sem_padding(&sid_entropia);
        zerar_array_anti_dse(&mut sid_entropia);
        let sessao_hash = sha256_hex(sid_str.as_bytes());
        let set_cookie = formatar_set_cookie_sessao(
            &AlvoCookieSessao::Publicado {
                slug: pub_slug.to_owned(),
                max_age_s: Some(ttl),
            },
            &sid_str,
        )?;

        let slug = pub_slug.to_owned();
        let hash_db = sessao_hash.clone();
        let host_db = host_norm.clone();
        let expira_em = agora_unix_s.saturating_add(i64::from(ttl));

        let sessao = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let Some(info) = sqlx::query_as::<_, PublicadoSenhaInfoSql>(
                    "SELECT visibilidade, versao_senha, estado, config_hash_sha256, \
                     aprovacao_hash_sha256 \
                     FROM publicados WHERE slug = ?1 AND visibilidade = 'senha'",
                )
                .bind(&slug)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                else {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_PUBLICADO_NAO_ENCONTRADO,
                        "Publicado protegido por senha não encontrado.",
                    )
                    .com_regra("C4-29.2"));
                };
                if info.estado != "ativo" {
                    return Err(ErroC4::indisponivel(
                        ERRO_PUBLICADO_NAO_ENCONTRADO,
                        "Publicado não está ativo.",
                    )
                    .com_regra("C4-29.2"));
                }
                if info.aprovacao_hash_sha256.as_deref() != Some(info.config_hash_sha256.as_str()) {
                    return Err(ErroC4::proibido(
                        ERRO_PUBLICADO_HASH_DIVERGENTE,
                        "Publicado protegido por senha aguarda aprovação de administrador (PUB-15).",
                    )
                    .com_regra("C4-30.1"));
                }

                sqlx::query(
                    "INSERT INTO apps_sessoes ( \
                         sessao_hash, tipo_alvo, alvo_slug, host_exato, pessoa, origem_tipo, \
                         sessao_origem_ref, modo_embutido, versao_senha_pub, \
                         criado_em, ultimo_uso_em, expira_em \
                     ) VALUES (?1, 'publicado', ?2, ?3, NULL, 'senha_pub', '', 0, ?4, ?5, ?5, ?6)",
                )
                .bind(&hash_db)
                .bind(&slug)
                .bind(&host_db)
                .bind(info.versao_senha)
                .bind(agora_unix_s)
                .bind(expira_em)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                sqlx::query_as::<_, SessaoIsoladaLinha>(
                    "SELECT sessao_hash, tipo_alvo, alvo_slug, host_exato, pessoa, origem_tipo, \
                     sessao_origem_ref, modo_embutido, area_previa_id, pasta_previa_rel, \
                     versao_seguranca, epoca_aparelhos, epoca_seguranca_global, versao_senha_pub, \
                     criado_em, ultimo_uso_em, expira_em, revogada_em \
                     FROM apps_sessoes WHERE sessao_hash = ?1",
                )
                .bind(&hash_db)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)
            })
        })
        .await?;

        Ok(SessaoIsoladaEmitida {
            sid_claro: SegredoZeroizado::novo(sid_str),
            set_cookie,
            caminho_relativo: "/".to_owned(),
            sessao,
        })
    }

    /// Valida sessão `__Host-{app,pub,previa}_*` em tempo constante via `SHA-256`, impondo
    /// relógio fail-closed, ociosidade `<= 10 min` em prévia isolada e versão de segurança atual.
    pub async fn validar_sessao_isolada(
        &self,
        sid_claro: &str,
        host_requisicao: &str,
        epoca_seguranca_global_atual: i64,
        agora_unix_s: i64,
    ) -> Result<SessaoIsoladaLinha, ErroC4> {
        let Some((sessao_hash, host_norm)) = chave_sessao_isolada(sid_claro, host_requisicao)
        else {
            return Err(erro_sessao_isolada_401());
        };
        em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let mut s = conferir_sessao_isolada_conn(
                    conn,
                    &sessao_hash,
                    &host_norm,
                    epoca_seguranca_global_atual,
                    agora_unix_s,
                )
                .await?;
                sqlx::query(
                    "UPDATE apps_sessoes SET ultimo_uso_em = ?1 WHERE sessao_hash = ?2 AND revogada_em IS NULL",
                )
                .bind(agora_unix_s)
                .bind(&sessao_hash)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                s.ultimo_uso_em = agora_unix_s;
                Ok(s)
            })
        })
        .await
    }

    /// Mesmas regras de [`Self::validar_sessao_isolada`], para conteúdo de publicado servido a
    /// cada pedido (E1): confere numa transação só de leitura (sem trava de escrita) e grava
    /// `ultimo_uso_em` no máximo uma vez a cada `toque_min_s` por sessão, fora da conferência.
    /// Recusa prévia isolada (a ociosidade dela depende do toque a cada pedido).
    pub async fn validar_sessao_publicado_leitura(
        &self,
        sid_claro: &str,
        host_requisicao: &str,
        epoca_seguranca_global_atual: i64,
        agora_unix_s: i64,
        toque_min_s: i64,
    ) -> Result<SessaoIsoladaLinha, ErroC4> {
        let Some((sessao_hash, host_norm)) = chave_sessao_isolada(sid_claro, host_requisicao)
        else {
            return Err(erro_sessao_isolada_401());
        };
        let mut tx = self.nucleo.begin().await.map_err(mapear_erro_sqlx)?;
        let conferida = conferir_sessao_isolada_conn(
            &mut tx,
            &sessao_hash,
            &host_norm,
            epoca_seguranca_global_atual,
            agora_unix_s,
        )
        .await;
        tx.rollback().await.map_err(mapear_erro_sqlx)?;
        let s = conferida?;
        if s.tipo_alvo != "publicado" {
            return Err(erro_sessao_isolada_401());
        }
        if agora_unix_s.saturating_sub(s.ultimo_uso_em) >= toque_min_s.max(1) {
            // Toque de uso é informativo para publicado (sem regra de ociosidade): falha aqui
            // (ex.: banco ocupado) não recusa o pedido já conferido.
            sqlx::query(
                "UPDATE apps_sessoes SET ultimo_uso_em = ?1 \
                  WHERE sessao_hash = ?2 AND revogada_em IS NULL AND ultimo_uso_em < ?1",
            )
            .bind(agora_unix_s)
            .bind(&sessao_hash)
            .execute(&self.nucleo)
            .await
            .ok();
        }
        Ok(s)
    }

    /// Revogação atômica em lote de sessões (`CHIPS` + `Lax`) e bilhetes pendentes (`C4-07.3`).
    pub async fn revogar_sessoes_e_bilhetes(
        &self,
        escopo: &EscopoRevogacaoSessoes,
        ator_pessoa: &str,
        agora_unix_s: i64,
    ) -> Result<ResultadoRevogacaoLote, ErroC4> {
        let escopo_clone = escopo.clone();
        let res = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let (sess, bilh) = match escopo_clone {
                    EscopoRevogacaoSessoes::PorSessaoOrigem {
                        origem_tipo,
                        sessao_origem_ref,
                    } => {
                        let s = sqlx::query(
                            "UPDATE apps_sessoes SET revogada_em = ?1 \
                              WHERE origem_tipo = ?2 AND sessao_origem_ref = ?3 AND revogada_em IS NULL",
                        )
                        .bind(agora_unix_s)
                        .bind(&origem_tipo)
                        .bind(&sessao_origem_ref)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        .rows_affected();
                        let b = sqlx::query(
                            "UPDATE bilhetes_app SET revogado_em = ?1 \
                              WHERE origem_tipo = ?2 AND sessao_origem_ref = ?3 \
                                AND consumido_em IS NULL AND revogado_em IS NULL",
                        )
                        .bind(agora_unix_s)
                        .bind(&origem_tipo)
                        .bind(&sessao_origem_ref)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        .rows_affected();
                        (s, b)
                    }
                    EscopoRevogacaoSessoes::PorPessoa { pessoa } => {
                        let s = sqlx::query(
                            "UPDATE apps_sessoes SET revogada_em = ?1 \
                              WHERE pessoa = ?2 AND revogada_em IS NULL",
                        )
                        .bind(agora_unix_s)
                        .bind(&pessoa)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        .rows_affected();
                        let b = sqlx::query(
                            "UPDATE bilhetes_app SET revogado_em = ?1 \
                              WHERE pessoa = ?2 AND consumido_em IS NULL AND revogado_em IS NULL",
                        )
                        .bind(agora_unix_s)
                        .bind(&pessoa)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        .rows_affected();
                        sqlx::query(
                            "UPDATE apps_mcp_vinculos SET revogado_em = ?1 \
                              WHERE pessoa = ?2 AND revogado_em IS NULL",
                        )
                        .bind(agora_unix_s)
                        .bind(&pessoa)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                        (s, b)
                    }
                    EscopoRevogacaoSessoes::PorApp { app_slug } => {
                        let s = sqlx::query(
                            "UPDATE apps_sessoes SET revogada_em = ?1 \
                              WHERE tipo_alvo = 'app' AND alvo_slug = ?2 AND revogada_em IS NULL",
                        )
                        .bind(agora_unix_s)
                        .bind(&app_slug)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        .rows_affected();
                        let b = sqlx::query(
                            "UPDATE bilhetes_app SET revogado_em = ?1 \
                              WHERE tipo_alvo = 'app' AND alvo_slug = ?2 \
                                AND consumido_em IS NULL AND revogado_em IS NULL",
                        )
                        .bind(agora_unix_s)
                        .bind(&app_slug)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        .rows_affected();
                        sqlx::query(
                            "UPDATE apps_mcp_vinculos SET revogado_em = ?1 \
                              WHERE app_slug = ?2 AND revogado_em IS NULL",
                        )
                        .bind(agora_unix_s)
                        .bind(&app_slug)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                        (s, b)
                    }
                    EscopoRevogacaoSessoes::PorAppEPessoa { app_slug, pessoa } => {
                        let s = sqlx::query(
                            "UPDATE apps_sessoes SET revogada_em = ?1 \
                              WHERE tipo_alvo = 'app' AND alvo_slug = ?2 AND pessoa = ?3 \
                                AND revogada_em IS NULL",
                        )
                        .bind(agora_unix_s)
                        .bind(&app_slug)
                        .bind(&pessoa)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        .rows_affected();
                        let b = sqlx::query(
                            "UPDATE bilhetes_app SET revogado_em = ?1 \
                              WHERE tipo_alvo = 'app' AND alvo_slug = ?2 AND pessoa = ?3 \
                                AND consumido_em IS NULL AND revogado_em IS NULL",
                        )
                        .bind(agora_unix_s)
                        .bind(&app_slug)
                        .bind(&pessoa)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        .rows_affected();
                        sqlx::query(
                            "UPDATE apps_mcp_vinculos SET revogado_em = ?1 \
                              WHERE app_slug = ?2 AND pessoa = ?3 AND revogado_em IS NULL",
                        )
                        .bind(agora_unix_s)
                        .bind(&app_slug)
                        .bind(&pessoa)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                        (s, b)
                    }
                    EscopoRevogacaoSessoes::PorArea { area_id } => {
                        let s = sqlx::query(
                            "UPDATE apps_sessoes SET revogada_em = ?1 \
                              WHERE revogada_em IS NULL AND ( \
                                  (tipo_alvo = 'previa_isolada' AND area_previa_id = ?2) \
                                  OR (tipo_alvo = 'publicado' AND alvo_slug IN ( \
                                      SELECT slug FROM publicados WHERE area_id = ?2 AND visibilidade = 'time' \
                                  )) \
                                  OR (tipo_alvo = 'app' AND alvo_slug IN ( \
                                      SELECT slug FROM apps_hospedados WHERE area_id = ?2 AND acesso_padrao = 'area' \
                                  ) AND NOT EXISTS ( \
                                      SELECT 1 FROM pessoas_apps_acesso p \
                                       WHERE p.pessoa = apps_sessoes.pessoa \
                                         AND p.app_slug = apps_sessoes.alvo_slug \
                                         AND p.papel_app != 'sem_acesso' \
                                  )) \
                              )",
                        )
                        .bind(agora_unix_s)
                        .bind(&area_id)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        .rows_affected();
                        let b = sqlx::query(
                            "UPDATE bilhetes_app SET revogado_em = ?1 \
                              WHERE consumido_em IS NULL AND revogado_em IS NULL AND ( \
                                  (tipo_alvo = 'previa_isolada' AND area_previa_id = ?2) \
                                  OR (tipo_alvo = 'publicado' AND alvo_slug IN ( \
                                      SELECT slug FROM publicados WHERE area_id = ?2 AND visibilidade = 'time' \
                                  )) \
                                  OR (tipo_alvo = 'app' AND alvo_slug IN ( \
                                      SELECT slug FROM apps_hospedados WHERE area_id = ?2 AND acesso_padrao = 'area' \
                                  ) AND NOT EXISTS ( \
                                      SELECT 1 FROM pessoas_apps_acesso p \
                                       WHERE p.pessoa = bilhetes_app.pessoa \
                                         AND p.app_slug = bilhetes_app.alvo_slug \
                                         AND p.papel_app != 'sem_acesso' \
                                  )) \
                              )",
                        )
                        .bind(agora_unix_s)
                        .bind(&area_id)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        .rows_affected();
                        sqlx::query(
                            "UPDATE apps_mcp_vinculos SET revogado_em = ?1 \
                              WHERE revogado_em IS NULL \
                                AND app_slug IN ( \
                                    SELECT slug FROM apps_hospedados WHERE area_id = ?2 AND acesso_padrao = 'area' \
                                ) AND NOT EXISTS ( \
                                    SELECT 1 FROM pessoas_apps_acesso p \
                                     WHERE p.pessoa = apps_mcp_vinculos.pessoa \
                                       AND p.app_slug = apps_mcp_vinculos.app_slug \
                                       AND p.papel_app != 'sem_acesso' \
                                )",
                        )
                        .bind(agora_unix_s)
                        .bind(&area_id)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                        (s, b)
                    }
                    EscopoRevogacaoSessoes::PorAreaEPessoa { area_id, pessoa } => {
                        let s = sqlx::query(
                            "UPDATE apps_sessoes SET revogada_em = ?1 \
                              WHERE pessoa = ?3 AND revogada_em IS NULL AND ( \
                                  (tipo_alvo = 'previa_isolada' AND area_previa_id = ?2) \
                                  OR (tipo_alvo = 'publicado' AND alvo_slug IN ( \
                                      SELECT slug FROM publicados WHERE area_id = ?2 AND visibilidade = 'time' \
                                  )) \
                                  OR (tipo_alvo = 'app' AND alvo_slug IN ( \
                                      SELECT slug FROM apps_hospedados WHERE area_id = ?2 AND acesso_padrao = 'area' \
                                  ) AND NOT EXISTS ( \
                                      SELECT 1 FROM pessoas_apps_acesso p \
                                       WHERE p.pessoa = ?3 \
                                         AND p.app_slug = apps_sessoes.alvo_slug \
                                         AND p.papel_app != 'sem_acesso' \
                                  )) \
                              )",
                        )
                        .bind(agora_unix_s)
                        .bind(&area_id)
                        .bind(&pessoa)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        .rows_affected();
                        let b = sqlx::query(
                            "UPDATE bilhetes_app SET revogado_em = ?1 \
                              WHERE pessoa = ?3 AND consumido_em IS NULL AND revogado_em IS NULL AND ( \
                                  (tipo_alvo = 'previa_isolada' AND area_previa_id = ?2) \
                                  OR (tipo_alvo = 'publicado' AND alvo_slug IN ( \
                                      SELECT slug FROM publicados WHERE area_id = ?2 AND visibilidade = 'time' \
                                  )) \
                                  OR (tipo_alvo = 'app' AND alvo_slug IN ( \
                                      SELECT slug FROM apps_hospedados WHERE area_id = ?2 AND acesso_padrao = 'area' \
                                  ) AND NOT EXISTS ( \
                                      SELECT 1 FROM pessoas_apps_acesso p \
                                       WHERE p.pessoa = ?3 \
                                         AND p.app_slug = bilhetes_app.alvo_slug \
                                         AND p.papel_app != 'sem_acesso' \
                                  )) \
                              )",
                        )
                        .bind(agora_unix_s)
                        .bind(&area_id)
                        .bind(&pessoa)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        .rows_affected();
                        sqlx::query(
                            "UPDATE apps_mcp_vinculos SET revogado_em = ?1 \
                              WHERE pessoa = ?3 AND revogado_em IS NULL \
                                AND app_slug IN ( \
                                    SELECT slug FROM apps_hospedados WHERE area_id = ?2 AND acesso_padrao = 'area' \
                                ) AND NOT EXISTS ( \
                                    SELECT 1 FROM pessoas_apps_acesso p \
                                     WHERE p.pessoa = ?3 \
                                       AND p.app_slug = apps_mcp_vinculos.app_slug \
                                       AND p.papel_app != 'sem_acesso' \
                                )",
                        )
                        .bind(agora_unix_s)
                        .bind(&area_id)
                        .bind(&pessoa)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                        (s, b)
                    }
                    EscopoRevogacaoSessoes::PorPublicado { pub_slug } => {
                        let s = sqlx::query(
                            "UPDATE apps_sessoes SET revogada_em = ?1 \
                              WHERE tipo_alvo = 'publicado' AND alvo_slug = ?2 AND revogada_em IS NULL",
                        )
                        .bind(agora_unix_s)
                        .bind(&pub_slug)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        .rows_affected();
                        let b = sqlx::query(
                            "UPDATE bilhetes_app SET revogado_em = ?1 \
                              WHERE tipo_alvo = 'publicado' AND alvo_slug = ?2 \
                                AND consumido_em IS NULL AND revogado_em IS NULL",
                        )
                        .bind(agora_unix_s)
                        .bind(&pub_slug)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        .rows_affected();
                        (s, b)
                    }
                    EscopoRevogacaoSessoes::PorPublicadoSenha { pub_slug } => {
                        let s = sqlx::query(
                            "UPDATE apps_sessoes SET revogada_em = ?1 \
                              WHERE tipo_alvo = 'publicado' AND alvo_slug = ?2 \
                                AND origem_tipo = 'senha_pub' AND revogada_em IS NULL",
                        )
                        .bind(agora_unix_s)
                        .bind(&pub_slug)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        .rows_affected();
                        (s, 0)
                    }
                };
                Ok(ResultadoRevogacaoLote {
                    sessoes_revogadas: sess,
                    bilhetes_revogados: bilh,
                })
            })
        })
        .await?;

        self.registrar_auditoria(
            ator_pessoa,
            "c4.revogacao",
            "sessoes.revogar_lote",
            "apps_sessoes",
            &format!(
                "sessoes_revogadas={} bilhetes_revogados={}",
                res.sessoes_revogadas, res.bilhetes_revogados
            ),
            agora_unix_s,
        )
        .await?;

        Ok(res)
    }

    // ── F. Ponte `/_nucleo/*`: Rascunhos (`C4-21`) e Cartões 2 Passos (`C4-25`) ─────────────

    /// Cria rascunho da ponte (`apps_rascunhos`, TTL `600 s`, `<= 16 KiB` UTF-8, rate limit `30/h`
    /// por `(pessoa, app_slug)` em janela deslizante fail-closed sob recuo, `C4-21.3`).
    pub async fn criar_rascunho_ponte(
        &self,
        app_slug: &str,
        pessoa: &str,
        origem_portal: &str,
        corpo: &CorpoRascunhoPonte,
        agora_unix_s: i64,
    ) -> Result<RascunhoEmitidoPonte, (ErroC4, Option<i64>)> {
        if !validar_slug_com_max(app_slug, 32)
            || pessoa.trim().is_empty()
            || tem_controle_ou_m73(pessoa)
            || !origem_portal.starts_with("https://")
            || origem_portal.ends_with('/')
            || tem_controle_ou_m73(origem_portal)
        {
            return Err((
                ErroC4::entrada_invalida(
                    ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                    "Parâmetros de origem/app/pessoa inválidos ao criar rascunho.",
                )
                .com_regra("C4-21.3"),
                None,
            ));
        }
        if corpo.texto.is_empty() {
            return Err((
                ErroC4::entrada_invalida(
                    ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                    "Texto do rascunho não pode ser vazio.",
                )
                .com_regra("C4-21.3"),
                None,
            ));
        }
        if corpo.texto.len() > MAX_RASCUNHO_BYTES {
            return Err((
                ErroC4::payload_grande(
                    ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                    format!("Texto do rascunho excede {MAX_RASCUNHO_BYTES} bytes UTF-8."),
                )
                .com_regra("C4-21.3"),
                None,
            ));
        }

        let mut entropia = [0u8; RASCUNHO_ID_BYTES];
        if getrandom::fill(&mut entropia).is_err() {
            return Err((
                ErroC4::erro_interno(
                    ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL,
                    "Falha de entropia CSPRNG ao gerar id de rascunho.",
                )
                .com_regra("C4-21.3"),
                None,
            ));
        }
        let id = codificar_hex(&entropia);
        zerar_array_anti_dse(&mut entropia);

        let expira_em = agora_unix_s.saturating_add(RASCUNHO_TTL_S);
        let limiar_janela = agora_unix_s.saturating_sub(JANELA_HORA_S);
        let slug = app_slug.to_owned();
        let pes = pessoa.to_owned();
        let texto = corpo.texto.clone();
        let id_db = id.clone();

        em_transacao_imediata_erro(
            &self.nucleo,
            |e| (mapear_erro_sqlx(e), None),
            move |conn| {
                Box::pin(async move {
                    // Timestamps `criado_em > agora - 3600` (incluindo futuros em recuo -> fail-closed).
                    let recentes: Vec<i64> = sqlx::query_scalar(
                        "SELECT criado_em FROM apps_rascunhos \
                         WHERE pessoa = ?1 AND app_slug = ?2 AND criado_em > ?3 \
                         ORDER BY criado_em ASC",
                    )
                    .bind(&pes)
                    .bind(&slug)
                    .bind(limiar_janela)
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(|e| (mapear_erro_sqlx(e), None))?;

                    if recentes.len() >= LIMITE_RASCUNHOS_HORA {
                        let mais_antigo_ativo = recentes[recentes.len() - LIMITE_RASCUNHOS_HORA]
                            .min(agora_unix_s);
                        let retry_after = mais_antigo_ativo
                            .saturating_add(JANELA_HORA_S)
                            .saturating_sub(agora_unix_s)
                            .clamp(1, JANELA_HORA_S);
                        return Err((
                            ErroC4::muitas_requisicoes(
                                ERRO_APP_LIMITE_RASCUNHOS,
                                "Limite de 30 rascunhos por hora atingido para este app.",
                            )
                            .com_regra("C4-21.3"),
                            Some(retry_after),
                        ));
                    }

                    sqlx::query(
                        "INSERT INTO apps_rascunhos (id, app_slug, pessoa, texto, criado_em, expira_em) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    )
                    .bind(&id_db)
                    .bind(&slug)
                    .bind(&pes)
                    .bind(&texto)
                    .bind(agora_unix_s)
                    .bind(expira_em)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| (mapear_erro_sqlx(e), None))?;

                    Ok(())
                })
            },
        )
        .await?;

        let sinais_m73: Vec<String> = detectar_sinais_m73_completo(&corpo.texto)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let url = format!("{origem_portal}/conversas/nova#rascunho={id}");
        let registro = RegistroRascunhoPonte {
            id: id.clone(),
            app_slug: app_slug.to_owned(),
            pessoa: pessoa.to_owned(),
            texto: corpo.texto.clone(),
            sinais_m73,
            criado_em: agora_unix_s,
            expira_em,
            consumido_em: None,
        };
        Ok(RascunhoEmitidoPonte {
            id,
            url,
            expira_em,
            registro,
        })
    }

    /// Consome um rascunho da ponte via CAS atômico, devolvendo `404` uniforme sem oráculo para
    /// qualquer falha (outra pessoa, vencido, já usado, recuo de relógio ou `origem_iframe_app`
    /// divergente, `C4-21.3`).
    pub async fn consumir_rascunho_ponte(
        &self,
        rascunho_id: &str,
        pessoa_sessao: &str,
        origem_iframe_app: Option<&str>,
        conversa_destino_id: Option<&str>,
        agora_unix_s: i64,
    ) -> Result<RascunhoConsumido, ErroC4> {
        let sem_oraculo = || {
            ErroC4::nao_encontrado(ERRO_APP_RASCUNHO_NAO_ENCONTRADO, "Rascunho não encontrado.")
                .com_regra("C4-21.3")
        };
        if rascunho_id.len() < 32 {
            return Err(sem_oraculo());
        }
        let id = rascunho_id.to_owned();
        let pessoa = pessoa_sessao.to_owned();
        let orig_iframe = origem_iframe_app.map(str::to_owned);
        let conv_dest = conversa_destino_id.map(str::to_owned);

        em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let cas = sqlx::query(
                    "UPDATE apps_rascunhos \
                        SET consumido_em = ?1, conversa_destino_id = ?2 \
                      WHERE id = ?3 \
                        AND pessoa = ?4 \
                        AND consumido_em IS NULL \
                        AND criado_em <= ?1 \
                        AND expira_em > ?1 \
                        AND (?5 IS NULL OR app_slug = ?5)",
                )
                .bind(agora_unix_s)
                .bind(&conv_dest)
                .bind(&id)
                .bind(&pessoa)
                .bind(&orig_iframe)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if cas.rows_affected() != 1 {
                    return Err(sem_oraculo());
                }

                let row = sqlx::query_as::<_, RascunhoSql>(
                    "SELECT app_slug, texto FROM apps_rascunhos WHERE id = ?1",
                )
                .bind(&id)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                let sinais_m73: Vec<String> = detectar_sinais_m73_completo(&row.texto)
                    .into_iter()
                    .map(str::to_owned)
                    .collect();

                Ok(RascunhoConsumido {
                    app_slug: row.app_slug,
                    texto: row.texto,
                    sinais_m73,
                    origem_entrada: "compartilhar".to_owned(),
                    requer_clique_humano: true,
                    conta_como_prova_cm28: false,
                })
            })
        })
        .await
    }

    /// Cria cartão de confirmação em 2 passos (`apps_cartoes_confirmacao`, `C4-25`):
    /// idempotente para mesmos parâmetros, `409` em colisão de `cartao_id` com parâmetros
    /// divergentes, e sanitização completa (`remover_invisiveis_m73_extras`).
    #[allow(clippy::too_many_arguments)]
    pub async fn criar_cartao_confirmacao(
        &self,
        cartao_id: &str,
        app_slug: &str,
        titular_pessoa: &str,
        conversa_id: &str,
        acao_resumo: &str,
        ttl_s: Option<i64>,
        agora_unix_s: i64,
    ) -> Result<CartaoConfirmacao2Passos, ErroC4> {
        if cartao_id.trim().is_empty()
            || cartao_id.len() > 128
            || tem_controle_ou_m73(cartao_id)
            || !validar_slug_com_max(app_slug, 32)
            || titular_pessoa.trim().is_empty()
            || tem_controle_ou_m73(titular_pessoa)
            || conversa_id.trim().is_empty()
            || conversa_id.len() > 128
            || tem_controle_ou_m73(conversa_id)
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_CARTAO_INVALIDO,
                "Parâmetros obrigatórios inválidos ao criar cartão de confirmação.",
            )
            .com_regra("C4-25"));
        }
        let ttl = ttl_s.unwrap_or(CARTAO_CONFIRMACAO_TTL_PADRAO_S);
        if !(1..=CARTAO_CONFIRMACAO_TTL_MAX_S).contains(&ttl) {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_CARTAO_INVALIDO,
                format!("TTL do cartão deve estar entre 1 e {CARTAO_CONFIRMACAO_TTL_MAX_S} s."),
            )
            .com_regra("C4-25"));
        }

        let resumo_limpo =
            remover_invisiveis_m73_extras(&remover_controles_e_ansi(acao_resumo.trim()));
        let (resumo_cortado, _) = truncar_utf8_chars(&resumo_limpo, 140);
        if resumo_cortado.trim().is_empty() {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_CARTAO_INVALIDO,
                "Resumo da ação do cartão não pode ser vazio.",
            )
            .com_regra("C4-25"));
        }

        let cid = cartao_id.to_owned();
        let slug = app_slug.to_owned();
        let titular = titular_pessoa.to_owned();
        let conv = conversa_id.to_owned();
        let resumo = resumo_cortado.to_owned();
        let expira_em = agora_unix_s.saturating_add(ttl);

        em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                if let Some(ex) = sqlx::query_as::<_, CartaoConfirmacaoSql>(
                    "SELECT cartao_id, app_slug, titular_pessoa, conversa_id, acao_resumo, \
                     estado, criado_em, expira_em, decidido_em \
                     FROM apps_cartoes_confirmacao WHERE cartao_id = ?1",
                )
                .bind(&cid)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                {
                    if ex.app_slug == slug
                        && ex.titular_pessoa == titular
                        && ex.conversa_id == conv
                        && ex.acao_resumo == resumo
                    {
                        return converter_cartao_sql(ex);
                    }
                    return Err(ErroC4::conflito(
                        ERRO_APP_CARTAO_CONFLITO,
                        "cartao_id já registrado com parâmetros diferentes.",
                    )
                    .com_regra("C4-25"));
                }

                sqlx::query(
                    "INSERT INTO apps_cartoes_confirmacao ( \
                         cartao_id, app_slug, titular_pessoa, conversa_id, acao_resumo, \
                         estado, criado_em, expira_em \
                     ) VALUES (?1, ?2, ?3, ?4, ?5, 'pendente', ?6, ?7)",
                )
                .bind(&cid)
                .bind(&slug)
                .bind(&titular)
                .bind(&conv)
                .bind(&resumo)
                .bind(agora_unix_s)
                .bind(expira_em)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                let row = sqlx::query_as::<_, CartaoConfirmacaoSql>(
                    "SELECT cartao_id, app_slug, titular_pessoa, conversa_id, acao_resumo, \
                     estado, criado_em, expira_em, decidido_em \
                     FROM apps_cartoes_confirmacao WHERE cartao_id = ?1",
                )
                .bind(&cid)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                converter_cartao_sql(row)
            })
        })
        .await
    }

    /// Decide cartão em 2 passos via CAS atômico (`pendente -> confirmado | recusado`),
    /// bloqueando replay (`409`), expiração/recuo de relógio (`410`) e outro titular (`403`).
    pub async fn decidir_cartao_confirmacao(
        &self,
        cartao_id: &str,
        ator_pessoa: &str,
        app_slug: &str,
        confirmar: bool,
        agora_unix_s: i64,
    ) -> Result<CartaoConfirmacao2Passos, ErroC4> {
        let cid = cartao_id.to_owned();
        let ator = ator_pessoa.to_owned();
        let slug = app_slug.to_owned();

        enum DecisaoCartaoTx {
            Decidido(CartaoConfirmacao2Passos),
            Expirado,
        }

        let resultado_tx = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let Some(row) = sqlx::query_as::<_, CartaoConfirmacaoSql>(
                    "SELECT cartao_id, app_slug, titular_pessoa, conversa_id, acao_resumo, \
                     estado, criado_em, expira_em, decidido_em \
                     FROM apps_cartoes_confirmacao WHERE cartao_id = ?1",
                )
                .bind(&cid)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                else {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_APP_CARTAO_INVALIDO,
                        "Cartão de confirmação não encontrado.",
                    )
                    .com_regra("C4-25"));
                };

                if row.titular_pessoa != ator || row.app_slug != slug {
                    return Err(ErroC4::proibido(
                        ERRO_APP_CARTAO_INVALIDO,
                        "Cartão de confirmação pertence a outro titular ou app.",
                    )
                    .com_regra("C4-25"));
                }

                if row.estado != "pendente" {
                    return Err(ErroC4::conflito(
                        ERRO_APP_CARTAO_CONFLITO,
                        "Cartão já foi decidido ou expirado (replay bloqueado).",
                    )
                    .com_regra("C4-25"));
                }

                // Recuo de relógio (`agora < criado_em`): falha fechado com rollback (não marca expirado).
                if agora_unix_s < row.criado_em {
                    return Err(ErroC4::nova(
                        410,
                        ERRO_APP_CARTAO_EXPIRADO,
                        "Cartão de confirmação fora da janela temporal (recuo de relógio).",
                        false,
                        Some("C4-25"),
                    ));
                }

                // Expirado de verdade (`agora >= expira_em`): comita `estado = 'expirado'` antes de devolver 410.
                if agora_unix_s >= row.expira_em {
                    sqlx::query(
                        "UPDATE apps_cartoes_confirmacao SET estado = 'expirado' \
                          WHERE cartao_id = ?1 AND estado = 'pendente'",
                    )
                    .bind(&cid)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    return Ok(DecisaoCartaoTx::Expirado);
                }

                let novo_estado = if confirmar { "confirmado" } else { "recusado" };
                let cas = sqlx::query(
                    "UPDATE apps_cartoes_confirmacao \
                        SET estado = ?1, decidido_em = ?2 \
                      WHERE cartao_id = ?3 \
                        AND titular_pessoa = ?4 \
                        AND app_slug = ?5 \
                        AND estado = 'pendente' \
                        AND criado_em <= ?2 \
                        AND expira_em > ?2",
                )
                .bind(novo_estado)
                .bind(agora_unix_s)
                .bind(&cid)
                .bind(&ator)
                .bind(&slug)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if cas.rows_affected() != 1 {
                    return Err(ErroC4::conflito(
                        ERRO_APP_CARTAO_CONFLITO,
                        "Cartão já foi decidido em corrida concorrente.",
                    )
                    .com_regra("C4-25"));
                }

                let atualizado = sqlx::query_as::<_, CartaoConfirmacaoSql>(
                    "SELECT cartao_id, app_slug, titular_pessoa, conversa_id, acao_resumo, \
                     estado, criado_em, expira_em, decidido_em \
                     FROM apps_cartoes_confirmacao WHERE cartao_id = ?1",
                )
                .bind(&cid)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                Ok(DecisaoCartaoTx::Decidido(converter_cartao_sql(atualizado)?))
            })
        })
        .await?;

        let cartao = match resultado_tx {
            DecisaoCartaoTx::Decidido(c) => c,
            DecisaoCartaoTx::Expirado => {
                return Err(ErroC4::nova(
                    410,
                    ERRO_APP_CARTAO_EXPIRADO,
                    "Cartão de confirmação expirado.",
                    false,
                    Some("C4-25"),
                ));
            }
        };

        self.registrar_auditoria(
            ator_pessoa,
            "c4.cartao",
            "app.cartao.decidir",
            app_slug,
            &format!("cartao_id={} confirmar={confirmar}", cartao.cartao_id),
            agora_unix_s,
        )
        .await?;

        Ok(cartao)
    }

    // ── G. Vínculos MCP (`C4-23`), Provas Humanas (`C4-24`) e Nonces de Avisos (`C4-26`) ────

    /// Cria ou renova vínculo MCP por conversa em transação `BEGIN IMMEDIATE`, impondo teto
    /// atômico de `5` apps ativos por conversa (fail-closed sob recuo de relógio, `C4-23`).
    pub async fn vincular_ou_renovar_mcp(
        &self,
        sessao_id: &str,
        app_slug: &str,
        pessoa: &str,
        agora_unix_s: i64,
    ) -> Result<VinculoMcpPersistidoEmitido, ErroC4> {
        if sessao_id.trim().is_empty()
            || sessao_id.len() > 128
            || tem_controle_ou_m73(sessao_id)
            || !validar_slug_com_max(app_slug, 32)
            || pessoa.trim().is_empty()
            || tem_controle_ou_m73(pessoa)
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MCP_VINCULO_INVALIDO,
                "Parâmetros inválidos para vínculo MCP.",
            )
            .com_regra("C4-23.2"));
        }

        let mut entropia = [0u8; MCP_TOKEN_SESSAO_BYTES];
        getrandom::fill(&mut entropia).map_err(|_| {
            ErroC4::erro_interno(
                ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL,
                "Falha de entropia CSPRNG para token de sessão MCP.",
            )
            .com_regra("C4-23.3")
        })?;
        let token_str = codificar_base64url_sem_padding(&entropia);
        zerar_array_anti_dse(&mut entropia);
        let token_hash = sha256_hex(token_str.as_bytes());
        let expira_em = agora_unix_s.saturating_add(MCP_VINCULO_TTL_S);

        let sid = sessao_id.to_owned();
        let slug = app_slug.to_owned();
        let pes = pessoa.to_owned();
        let hash_db = token_hash.clone();

        let (vinculo, papel_efetivo, injetar_instrucoes) =
            em_transacao_imediata(&self.nucleo, move |conn| {
                Box::pin(async move {
                    let conta = carregar_conta_conn(&mut *conn, &pes).await?;
                    if conta.estado != "ativa" {
                        return Err(ErroC4::nao_autenticado(
                            ERRO_ACESSO_NAO_AUTENTICADO,
                            "Conta inativa ou suspensa.",
                        )
                        .com_regra("C4-23.2"));
                    }
                    if conta.escopo_acesso == "so_apps" {
                        return Err(ErroC4::proibido(
                            ERRO_ACESSO_SOMENTE_APPS,
                            "Conta somente_apps não pode vincular MCP em conversas.",
                        )
                        .com_regra("C4-37"));
                    }

                    let Some(app) = obter_app_conn(&mut *conn, &slug).await? else {
                        return Err(ErroC4::nao_encontrado(
                            ERRO_APP_MCP_DESABILITADO,
                            "App não encontrado.",
                        )
                        .com_regra("C4-23.1"));
                    };
                    if app.mcp_habilitado == 0 || app.estado != "no_ar" {
                        return Err(ErroC4::proibido(
                            ERRO_APP_MCP_DESABILITADO,
                            "Servidor MCP desabilitado ou app fora do ar.",
                        )
                        .com_regra("C4-23.1"));
                    }

                    let papel_efetivo = resolver_acesso_app_conn(&mut *conn, &slug, &pes).await?;

                    let existente = sqlx::query_as::<_, VinculoMcpLinha>(
                        "SELECT sessao_id, app_slug, pessoa, token_sessao_hash, \
                         instrucoes_injetadas, criado_em, renovado_em, expira_em, revogado_em \
                         FROM apps_mcp_vinculos WHERE sessao_id = ?1 AND app_slug = ?2",
                    )
                    .bind(&sid)
                    .bind(&slug)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;

                    if let Some(ref ex) = existente
                        && ex.pessoa != pes
                    {
                        return Err(ErroC4::proibido(
                            ERRO_APP_MCP_VINCULO_INVALIDO,
                            "Vínculo MCP desta conversa pertence a outro titular.",
                        )
                        .com_regra("C4-23.2"));
                    }

                    let ocupa_cota_mesmo = existente
                        .as_ref()
                        .is_some_and(|v| v.revogado_em.is_none() && agora_unix_s < v.expira_em);

                    if let Some(ref ex) = existente
                        && ex.revogado_em.is_none()
                        && agora_unix_s < ex.renovado_em
                    {
                        return Err(ErroC4::nao_autenticado(
                            ERRO_APP_MCP_VINCULO_INVALIDO,
                            "Recuo de relógio recusado na renovação de vínculo MCP (fail-closed).",
                        )
                        .com_regra("C4-23.2"));
                    }

                    // Recuo de relógio fail-closed: se houver vínculo ativo na conversa com
                    // `expira_em > agora_unix_s`, ele continua contando na cota de 5!
                    if !ocupa_cota_mesmo {
                        let ativos: i64 = sqlx::query_scalar(
                            "SELECT COUNT(*) FROM apps_mcp_vinculos \
                             WHERE sessao_id = ?1 AND revogado_em IS NULL AND expira_em > ?2",
                        )
                        .bind(&sid)
                        .bind(agora_unix_s)
                        .fetch_one(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;

                        if usize::try_from(ativos).unwrap_or(usize::MAX) >= MCP_MAX_APPS_POR_CONVERSA
                        {
                            return Err(ErroC4::entidade_improcesavel(
                                ERRO_APP_LIMITE_MCP_CONVERSA,
                                format!(
                                    "Conversa atingiu o limite de {MCP_MAX_APPS_POR_CONVERSA} apps MCP vinculados simultaneamente."
                                ),
                            )
                            .com_regra("C4-23.2"));
                        }
                    }

                    let ja_injetou = existente
                        .as_ref()
                        .is_some_and(|v| v.instrucoes_injetadas != 0);
                    let injetar_agora = app.mcp_instrucoes_rel.is_some() && !ja_injetou;
                    let instrucoes_final = i64::from(ja_injetou || injetar_agora);

                    sqlx::query(
                        "INSERT INTO apps_mcp_vinculos ( \
                             sessao_id, app_slug, pessoa, token_sessao_hash, \
                             instrucoes_injetadas, criado_em, renovado_em, expira_em, revogado_em \
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7, NULL) \
                         ON CONFLICT(sessao_id, app_slug) DO UPDATE SET \
                             token_sessao_hash = excluded.token_sessao_hash, \
                             instrucoes_injetadas = excluded.instrucoes_injetadas, \
                             renovado_em = excluded.renovado_em, \
                             expira_em = excluded.expira_em, \
                             revogado_em = NULL \
                           WHERE apps_mcp_vinculos.pessoa = excluded.pessoa",
                    )
                    .bind(&sid)
                    .bind(&slug)
                    .bind(&pes)
                    .bind(&hash_db)
                    .bind(instrucoes_final)
                    .bind(agora_unix_s)
                    .bind(expira_em)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;

                    let linha = sqlx::query_as::<_, VinculoMcpLinha>(
                        "SELECT sessao_id, app_slug, pessoa, token_sessao_hash, \
                         instrucoes_injetadas, criado_em, renovado_em, expira_em, revogado_em \
                         FROM apps_mcp_vinculos WHERE sessao_id = ?1 AND app_slug = ?2",
                    )
                    .bind(&sid)
                    .bind(&slug)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;

                    Ok((linha, papel_efetivo, injetar_agora))
                })
            })
            .await?;

        Ok(VinculoMcpPersistidoEmitido {
            token_sessao_claro: SegredoZeroizado::novo(token_str),
            vinculo,
            papel_app_efetivo: papel_efetivo,
            injetar_instrucoes_neste_turno: injetar_instrucoes,
        })
    }

    pub async fn validar_vinculo_mcp(
        &self,
        sessao_id: &str,
        app_slug: &str,
        pessoa: &str,
        token_claro: &str,
        agora_unix_s: i64,
    ) -> Result<VinculoMcpLinha, ErroC4> {
        let erro_401 = || {
            ErroC4::nao_autenticado(
                ERRO_APP_MCP_VINCULO_INVALIDO,
                "Vínculo MCP inválido, expirado, revogado ou não autorizado.",
            )
            .com_regra("C4-23.3")
        };

        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sqlx)?;
        let Some(v) = sqlx::query_as::<_, VinculoMcpLinha>(
            "SELECT sessao_id, app_slug, pessoa, token_sessao_hash, instrucoes_injetadas, \
             criado_em, renovado_em, expira_em, revogado_em \
             FROM apps_mcp_vinculos WHERE sessao_id = ?1 AND app_slug = ?2",
        )
        .bind(sessao_id)
        .bind(app_slug)
        .fetch_optional(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?
        else {
            return Err(erro_401());
        };

        // Valida hash do token em tempo constante ANTES de comparar titular (`v.pessoa`),
        // devolvendo `401` uniforme sem oráculo de titularidade (`C4-23.3`).
        let hash_fornecido = sha256_hex(token_claro.as_bytes());
        let ttl = v.expira_em.saturating_sub(v.renovado_em);
        if !igual_tempo_constante(hash_fornecido.as_bytes(), v.token_sessao_hash.as_bytes())
            || v.pessoa != pessoa
            || v.revogado_em.is_some()
            || v.expira_em <= v.renovado_em
            || ttl > MCP_VINCULO_TTL_S
            || agora_unix_s < v.renovado_em
            || agora_unix_s >= v.expira_em
        {
            return Err(erro_401());
        }

        // Revalida conta ativa, escopo não `so_apps`, app no ar com MCP habilitado e acesso vigente.
        let Ok(conta) = carregar_conta_conn(&mut conn, pessoa).await else {
            return Err(erro_401());
        };
        if conta.estado != "ativa" || conta.escopo_acesso == "so_apps" {
            return Err(erro_401());
        }
        let Some(app) = obter_app_conn(&mut conn, app_slug).await? else {
            return Err(erro_401());
        };
        if app.mcp_habilitado == 0 || app.estado != "no_ar" {
            return Err(erro_401());
        }
        if resolver_acesso_app_conn(&mut conn, app_slug, pessoa)
            .await
            .is_err()
        {
            return Err(erro_401());
        }

        Ok(v)
    }

    pub async fn revogar_vinculos_mcp_conversa(
        &self,
        sessao_id: &str,
        agora_unix_s: i64,
    ) -> Result<u64, ErroC4> {
        let res = sqlx::query(
            "UPDATE apps_mcp_vinculos SET revogado_em = ?1 \
              WHERE sessao_id = ?2 AND revogado_em IS NULL",
        )
        .bind(agora_unix_s)
        .bind(sessao_id)
        .execute(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)?;
        Ok(res.rows_affected())
    }

    /// Verifica criptograficamente e consome em uso único CAS (`ON CONFLICT DO NOTHING` +
    /// `rows_affected() == 1`) a prova da última mensagem humana (`C4-24`, `APP-32`/`APP-33`),
    /// bloqueando replay com `409 app.mcp_prova_humana_replay` inclusive sob concorrência paralela.
    pub async fn verificar_e_consumir_prova_humana(
        &self,
        prova_token: &str,
        esperado: &ContextoEsperadoProvaHumana,
        segredo_hmac: &[u8],
        agora_unix_s: i64,
    ) -> Result<PayloadProvaHumana, ErroC4> {
        let (payload, prova_hash) =
            validar_prova_humana_criptografica(prova_token, esperado, segredo_hmac, agora_unix_s)?;

        let retencao_ate = payload.expira_em.saturating_add(TTL_PROVA_HUMANA_MAX_S);
        let payload_clone = payload.clone();
        let hash_db = prova_hash.clone();

        let inseriu = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let res = sqlx::query(
                    "INSERT INTO apps_mcp_provas_humanas ( \
                         prova_hash, conversa_id, app_slug, pessoa, ferramenta, \
                         mensagem_humana_id, evento_seq_global, emitido_em, expira_em, \
                         consumido_em, retencao_ate \
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
                     ON CONFLICT(prova_hash) DO NOTHING",
                )
                .bind(&hash_db)
                .bind(&payload_clone.conversa_id)
                .bind(&payload_clone.app_slug)
                .bind(&payload_clone.pessoa)
                .bind(&payload_clone.ferramenta)
                .bind(&payload_clone.mensagem_humana_id)
                .bind(&payload_clone.evento_seq_global)
                .bind(payload_clone.emitido_em)
                .bind(payload_clone.expira_em)
                .bind(agora_unix_s)
                .bind(retencao_ate)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                Ok(res.rows_affected() == 1)
            })
        })
        .await?;

        if !inseriu {
            let _ = self
                .registrar_auditoria(
                    &payload.pessoa,
                    "c4.mcp",
                    "mcp.prova_humana.replay_409",
                    &payload.app_slug,
                    &format!(
                        "conversa={} ferramenta={}",
                        payload.conversa_id, payload.ferramenta
                    ),
                    agora_unix_s,
                )
                .await;
            return Err(ErroC4::conflito(
                ERRO_APP_MCP_PROVA_HUMANA_REPLAY,
                "Prova humana já consumida (replay bloqueado).",
            )
            .com_regra("C4-24.2"));
        }

        self.registrar_auditoria(
            &payload.pessoa,
            "c4.mcp",
            "mcp.prova_humana.consumida",
            &payload.app_slug,
            &format!(
                "conversa={} ferramenta={} seq={}",
                payload.conversa_id, payload.ferramenta, payload.evento_seq_global
            ),
            agora_unix_s,
        )
        .await?;

        Ok(payload)
    }

    /// Registra atomicamente nonce de aviso assinado (`apps_avisos_nonces`, `C4-26.2/.3`),
    /// impondo anti-replay (`409 app.aviso_repetido`) e teto `60/h` em janela deslizante fail-closed.
    pub async fn registrar_nonce_aviso_app(
        &self,
        app_slug: &str,
        nonce_hash: &str,
        assunto_id: Option<&str>,
        agora_unix_s: i64,
    ) -> Result<(), (ErroC4, Option<i64>)> {
        if !validar_slug_com_max(app_slug, 32) || !eh_hex_minusculo_exato(nonce_hash, 64) {
            return Err((
                ErroC4::entrada_invalida(
                    ERRO_APP_AVISO_REPETIDO,
                    "Parâmetros inválidos para registro de nonce de aviso.",
                )
                .com_regra("C4-26.2"),
                None,
            ));
        }
        let expira_em = agora_unix_s.saturating_add(AVISO_APP_RETENCAO_NONCE_MIN_S);
        let limiar_janela = agora_unix_s.saturating_sub(JANELA_HORA_S);

        let slug = app_slug.to_owned();
        let nh = nonce_hash.to_owned();
        let assunto = assunto_id.map(str::to_owned);

        em_transacao_imediata_erro(
            &self.nucleo,
            |e| (mapear_erro_sqlx(e), None),
            move |conn| {
                Box::pin(async move {
                    let ja_existe: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM apps_avisos_nonces \
                         WHERE app_slug = ?1 AND nonce_hash = ?2",
                    )
                    .bind(&slug)
                    .bind(&nh)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| (mapear_erro_sqlx(e), None))?;
                    if ja_existe > 0 {
                        return Err((
                            ErroC4::conflito(
                                ERRO_APP_AVISO_REPETIDO,
                                "Nonce de aviso já utilizado (replay bloqueado).",
                            )
                            .com_regra("C4-26.2"),
                            None,
                        ));
                    }

                    let recentes: Vec<i64> = sqlx::query_scalar(
                        "SELECT criado_em FROM apps_avisos_nonces \
                         WHERE app_slug = ?1 AND criado_em > ?2 \
                         ORDER BY criado_em ASC",
                    )
                    .bind(&slug)
                    .bind(limiar_janela)
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(|e| (mapear_erro_sqlx(e), None))?;

                    if recentes.len() >= AVISO_APP_LIMITE_HORA {
                        let limiar_ts =
                            recentes[recentes.len() - AVISO_APP_LIMITE_HORA].min(agora_unix_s);
                        let retry_after = limiar_ts
                            .saturating_add(JANELA_HORA_S)
                            .saturating_sub(agora_unix_s)
                            .clamp(1, JANELA_HORA_S);
                        return Err((
                            ErroC4::muitas_requisicoes(
                                ERRO_APP_LIMITE_AVISOS,
                                "Limite de 60 avisos por hora atingido para este app.",
                            )
                            .com_regra("C4-26.3"),
                            Some(retry_after),
                        ));
                    }

                    let ins = sqlx::query(
                        "INSERT INTO apps_avisos_nonces (app_slug, nonce_hash, assunto_id, criado_em, expira_em) \
                         VALUES (?1, ?2, ?3, ?4, ?5) \
                         ON CONFLICT(app_slug, nonce_hash) DO NOTHING",
                    )
                    .bind(&slug)
                    .bind(&nh)
                    .bind(&assunto)
                    .bind(agora_unix_s)
                    .bind(expira_em)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| (mapear_erro_sqlx(e), None))?;

                    if ins.rows_affected() != 1 {
                        return Err((
                            ErroC4::conflito(
                                ERRO_APP_AVISO_REPETIDO,
                                "Nonce de aviso já utilizado (replay bloqueado).",
                            )
                            .com_regra("C4-26.2"),
                            None,
                        ));
                    }
                    Ok(())
                })
            },
        )
        .await
    }

    /// Poda em lote dos nonces de aviso vencidos (`expira_em < agora_unix_s`) em
    /// `apps_avisos_nonces` (`C4-26.2`, PLANO-Z K3). Apaga no máximo `lote` linhas por chamada
    /// (limitado a [`PODA_NONCES_LOTE_MAX`]; `0` não apaga nada), as que vencem primeiro, via
    /// subselect do `rowid` sobre o índice `idx_apps_av_nonces_expira`. Devolve quantas apagou:
    /// quem chama repete enquanto vier `== lote`.
    pub async fn podar_nonces_avisos_expirados(
        &self,
        agora_unix_s: i64,
        lote: u32,
    ) -> Result<u64, ErroC4> {
        let lote = lote.min(PODA_NONCES_LOTE_MAX);
        if lote == 0 {
            return Ok(0);
        }
        let res = sqlx::query(
            "DELETE FROM apps_avisos_nonces WHERE rowid IN ( \
                 SELECT rowid FROM apps_avisos_nonces \
                  WHERE expira_em < ?1 \
                  ORDER BY expira_em ASC \
                  LIMIT ?2)",
        )
        .bind(agora_unix_s)
        .bind(i64::from(lote))
        .execute(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)?;
        Ok(res.rows_affected())
    }

    // ── H. Publicados (`C4-27..C4-31`), Janela Deslizante Senha e Estado Prévia ───

    /// Cria um publicado (`foto`, `aovivo`, `docker` ou `porta` `EP11-03`) validando domínios,
    /// colisões, flags, `config_hash_sha256` e gravação da aprovação `PUB-15` (`C4-27..C4-31`).
    pub async fn criar_publicado(
        &self,
        entrada: &EntradaCriarPublicado,
        agora_unix_s: i64,
    ) -> Result<PublicadoLinha, ErroC4> {
        let textos = validar_textos_publicado(&TextosPublicado {
            titulo: Some(entrada.titulo.clone()),
            descricao: Some(entrada.descricao.clone()),
        })?;
        validar_flags_visibilidade(
            entrada.visibilidade,
            entrada.permitir_indexacao,
            entrada.permitir_embed_midia,
        )?;
        if entrada.visibilidade == VisibilidadePublicado::Senha {
            match entrada.senha_hash.as_deref() {
                Some(h) if h.starts_with("$argon2id$v=19$") => {}
                _ => {
                    return Err(ErroC4::entrada_invalida(
                        ERRO_PUBLICADO_SENHA_INVALIDA,
                        "visibilidade == senha exige senha_hash Argon2id v19.",
                    )
                    .com_regra("C4-29.2"));
                }
            }
        } else if let Some(h) = entrada.senha_hash.as_deref()
            && !h.starts_with("$argon2id$v=19$")
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_PUBLICADO_SENHA_INVALIDA,
                "senha_hash deve estar no formato Argon2id v19.",
            )
            .com_regra("C4-29.2"));
        }

        let mut ent = entrada.clone();
        ent.titulo = textos.titulo.unwrap_or_default();
        ent.descricao = textos.descricao.unwrap_or_default();
        let linha = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let doms = carregar_dominios_validados_conn(&mut *conn).await?;
                let _dom_pub = exigir_dominio_publicados(&doms)?;

                let mut slugs_apps: Vec<String> =
                    sqlx::query_scalar("SELECT slug FROM apps_hospedados")
                        .fetch_all(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                let slugs_man: Vec<String> = sqlx::query_scalar("SELECT slug FROM apps_manuais")
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                slugs_apps.extend(slugs_man);
                let slugs_pubs: Vec<String> = sqlx::query_scalar("SELECT slug FROM publicados")
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                validar_slug_publicado(&ent.slug, &slugs_apps, &slugs_pubs)?;

                let portas_em_uso = coletar_portas_em_uso_conn(&mut *conn, None).await?;
                let (itens_qtd, tamanho_bytes, memoria_mb, cpu_pct, hibernar, container_nome) =
                    match ent.modo {
                        ModoPublicado::Foto => {
                            if ent.porta_local.is_some() {
                                return Err(ErroC4::entrada_invalida(
                                    ERRO_PUBLICADO_PORTA_INVALIDA,
                                    "porta_local só vale nos modos docker e porta.",
                                )
                                .com_regra("C4-27.2"));
                            }
                            let total_bytes =
                                validar_snapshot_foto(&ent.origem_rel, &ent.itens_snapshot_foto)?;
                            let qtd = i64::try_from(ent.itens_snapshot_foto.len()).unwrap_or(0);
                            let tam = i64::try_from(total_bytes).unwrap_or(i64::MAX);
                            (qtd, tam, 512i64, 100i64, 0i64, None)
                        }
                        ModoPublicado::Aovivo => {
                            if ent.porta_local.is_some() {
                                return Err(ErroC4::entrada_invalida(
                                    ERRO_PUBLICADO_PORTA_INVALIDA,
                                    "porta_local só vale nos modos docker e porta.",
                                )
                                .com_regra("C4-27.3"));
                            }
                            validar_origem_aovivo(&ent.origem_rel, &ent.arquivos_permitidos)?;
                            (1i64, 0i64, 512i64, 100i64, 0i64, None)
                        }
                        ModoPublicado::Docker => {
                            validar_origem_rel_basica(&ent.origem_rel)?;
                            let porta = ent.porta_local.ok_or_else(|| {
                                ErroC4::entrada_invalida(
                                    ERRO_PUBLICADO_COLISAO_PORTA,
                                    "porta_local é obrigatória no modo docker.",
                                )
                                .com_regra("C4-28.1")
                            })?;
                            let container = ent.container_nome.clone().unwrap_or_default();
                            let mem = ent.memoria_max_mb.unwrap_or(512);
                            let cpu = ent.cpu_quota_pct.unwrap_or(100);
                            let hib = ent.hibernar_inativo.unwrap_or(true);
                            validar_publicado_docker(
                                &ConfigPublicadoDocker {
                                    bind_host: "127.0.0.1".to_owned(),
                                    porta_local: porta,
                                    container_nome: container.clone(),
                                    memoria_max_mb: mem,
                                    cpu_quota_pct: cpu,
                                    hibernar_inativo: hib,
                                },
                                &portas_em_uso,
                            )?;
                            (
                                1i64,
                                0i64,
                                i64::from(mem),
                                i64::from(cpu),
                                i64::from(hib),
                                Some(container),
                            )
                        }
                        ModoPublicado::Porta => {
                            validar_origem_rel_basica(&ent.origem_rel)?;
                            let porta = ent.porta_local.ok_or_else(|| {
                                ErroC4::entrada_invalida(
                                    ERRO_PUBLICADO_COLISAO_PORTA,
                                    "porta_local é obrigatória no modo porta.",
                                )
                                .com_regra("C4-28.6")
                            })?;
                            let validado = validar_publicado_porta(
                                &ConfigPublicadoPorta {
                                    bind_host: "127.0.0.1".to_owned(),
                                    porta_local: porta,
                                    container_nome: ent.container_nome.clone(),
                                    visibilidade: ent.visibilidade,
                                    confirmar_servico_proprio_ou_publico: ent
                                        .confirmar_servico_proprio_ou_publico,
                                    hibernar_inativo_solicitado: ent.hibernar_inativo,
                                },
                                &ent.portas_nucleo_reservadas,
                                &portas_em_uso,
                            )?;
                            // Modo `porta` sempre grava `hibernar_inativo = 0` (`C4-28.6`).
                            (
                                1i64,
                                0i64,
                                512i64,
                                100i64,
                                i64::from(validado.hibernar_inativo),
                                None,
                            )
                        }
                    };

                let dominio_normalizado = if let Some(ref dom_cru) = ent.dominio_proprio {
                    let existentes: Vec<String> = sqlx::query_scalar(
                        "SELECT dominio_proprio FROM publicados WHERE dominio_proprio IS NOT NULL",
                    )
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    let norm = validar_dominio_proprio_publicado(
                        dom_cru,
                        &doms,
                        &existentes,
                        &ent.ips_resolvidos_dominio,
                    )?;
                    Some(norm)
                } else {
                    None
                };

                let arquivos_json = canonizar_arquivos_permitidos_json(&ent.arquivos_permitidos);
                let cfg_hash = calcular_config_hash_sha256(&ConfigHashPublicado {
                    slug: ent.slug.clone(),
                    modo: ent.modo,
                    visibilidade: ent.visibilidade,
                    versao_senha: 1,
                    dominio_proprio: dominio_normalizado.clone(),
                    origem_rel: ent.origem_rel.clone(),
                    arquivos_permitidos: ent.arquivos_permitidos.clone(),
                    porta_local: ent.porta_local,
                    permitir_embed_midia: ent.permitir_embed_midia,
                    permitir_indexacao: ent.permitir_indexacao,
                });

                let pede_externo = ent.visibilidade != VisibilidadePublicado::Time
                    || dominio_normalizado.is_some();
                let (aprov_hash, lib_por, lib_em) = if pede_externo && ent.aprovado_por_admin_nivel3
                {
                    (
                        Some(cfg_hash.clone()),
                        Some(ent.criado_por.clone()),
                        Some(agora_unix_s),
                    )
                } else {
                    (None, None, None)
                };
                let tls_estado = if dominio_normalizado.is_some() {
                    "pendente_dns"
                } else {
                    "nenhum"
                };

                sqlx::query(
                    "INSERT INTO publicados ( \
                         slug, titulo, descricao, modo, area_id, origem_rel, \
                         arquivos_permitidos_json, itens_qtd, tamanho_total_bytes, visibilidade, \
                         senha_hash, versao_senha, dominio_proprio, dominio_tls_estado, \
                         porta_local, container_nome, memoria_max_mb, cpu_quota_pct, \
                         hibernar_inativo, permitir_indexacao, permitir_embed_midia, estado, \
                         origem_sha256, origem_alterada, config_hash_sha256, \
                         aprovacao_hash_sha256, liberado_por, liberado_em, criado_por, \
                         criado_em, atualizado_em, etag \
                     ) VALUES ( \
                         ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, ?12, ?13, ?14, ?15, \
                         ?16, ?17, ?18, ?19, ?20, 'ativo', ?21, 0, ?22, ?23, ?24, ?25, ?26, \
                         ?27, ?27, ?28 \
                     )",
                )
                .bind(&ent.slug)
                .bind(&ent.titulo)
                .bind(&ent.descricao)
                .bind(ent.modo.as_str())
                .bind(&ent.area_id)
                .bind(&ent.origem_rel)
                .bind(&arquivos_json)
                .bind(itens_qtd)
                .bind(tamanho_bytes)
                .bind(ent.visibilidade.as_str())
                .bind(&ent.senha_hash)
                .bind(&dominio_normalizado)
                .bind(tls_estado)
                .bind(ent.porta_local.map(i64::from))
                .bind(&container_nome)
                .bind(memoria_mb)
                .bind(cpu_pct)
                .bind(hibernar)
                .bind(i64::from(ent.permitir_indexacao))
                .bind(i64::from(ent.permitir_embed_midia))
                .bind(&ent.origem_sha256)
                .bind(&cfg_hash)
                .bind(&aprov_hash)
                .bind(&lib_por)
                .bind(lib_em)
                .bind(&ent.criado_por)
                .bind(agora_unix_s)
                .bind(&ent.etag)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                let linha = obter_publicado_conn(&mut *conn, &ent.slug)
                    .await?
                    .ok_or_else(|| {
                        ErroC4::erro_interno(
                            ERRO_REPOSITORIO_SQLITE,
                            "Publicado recém-criado não encontrado.",
                        )
                    })?;
                emitir_evento_publicado_estado_conn(
                    &mut *conn,
                    &linha,
                    &ent.criado_por,
                    agora_unix_s,
                )
                .await?;
                Ok(linha)
            })
        })
        .await?;

        self.registrar_auditoria(
            &entrada.criado_por,
            "c4.publicado",
            "publicado.criar",
            &linha.slug,
            &format!(
                "modo={} visibilidade={} aprovado={}",
                linha.modo,
                linha.visibilidade,
                linha.aprovacao_hash_sha256.is_some()
            ),
            agora_unix_s,
        )
        .await?;

        Ok(linha)
    }

    pub async fn obter_publicado(&self, slug: &str) -> Result<Option<PublicadoLinha>, ErroC4> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sqlx)?;
        obter_publicado_conn(&mut conn, slug).await
    }

    /// Aprova exposição externa (`PUB-15`, `C4-30`) conferindo atomicamente `config_hash_sha256`.
    pub async fn liberar_publicado_pub15(
        &self,
        slug: &str,
        hash_solicitado: &str,
        admin_pessoa: &str,
        agora_unix_s: i64,
    ) -> Result<PublicadoLinha, ErroC4> {
        let slug_owned = slug.to_owned();
        let hash_req = hash_solicitado.to_owned();
        let admin = admin_pessoa.to_owned();

        let linha = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let Some(atual) = obter_publicado_conn(&mut *conn, &slug_owned).await? else {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_PUBLICADO_NAO_ENCONTRADO,
                        "Publicado não encontrado.",
                    )
                    .com_regra("C4-30.2"));
                };
                let cfg = config_hash_de_linha(&atual)?;
                let hash_valido = validar_liberacao_pub15(&hash_req, &cfg)?;

                let upd = sqlx::query(
                    "UPDATE publicados \
                        SET aprovacao_hash_sha256 = ?1, \
                            liberado_por = ?2, \
                            liberado_em = ?3, \
                            atualizado_em = ?3 \
                      WHERE slug = ?4 AND config_hash_sha256 = ?1",
                )
                .bind(&hash_valido)
                .bind(&admin)
                .bind(agora_unix_s)
                .bind(&slug_owned)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if upd.rows_affected() != 1 {
                    return Err(ErroC4::conflito(
                        ERRO_PUBLICADO_HASH_DIVERGENTE,
                        "Configuração do publicado alterada concorrentemente durante a liberação PUB-15.",
                    )
                    .com_regra("C4-30.2"));
                }

                let linha = obter_publicado_conn(&mut *conn, &slug_owned)
                    .await?
                    .ok_or_else(|| {
                        ErroC4::erro_interno(
                            ERRO_REPOSITORIO_SQLITE,
                            "Publicado não encontrado pós-liberação.",
                        )
                    })?;
                emitir_evento_publicado_estado_conn(&mut *conn, &linha, &admin, agora_unix_s)
                    .await?;
                Ok(linha)
            })
        })
        .await?;

        self.registrar_auditoria(
            admin_pessoa,
            "c4.publicado",
            "publicado.liberar.pub15",
            &linha.slug,
            &format!("visibilidade={}", linha.visibilidade),
            agora_unix_s,
        )
        .await?;

        Ok(linha)
    }

    /// Atualiza parâmetros protegidos de um publicado recalculando `config_hash_sha256`:
    /// sem aprovação Nível 3 de admin, invalida atomicamente `aprovacao_hash_sha256` (`PUB-15`);
    /// se trocar senha, incrementa `versao_senha += 1` e revoga sessões `origem_tipo = 'senha_pub'`.
    pub async fn atualizar_publicado(
        &self,
        slug: &str,
        alteracao: &AlteracaoPublicado,
        agora_unix_s: i64,
    ) -> Result<PublicadoLinha, ErroC4> {
        self.atualizar_publicado_com_textos(
            slug,
            alteracao,
            &TextosPublicado::default(),
            agora_unix_s,
        )
        .await
    }

    /// [`Self::atualizar_publicado`] trocando também `titulo`/`descricao` na mesma transação e no
    /// mesmo CAS de `etag` (`C4-34`, ações A3). Os textos passam por
    /// [`validar_textos_publicado`] antes de abrir a transação; `None` mantém o gravado. Não mexem
    /// no `config_hash_sha256`: a liberação `PUB-15` segue a mesma regra das outras colunas.
    pub async fn atualizar_publicado_com_textos(
        &self,
        slug: &str,
        alteracao: &AlteracaoPublicado,
        textos: &TextosPublicado,
        agora_unix_s: i64,
    ) -> Result<PublicadoLinha, ErroC4> {
        let textos = validar_textos_publicado(textos)?;
        validar_flags_visibilidade(
            alteracao.visibilidade,
            alteracao.permitir_indexacao,
            alteracao.permitir_embed_midia,
        )?;
        if let Some(ref sh) = alteracao.senha_hash_nova
            && !sh.starts_with("$argon2id$v=19$")
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_PUBLICADO_SENHA_INVALIDA,
                "senha_hash_nova deve estar no formato Argon2id v19.",
            )
            .com_regra("C4-29.2"));
        }

        if alteracao.etag_base.trim().is_empty() {
            return Err(ErroC4::entrada_invalida(
                ERRO_PUBLICADO_ETAG_CONFLITO,
                "etag_base é obrigatório para atualização otimista (CAS).",
            )
            .com_regra("C4-34"));
        }

        let slug_owned = slug.to_owned();
        let alt = alteracao.clone();

        let linha = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let Some(atual) = obter_publicado_conn(&mut *conn, &slug_owned).await? else {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_PUBLICADO_NAO_ENCONTRADO,
                        "Publicado não encontrado.",
                    )
                    .com_regra("C4-34"));
                };
                if atual.etag != alt.etag_base {
                    return Err(ErroC4::conflito(
                        ERRO_PUBLICADO_ETAG_CONFLITO,
                        "ETag desatualizado: o publicado foi modificado concorrentemente.",
                    )
                    .com_regra("C4-34"));
                }
                let modo = parsear_modo_publicado(&atual.modo)?;

                // Trava `C4-28.6`: modo `porta` exposto externamente (`publico`/`senha`) exige
                // confirmação explícita `confirmar_servico_proprio_ou_publico == Some(true)`.
                if modo == ModoPublicado::Porta
                    && matches!(
                        alt.visibilidade,
                        VisibilidadePublicado::Publico | VisibilidadePublicado::Senha
                    )
                    && alt.confirmar_servico_proprio_ou_publico != Some(true)
                {
                    return Err(ErroC4::entidade_improcesavel(
                        ERRO_PUBLICADO_CONFIRMACAO_SERVICO_OBRIGATORIA,
                        "Modo porta exposto externamente exige confirmar_servico_proprio_ou_publico = true.",
                    )
                    .com_regra("C4-28.6"));
                }

                // Trava `C4-27.3`: modo `aovivo` exige `origem_rel` e `arquivos_permitidos` válidos.
                if modo == ModoPublicado::Aovivo {
                    validar_origem_aovivo(&atual.origem_rel, &alt.arquivos_permitidos)?;
                }

                // Domínio igual ao atual (depois de normalizado) não é revalidado: nada de DNS nem
                // de checagem de zona para quem só mudou outro campo (Z12b item 1a).
                let dominio_inalterado = alt.dominio_proprio.as_deref().and_then(|dom_cru| {
                    let norm = validar_fqdn_ascii(dom_cru).ok()?;
                    atual
                        .dominio_proprio
                        .as_deref()
                        .filter(|d| d.eq_ignore_ascii_case(&norm))
                        .map(str::to_owned)
                });
                let dominio_norm = if dominio_inalterado.is_some() {
                    dominio_inalterado
                } else if let Some(ref dom_cru) = alt.dominio_proprio {
                    let doms = carregar_dominios_validados_conn(&mut *conn).await?;
                    let existentes: Vec<String> = sqlx::query_scalar(
                        "SELECT dominio_proprio FROM publicados \
                         WHERE dominio_proprio IS NOT NULL AND slug != ?1",
                    )
                    .bind(&slug_owned)
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    Some(validar_dominio_proprio_publicado(
                        dom_cru,
                        &doms,
                        &existentes,
                        &alt.ips_resolvidos_dominio,
                    )?)
                } else {
                    None
                };

                let senha_atual: Option<String> =
                    sqlx::query_scalar("SELECT senha_hash FROM publicados WHERE slug = ?1")
                        .bind(&slug_owned)
                        .fetch_one(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;

                let trocou_senha = alt.senha_hash_nova.is_some();
                let senha_final = alt.senha_hash_nova.clone().or(senha_atual);
                if alt.visibilidade == VisibilidadePublicado::Senha && senha_final.is_none() {
                    return Err(ErroC4::entrada_invalida(
                        ERRO_PUBLICADO_SENHA_INVALIDA,
                        "Publicado com visibilidade senha exige senha_hash.",
                    )
                    .com_regra("C4-29.2"));
                }

                let nova_versao_senha = if trocou_senha {
                    atual.versao_senha.saturating_add(1)
                } else {
                    atual.versao_senha
                };
                let versao_u64 = u64::try_from(nova_versao_senha).unwrap_or(1);
                let porta_u16 = atual.porta_local.and_then(|p| u16::try_from(p).ok());
                let arquivos_json = canonizar_arquivos_permitidos_json(&alt.arquivos_permitidos);

                let novo_hash = calcular_config_hash_sha256(&ConfigHashPublicado {
                    slug: atual.slug.clone(),
                    modo,
                    visibilidade: alt.visibilidade,
                    versao_senha: versao_u64,
                    dominio_proprio: dominio_norm.clone(),
                    origem_rel: atual.origem_rel.clone(),
                    arquivos_permitidos: alt.arquivos_permitidos.clone(),
                    porta_local: porta_u16,
                    permitir_embed_midia: alt.permitir_embed_midia,
                    permitir_indexacao: alt.permitir_indexacao,
                });

                let pede_externo =
                    alt.visibilidade != VisibilidadePublicado::Time || dominio_norm.is_some();
                // Liberação: Nível 3 de admin agora grava a nova; configuração igual à já
                // liberada mantém a liberação atual (Z12b item 1b); mudou sem Nível 3, cai.
                let (aprov_hash, lib_por, lib_em) = if pede_externo && alt.aprovado_por_admin_nivel3
                {
                    (
                        Some(novo_hash.clone()),
                        Some(alt.ator_pessoa.clone()),
                        Some(agora_unix_s),
                    )
                } else if pede_externo
                    && atual.aprovacao_hash_sha256.as_deref() == Some(novo_hash.as_str())
                {
                    (
                        atual.aprovacao_hash_sha256.clone(),
                        atual.liberado_por.clone(),
                        atual.liberado_em,
                    )
                } else {
                    (None, None, None)
                };
                let tls_estado = if dominio_norm.is_none() {
                    "nenhum"
                } else if dominio_norm == atual.dominio_proprio {
                    atual.dominio_tls_estado.as_str()
                } else {
                    "pendente_dns"
                };

                let upd = sqlx::query(
                    "UPDATE publicados \
                        SET visibilidade = ?1, \
                            senha_hash = ?2, \
                            versao_senha = ?3, \
                            dominio_proprio = ?4, \
                            dominio_tls_estado = ?5, \
                            arquivos_permitidos_json = ?6, \
                            permitir_indexacao = ?7, \
                            permitir_embed_midia = ?8, \
                            config_hash_sha256 = ?9, \
                            aprovacao_hash_sha256 = ?10, \
                            liberado_por = ?11, \
                            liberado_em = ?12, \
                            atualizado_em = ?13, \
                            etag = ?14, \
                            titulo = COALESCE(?17, titulo), \
                            descricao = COALESCE(?18, descricao) \
                      WHERE slug = ?15 AND etag = ?16",
                )
                .bind(alt.visibilidade.as_str())
                .bind(&senha_final)
                .bind(nova_versao_senha)
                .bind(&dominio_norm)
                .bind(tls_estado)
                .bind(&arquivos_json)
                .bind(i64::from(alt.permitir_indexacao))
                .bind(i64::from(alt.permitir_embed_midia))
                .bind(&novo_hash)
                .bind(&aprov_hash)
                .bind(&lib_por)
                .bind(lib_em)
                .bind(agora_unix_s)
                .bind(&alt.etag)
                .bind(&slug_owned)
                .bind(&alt.etag_base)
                .bind(&textos.titulo)
                .bind(&textos.descricao)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if upd.rows_affected() != 1 {
                    return Err(ErroC4::conflito(
                        ERRO_PUBLICADO_ETAG_CONFLITO,
                        "ETag desatualizado no CAS de atualização do publicado.",
                    )
                    .com_regra("C4-34"));
                }

                if trocou_senha
                    || alt.visibilidade != VisibilidadePublicado::Senha
                    || aprov_hash.is_none()
                {
                    sqlx::query(
                        "UPDATE apps_sessoes SET revogada_em = ?1 \
                          WHERE tipo_alvo = 'publicado' AND alvo_slug = ?2 \
                            AND origem_tipo = 'senha_pub' AND revogada_em IS NULL",
                    )
                    .bind(agora_unix_s)
                    .bind(&slug_owned)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                }

                let linha = obter_publicado_conn(&mut *conn, &slug_owned)
                    .await?
                    .ok_or_else(|| {
                        ErroC4::erro_interno(
                            ERRO_REPOSITORIO_SQLITE,
                            "Publicado não encontrado pós-atualização.",
                        )
                    })?;
                emitir_evento_publicado_estado_conn(&mut *conn, &linha, &alt.ator_pessoa, agora_unix_s)
                    .await?;
                Ok(linha)
            })
        })
        .await?;

        Ok(linha)
    }

    /// Remove um publicado (`DELETE /api/v1/publicados/{slug}`, PLANO-Z R9) numa transação
    /// `BEGIN IMMEDIATE`: revoga as sessões `__Host-pub_*` e os bilhetes ainda não usados do
    /// publicado, apaga as tentativas de senha e a linha de `publicados`, e grava
    /// `publicado.estado` no outbox com `estado = "removido"` (mesmo envelope dos irmãos).
    /// Auditoria `c4.publicado` / `publicado.remover` depois do commit, como `criar_publicado`.
    ///
    /// Devolve `false` se o slug não existe (quem chama responde `404`). Não confere permissão
    /// (é da rota) nem para container ou porta de `docker`/`porta`: quem chama desliga o
    /// processo antes. Aceita slug hoje reservado (só confere o formato), para que um publicado
    /// antigo com esse nome ainda possa ser removido.
    pub async fn remover_publicado(
        &self,
        slug: &str,
        ator_pessoa: &str,
        agora_unix_s: i64,
    ) -> Result<bool, ErroC4> {
        self.remover_publicado_com_detalhe(slug, ator_pessoa, None, agora_unix_s)
            .await
    }

    /// Igual a [`Self::remover_publicado`], anexando um sufixo opcional no detalhe da auditoria
    /// (`c4.publicado` / `publicado.remover`), ex.: `via=mcp conversa=123` ou `via=operador_local`.
    pub async fn remover_publicado_com_detalhe(
        &self,
        slug: &str,
        ator_pessoa: &str,
        detalhe_extra: Option<&str>,
        agora_unix_s: i64,
    ) -> Result<bool, ErroC4> {
        Ok(self
            .remover_publicado_com_restricao(
                slug,
                ator_pessoa,
                &RestricaoRemocaoPublicado::default(),
                detalhe_extra,
                agora_unix_s,
            )
            .await?
            .is_some())
    }

    /// Igual a [`Self::remover_publicado_com_detalhe`], mas confere [`RestricaoRemocaoPublicado`]
    /// atomicamente dentro da transação `BEGIN IMMEDIATE` (evitando TOCTOU) e devolve o `modo`
    /// real do publicado removido (`Some(modo)` se removeu, `None` se o slug não existia).
    pub async fn remover_publicado_com_restricao(
        &self,
        slug: &str,
        ator_pessoa: &str,
        restricao: &RestricaoRemocaoPublicado<'_>,
        detalhe_extra: Option<&str>,
        agora_unix_s: i64,
    ) -> Result<Option<String>, ErroC4> {
        if !slug_formato_basico(slug, MAX_SLUG_PUBLICADO) {
            return Err(ErroC4::entrada_invalida(
                ERRO_PUBLICADO_SLUG_INVALIDO,
                "Slug de publicado inválido.",
            )
            .com_regra("C4-27.1"));
        }
        let slug_tx = slug.to_owned();
        let ator = ator_pessoa.to_owned();
        let somente_interno_time = restricao.somente_interno_time;
        let criado_por_tx = restricao.criado_por.map(str::to_owned);

        let removido = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let Some(mut linha) = obter_publicado_conn(&mut *conn, &slug_tx).await? else {
                    return Ok(None);
                };
                if let Some(ref dono) = criado_por_tx
                    && linha.criado_por != *dono
                {
                    return Err(ErroC4::proibido(
                        "acesso.proibido",
                        "Só quem criou ou quem administra altera este publicado.",
                    ));
                }
                if somente_interno_time {
                    if matches!(linha.modo.as_str(), "docker" | "porta") {
                        return Err(ErroC4::nao_implementado(
                            "recurso.nao_ligado",
                            "Remover publicado docker ou porta (desligar o processo pelo ajudante) ainda não está ligado.",
                        ));
                    }
                    if !matches!(linha.modo.as_str(), "foto" | "aovivo")
                        || linha.visibilidade != "time"
                        || linha.dominio_proprio.is_some()
                    {
                        return Err(ErroC4::proibido(
                            ERRO_PUBLICADO_EXIGE_CONFIRMACAO_HUMANA,
                            "Publicados públicos, com senha ou com domínio próprio exigem confirmação humana (Nível 3) pela tela.",
                        ));
                    }
                }

                sqlx::query(
                    "UPDATE apps_sessoes SET revogada_em = ?1 \
                      WHERE tipo_alvo = 'publicado' AND alvo_slug = ?2 AND revogada_em IS NULL",
                )
                .bind(agora_unix_s)
                .bind(&slug_tx)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                sqlx::query(
                    "UPDATE bilhetes_app SET revogado_em = ?1 \
                      WHERE tipo_alvo = 'publicado' AND alvo_slug = ?2 \
                        AND consumido_em IS NULL AND revogado_em IS NULL",
                )
                .bind(agora_unix_s)
                .bind(&slug_tx)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                // Também cai pelo `ON DELETE CASCADE`; explícito para não depender do PRAGMA.
                sqlx::query("DELETE FROM publicados_tentativas_senha WHERE pub_slug = ?1")
                    .bind(&slug_tx)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;

                let del = sqlx::query("DELETE FROM publicados WHERE slug = ?1")
                    .bind(&slug_tx)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                if del.rows_affected() != 1 {
                    return Ok(None);
                }

                linha.estado = "removido".to_owned();
                emitir_evento_publicado_estado_conn(&mut *conn, &linha, &ator, agora_unix_s)
                    .await?;
                Ok(Some(linha.modo))
            })
        })
        .await?;

        let Some(modo) = removido else {
            return Ok(None);
        };
        let detalhe = match detalhe_extra.map(str::trim).filter(|s| !s.is_empty()) {
            Some(extra) => format!("modo={modo} {extra}"),
            None => format!("modo={modo}"),
        };
        self.registrar_auditoria(
            ator_pessoa,
            "c4.publicado",
            "publicado.remover",
            slug,
            &detalhe,
            agora_unix_s,
        )
        .await?;
        Ok(Some(modo))
    }

    /// Liga (`ativo`) ou desliga (`desligado`) um publicado de cópia (`POST
    /// /api/v1/publicados/{slug}/ligar`) numa transação `BEGIN IMMEDIATE` com CAS de `etag`.
    ///
    /// - `hibernado` liga para `ativo` e desliga para `desligado`; `erro_manifesto` e `orfao`
    ///   não voltam por aqui (`409 publicado.estado_invalido`).
    /// - Modos `docker`/`porta` têm processo: mudar só a linha deixaria o banco dizendo uma coisa
    ///   e o processo outra, então recusa (`422 publicado.modo_exige_ajudante`). A rota responde
    ///   `501` antes de chegar aqui.
    /// - Pedir o estado em que já está não grava nada (`mudou = false`), mas o `etag_base` tem de
    ///   bater do mesmo jeito.
    /// - Desligar revoga, na mesma transação, as sessões `__Host-pub_*` e os bilhetes não usados
    ///   do publicado (quem já tinha a página aberta perde o acesso no próximo pedido).
    /// - `estado` fica fora do `config_hash_sha256`: a liberação `PUB-15` não muda.
    /// - Evento `publicado.estado` no outbox na mesma transação. A auditoria (`eventos.db`, outro
    ///   banco) é de quem chama, depois do commit, como nos irmãos.
    ///
    /// Não confere permissão (é da rota).
    pub async fn alternar_ligado_publicado(
        &self,
        slug: &str,
        ligar: bool,
        etag_base: &str,
        etag_novo: &str,
        ator_pessoa: &str,
        agora_unix_s: i64,
    ) -> Result<LigadoPublicado, ErroC4> {
        if !slug_formato_basico(slug, MAX_SLUG_PUBLICADO) {
            return Err(ErroC4::entrada_invalida(
                ERRO_PUBLICADO_SLUG_INVALIDO,
                "Slug de publicado inválido.",
            )
            .com_regra("C4-27.1"));
        }
        if etag_base.trim().is_empty() || etag_novo.trim().is_empty() || etag_novo == etag_base {
            return Err(ErroC4::entrada_invalida(
                ERRO_PUBLICADO_ETAG_CONFLITO,
                "etag_base e etag novo são obrigatórios e diferentes (CAS).",
            )
            .com_regra("C4-34"));
        }
        let slug_tx = slug.to_owned();
        let base = etag_base.to_owned();
        let novo = etag_novo.to_owned();
        let ator = ator_pessoa.to_owned();

        em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let Some(atual) = obter_publicado_conn(&mut *conn, &slug_tx).await? else {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_PUBLICADO_NAO_ENCONTRADO,
                        "Publicado não encontrado.",
                    )
                    .com_regra("C4-34"));
                };
                if atual.etag != base {
                    return Err(ErroC4::conflito(
                        ERRO_PUBLICADO_ETAG_CONFLITO,
                        "ETag desatualizado: o publicado foi modificado concorrentemente.",
                    )
                    .com_regra("C4-34"));
                }
                if matches!(
                    parsear_modo_publicado(&atual.modo)?,
                    ModoPublicado::Docker | ModoPublicado::Porta
                ) {
                    return Err(ErroC4::entidade_improcesavel(
                        ERRO_PUBLICADO_MODO_EXIGE_AJUDANTE,
                        "Publicado com processo só liga ou desliga pelo ajudante.",
                    )
                    .com_regra("C4-34"));
                }
                let alvo = if ligar { "ativo" } else { "desligado" };
                let estado_anterior = atual.estado.clone();
                match (estado_anterior.as_str(), ligar) {
                    ("ativo", true) | ("desligado", false) => {
                        return Ok(LigadoPublicado {
                            linha: atual,
                            estado_anterior,
                            mudou: false,
                        });
                    }
                    ("desligado" | "hibernado", true) | ("ativo" | "hibernado", false) => {}
                    _ => {
                        return Err(ErroC4::conflito(
                            ERRO_PUBLICADO_ESTADO_INVALIDO,
                            "Publicado neste estado não liga nem desliga por aqui.",
                        )
                        .com_regra("C4-34"));
                    }
                }

                // O `estado = ?5` no CAS fecha a janela entre ler e gravar mesmo se um outro
                // caminho mudar o estado sem trocar o `etag`.
                let upd = sqlx::query(
                    "UPDATE publicados \
                        SET estado = ?1, atualizado_em = ?2, etag = ?3 \
                      WHERE slug = ?4 AND etag = ?6 AND estado = ?5",
                )
                .bind(alvo)
                .bind(agora_unix_s)
                .bind(&novo)
                .bind(&slug_tx)
                .bind(&estado_anterior)
                .bind(&base)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                if upd.rows_affected() != 1 {
                    return Err(ErroC4::conflito(
                        ERRO_PUBLICADO_ETAG_CONFLITO,
                        "ETag desatualizado no CAS de ligar/desligar o publicado.",
                    )
                    .com_regra("C4-34"));
                }

                if !ligar {
                    sqlx::query(
                        "UPDATE apps_sessoes SET revogada_em = ?1 \
                          WHERE tipo_alvo = 'publicado' AND alvo_slug = ?2 AND revogada_em IS NULL",
                    )
                    .bind(agora_unix_s)
                    .bind(&slug_tx)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    sqlx::query(
                        "UPDATE bilhetes_app SET revogado_em = ?1 \
                          WHERE tipo_alvo = 'publicado' AND alvo_slug = ?2 \
                            AND consumido_em IS NULL AND revogado_em IS NULL",
                    )
                    .bind(agora_unix_s)
                    .bind(&slug_tx)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                }

                let linha = obter_publicado_conn(&mut *conn, &slug_tx)
                    .await?
                    .ok_or_else(|| {
                        ErroC4::erro_interno(
                            ERRO_REPOSITORIO_SQLITE,
                            "Publicado não encontrado depois de ligar/desligar.",
                        )
                    })?;
                emitir_evento_publicado_estado_conn(&mut *conn, &linha, &ator, agora_unix_s)
                    .await?;
                Ok(LigadoPublicado {
                    linha,
                    estado_anterior,
                    mudou: true,
                })
            })
        })
        .await
    }

    /// Troca a cópia de um publicado `foto` (`POST /api/v1/publicados/{slug}/republicar`, C4:469)
    /// numa transação `BEGIN IMMEDIATE` com CAS de `etag`.
    ///
    /// - A cópia nova já está no disco (`<publicados>/<slug>/<origem_sha256>`), feita por quem
    ///   chama antes da transação; aqui só a linha passa a apontar para ela. Se der erro, quem
    ///   chama tira a cópia nova; se der certo, apaga a antiga (`sha_anterior`).
    /// - Só `foto`: `aovivo` acompanha a pasta (`422 publicado.republicar_so_foto`) e
    ///   `docker`/`porta` têm processo (`422 publicado.modo_exige_ajudante`). A rota responde
    ///   antes de chegar aqui.
    /// - O snapshot passa pela mesma validação da criação (`validar_snapshot_foto`: 200 itens,
    ///   50 MiB, caminhos proibidos).
    /// - Zera `origem_alterada`. Estado, senha, visibilidade e liberação `PUB-15` ficam como
    ///   estão (`origem_sha256`, `itens_qtd` e `tamanho_total_bytes` não entram no
    ///   `config_hash_sha256` nem no gatilho que zera a aprovação).
    /// - Evento `publicado.estado` no outbox na mesma transação; a auditoria é de quem chama.
    ///
    /// Não confere permissão (é da rota).
    #[allow(clippy::too_many_arguments)]
    pub async fn substituir_foto_publicado(
        &self,
        slug: &str,
        etag_base: &str,
        etag_novo: &str,
        itens: &[ItemSnapshotFoto],
        origem_sha256: &str,
        ator_pessoa: &str,
        agora_unix_s: i64,
    ) -> Result<FotoSubstituida, ErroC4> {
        if !slug_formato_basico(slug, MAX_SLUG_PUBLICADO) {
            return Err(ErroC4::entrada_invalida(
                ERRO_PUBLICADO_SLUG_INVALIDO,
                "Slug de publicado inválido.",
            )
            .com_regra("C4-27.1"));
        }
        if etag_base.trim().is_empty() || etag_novo.trim().is_empty() || etag_novo == etag_base {
            return Err(ErroC4::entrada_invalida(
                ERRO_PUBLICADO_ETAG_CONFLITO,
                "etag_base e etag novo são obrigatórios e diferentes (CAS).",
            )
            .com_regra("C4-34"));
        }
        if !eh_hex_minusculo_exato(origem_sha256, 64) {
            return Err(ErroC4::entrada_invalida(
                ERRO_PUBLICADO_HASH_DIVERGENTE,
                "origem_sha256 da cópia nova inválido.",
            )
            .com_regra("C4-27.2"));
        }
        let slug_tx = slug.to_owned();
        let base = etag_base.to_owned();
        let novo = etag_novo.to_owned();
        let ator = ator_pessoa.to_owned();
        let sha_novo = origem_sha256.to_owned();
        let itens = itens.to_vec();

        em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let Some(atual) = obter_publicado_conn(&mut *conn, &slug_tx).await? else {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_PUBLICADO_NAO_ENCONTRADO,
                        "Publicado não encontrado.",
                    )
                    .com_regra("C4-34"));
                };
                if atual.etag != base {
                    return Err(ErroC4::conflito(
                        ERRO_PUBLICADO_ETAG_CONFLITO,
                        "ETag desatualizado: o publicado foi modificado concorrentemente.",
                    )
                    .com_regra("C4-34"));
                }
                match parsear_modo_publicado(&atual.modo)? {
                    ModoPublicado::Foto => {}
                    ModoPublicado::Aovivo => {
                        return Err(ErroC4::entidade_improcesavel(
                            ERRO_PUBLICADO_REPUBLICAR_SO_FOTO,
                            "Página ao vivo acompanha a pasta; não há cópia para republicar.",
                        )
                        .com_regra("C4-27.2"));
                    }
                    ModoPublicado::Docker | ModoPublicado::Porta => {
                        return Err(ErroC4::entidade_improcesavel(
                            ERRO_PUBLICADO_MODO_EXIGE_AJUDANTE,
                            "Publicado com processo só republica pelo ajudante.",
                        )
                        .com_regra("C4-34"));
                    }
                }
                let total = validar_snapshot_foto(&atual.origem_rel, &itens)?;
                let qtd = i64::try_from(itens.len()).unwrap_or(i64::MAX);
                let tam = i64::try_from(total).unwrap_or(i64::MAX);
                let sha_anterior = atual.origem_sha256.clone();

                let upd = sqlx::query(
                    "UPDATE publicados \
                        SET itens_qtd = ?1, tamanho_total_bytes = ?2, origem_sha256 = ?3, \
                            origem_alterada = 0, atualizado_em = ?4, etag = ?5 \
                      WHERE slug = ?6 AND etag = ?7 AND modo = 'foto'",
                )
                .bind(qtd)
                .bind(tam)
                .bind(&sha_novo)
                .bind(agora_unix_s)
                .bind(&novo)
                .bind(&slug_tx)
                .bind(&base)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                if upd.rows_affected() != 1 {
                    return Err(ErroC4::conflito(
                        ERRO_PUBLICADO_ETAG_CONFLITO,
                        "ETag desatualizado no CAS de republicar o publicado.",
                    )
                    .com_regra("C4-34"));
                }

                let linha = obter_publicado_conn(&mut *conn, &slug_tx)
                    .await?
                    .ok_or_else(|| {
                        ErroC4::erro_interno(
                            ERRO_REPOSITORIO_SQLITE,
                            "Publicado não encontrado depois de republicar.",
                        )
                    })?;
                emitir_evento_publicado_estado_conn(&mut *conn, &linha, &ator, agora_unix_s)
                    .await?;
                Ok(FotoSubstituida {
                    linha,
                    sha_anterior,
                })
            })
        })
        .await
    }

    /// Verifica bloqueio de força bruta de senha em janela deslizante (`C4-29.2`)
    /// sobre `publicados_tentativas_senha` usando IPv6 `/64` + normalização `::ffff:a.b.c.d`.
    pub async fn verificar_bloqueio_senha_publicado(
        &self,
        pub_slug: &str,
        ip: IpAddr,
        agora_unix_s: i64,
    ) -> Result<(), BloqueioRateLimitSenha> {
        let ip_prefixo = chave_rate_limit_ip(ip);
        let row_opt = sqlx::query_as::<_, TentativasSenhaSql>(
            "SELECT falhas_em_json FROM publicados_tentativas_senha \
             WHERE pub_slug = ?1 AND ip_prefixo = ?2",
        )
        .bind(pub_slug)
        .bind(&ip_prefixo)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(|e| BloqueioRateLimitSenha {
            retry_after_s: 60,
            erro: mapear_erro_sqlx(e),
        })?;

        let estado = match row_opt {
            None => None,
            Some(r) => {
                let falhas_em =
                    parsear_falhas_em_json_estrito(&r.falhas_em_json).map_err(|erro| {
                        BloqueioRateLimitSenha {
                            retry_after_s: RATE_LIMIT_SENHA_JANELA_S,
                            erro,
                        }
                    })?;
                Some(EstadoTentativasSenha { falhas_em })
            }
        };
        verificar_bloqueio_senha(estado.as_ref(), agora_unix_s)
    }

    /// Reserva atomicamente uma tentativa de senha na janela deslizante de `900 s`
    /// **antes** da verificação Argon2id (`BEGIN IMMEDIATE`, zero TOCTOU, parse fail-closed,
    /// `C4-29.2`): lê -> valida JSON estritamente -> retorna `429` se já houver `>= 10`
    /// tentativas ativas -> grava o timestamp imediatamente. Em sucesso da senha, o chamador
    /// limpa/estorna com [`Self::limpar_tentativas_senha_publicado`].
    pub async fn reservar_tentativa_senha_publicado(
        &self,
        pub_slug: &str,
        ip: IpAddr,
        agora_unix_s: i64,
    ) -> Result<EstadoTentativasSenha, BloqueioRateLimitSenha> {
        let ip_prefixo = chave_rate_limit_ip(ip);
        let slug = pub_slug.to_owned();
        let prefixo_db = ip_prefixo.clone();

        let estado_novo = em_transacao_imediata_erro(
            &self.nucleo,
            |e| BloqueioRateLimitSenha {
                retry_after_s: 60,
                erro: mapear_erro_sqlx(e),
            },
            move |conn| {
                Box::pin(async move {
                    let row_opt = sqlx::query_as::<_, TentativasSenhaSql>(
                        "SELECT falhas_em_json FROM publicados_tentativas_senha \
                         WHERE pub_slug = ?1 AND ip_prefixo = ?2",
                    )
                    .bind(&slug)
                    .bind(&prefixo_db)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| BloqueioRateLimitSenha {
                        retry_after_s: 60,
                        erro: mapear_erro_sqlx(e),
                    })?;

                    let anterior =
                        match row_opt {
                            None => Vec::new(),
                            Some(r) => parsear_falhas_em_json_estrito(&r.falhas_em_json).map_err(
                                |erro| BloqueioRateLimitSenha {
                                    retry_after_s: RATE_LIMIT_SENHA_JANELA_S,
                                    erro,
                                },
                            )?,
                        };

                    let estado_ant = EstadoTentativasSenha {
                        falhas_em: anterior.clone(),
                    };
                    verificar_bloqueio_senha(Some(&estado_ant), agora_unix_s)?;

                    let limiar_exp = agora_unix_s.saturating_sub(RATE_LIMIT_SENHA_JANELA_S);
                    let mut ativos: Vec<i64> =
                        anterior.into_iter().filter(|&ts| ts > limiar_exp).collect();
                    ativos.push(agora_unix_s);
                    ativos.sort_unstable();

                    let limite = RATE_LIMIT_SENHA_MAX_FALHAS as usize;
                    if ativos.len() > limite {
                        let excesso = ativos.len() - limite;
                        ativos.drain(..excesso);
                    }

                    let estado = EstadoTentativasSenha {
                        falhas_em: ativos.clone(),
                    };
                    let bloqueado_ate = match verificar_bloqueio_senha(Some(&estado), agora_unix_s)
                    {
                        Ok(()) => None,
                        Err(bloq) => Some(agora_unix_s.saturating_add(bloq.retry_after_s)),
                    };
                    let janela_inicio_em = ativos.first().copied().unwrap_or(agora_unix_s);
                    let falhas_qtd = i64::try_from(ativos.len())
                        .unwrap_or(i64::from(RATE_LIMIT_SENHA_MAX_FALHAS));
                    let falhas_em_json =
                        serializar_json(&ativos).map_err(|erro| BloqueioRateLimitSenha {
                            retry_after_s: 60,
                            erro,
                        })?;

                    sqlx::query(
                        "INSERT INTO publicados_tentativas_senha ( \
                             pub_slug, ip_prefixo, falhas_em_json, janela_inicio_em, falhas, \
                             bloqueado_ate, atualizado_em \
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                         ON CONFLICT(pub_slug, ip_prefixo) DO UPDATE SET \
                             falhas_em_json = excluded.falhas_em_json, \
                             janela_inicio_em = excluded.janela_inicio_em, \
                             falhas = excluded.falhas, \
                             bloqueado_ate = excluded.bloqueado_ate, \
                             atualizado_em = excluded.atualizado_em",
                    )
                    .bind(&slug)
                    .bind(&prefixo_db)
                    .bind(&falhas_em_json)
                    .bind(janela_inicio_em)
                    .bind(falhas_qtd)
                    .bind(bloqueado_ate)
                    .bind(agora_unix_s)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| BloqueioRateLimitSenha {
                        retry_after_s: 60,
                        erro: mapear_erro_sqlx(e),
                    })?;

                    Ok(estado)
                })
            },
        )
        .await?;

        if estado_novo.falhas_em.len() >= RATE_LIMIT_SENHA_MAX_FALHAS as usize {
            let _ = self
                .registrar_auditoria(
                    "anonimo",
                    "c4.publicado",
                    "publicado.senha.bloqueio_429",
                    pub_slug,
                    &format!(
                        "ip_prefixo={ip_prefixo} falhas={}",
                        estado_novo.falhas_em.len()
                    ),
                    agora_unix_s,
                )
                .await;
        }

        Ok(estado_novo)
    }

    /// Registra uma falha de senha na janela deslizante de `900 s` em `publicados_tentativas_senha`
    /// (`C4-29.2`), fail-closed sob recuo de relógio e parse JSON estrito, usando
    /// exclusivamente `INSERT ... ON CONFLICT DO UPDATE` (proibido `INSERT OR REPLACE`).
    pub async fn registrar_falha_senha_publicado(
        &self,
        pub_slug: &str,
        ip: IpAddr,
        agora_unix_s: i64,
    ) -> Result<EstadoTentativasSenha, ErroC4> {
        let ip_prefixo = chave_rate_limit_ip(ip);
        let slug = pub_slug.to_owned();
        let prefixo_db = ip_prefixo.clone();

        let estado_novo = em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let row_opt = sqlx::query_as::<_, TentativasSenhaSql>(
                    "SELECT falhas_em_json FROM publicados_tentativas_senha \
                     WHERE pub_slug = ?1 AND ip_prefixo = ?2",
                )
                .bind(&slug)
                .bind(&prefixo_db)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                let anterior: Vec<i64> = match row_opt {
                    None => Vec::new(),
                    Some(r) => parsear_falhas_em_json_estrito(&r.falhas_em_json)?,
                };

                // Retém todas as falhas ainda dentro da janela deslizante de 900 s, preservando
                // timestamps futuros em caso de recuo de relógio (`ts > agora` segue ativo!).
                let limiar_exp = agora_unix_s.saturating_sub(RATE_LIMIT_SENHA_JANELA_S);
                let mut ativos: Vec<i64> =
                    anterior.into_iter().filter(|&ts| ts > limiar_exp).collect();
                ativos.push(agora_unix_s);
                ativos.sort_unstable();

                let limite = RATE_LIMIT_SENHA_MAX_FALHAS as usize;
                if ativos.len() > limite {
                    let excesso = ativos.len() - limite;
                    ativos.drain(..excesso);
                }

                let estado = EstadoTentativasSenha {
                    falhas_em: ativos.clone(),
                };
                let bloqueado_ate = match verificar_bloqueio_senha(Some(&estado), agora_unix_s) {
                    Ok(()) => None,
                    Err(bloq) => Some(agora_unix_s.saturating_add(bloq.retry_after_s)),
                };
                let janela_inicio_em = ativos.first().copied().unwrap_or(agora_unix_s);
                let falhas_qtd =
                    i64::try_from(ativos.len()).unwrap_or(i64::from(RATE_LIMIT_SENHA_MAX_FALHAS));
                let falhas_em_json = serializar_json(&ativos)?;

                sqlx::query(
                    "INSERT INTO publicados_tentativas_senha ( \
                         pub_slug, ip_prefixo, falhas_em_json, janela_inicio_em, falhas, \
                         bloqueado_ate, atualizado_em \
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                     ON CONFLICT(pub_slug, ip_prefixo) DO UPDATE SET \
                         falhas_em_json = excluded.falhas_em_json, \
                         janela_inicio_em = excluded.janela_inicio_em, \
                         falhas = excluded.falhas, \
                         bloqueado_ate = excluded.bloqueado_ate, \
                         atualizado_em = excluded.atualizado_em",
                )
                .bind(&slug)
                .bind(&prefixo_db)
                .bind(&falhas_em_json)
                .bind(janela_inicio_em)
                .bind(falhas_qtd)
                .bind(bloqueado_ate)
                .bind(agora_unix_s)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                Ok(estado)
            })
        })
        .await?;

        if estado_novo.falhas_em.len() >= RATE_LIMIT_SENHA_MAX_FALHAS as usize {
            let _ = self
                .registrar_auditoria(
                    "anonimo",
                    "c4.publicado",
                    "publicado.senha.bloqueio_429",
                    pub_slug,
                    &format!(
                        "ip_prefixo={ip_prefixo} falhas={}",
                        estado_novo.falhas_em.len()
                    ),
                    agora_unix_s,
                )
                .await;
        }

        Ok(estado_novo)
    }

    pub async fn limpar_tentativas_senha_publicado(
        &self,
        pub_slug: &str,
        ip: IpAddr,
    ) -> Result<(), ErroC4> {
        let ip_prefixo = chave_rate_limit_ip(ip);
        sqlx::query(
            "DELETE FROM publicados_tentativas_senha WHERE pub_slug = ?1 AND ip_prefixo = ?2",
        )
        .bind(pub_slug)
        .bind(&ip_prefixo)
        .execute(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)?;
        Ok(())
    }

    /// Estorna UMA tentativa reservada por [`Self::reservar_tentativa_senha_publicado`]
    /// (`C4-29.2`, Z12b item 3): numa transação `BEGIN IMMEDIATE`, tira da janela de
    /// `(pub_slug, IP /64)` uma única ocorrência do instante `reservada_em` (o `agora_unix_s`
    /// passado à reserva) e regrava a linha (ou a apaga, se a janela ficar vazia), recalculando
    /// `bloqueado_ate`. Tentativas de outros pedidos, mesmo no mesmo segundo, ficam.
    ///
    /// Devolve `true` se estornou; `false` se a tentativa já não estava lá (janela limpa por
    /// senha certa, expirada ou cortada pelo teto). JSON corrompido: erro (fail-closed, nada muda).
    pub async fn estornar_tentativa_senha_publicado(
        &self,
        pub_slug: &str,
        ip: IpAddr,
        reservada_em: i64,
    ) -> Result<bool, ErroC4> {
        let prefixo_db = chave_rate_limit_ip(ip);
        let slug = pub_slug.to_owned();

        em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let Some(r) = sqlx::query_as::<_, TentativasSenhaSql>(
                    "SELECT falhas_em_json FROM publicados_tentativas_senha \
                     WHERE pub_slug = ?1 AND ip_prefixo = ?2",
                )
                .bind(&slug)
                .bind(&prefixo_db)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                else {
                    return Ok(false);
                };
                let mut ativos = parsear_falhas_em_json_estrito(&r.falhas_em_json)?;
                let Some(pos) = ativos.iter().position(|&ts| ts == reservada_em) else {
                    return Ok(false);
                };
                ativos.remove(pos);

                if ativos.is_empty() {
                    sqlx::query(
                        "DELETE FROM publicados_tentativas_senha \
                          WHERE pub_slug = ?1 AND ip_prefixo = ?2",
                    )
                    .bind(&slug)
                    .bind(&prefixo_db)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    return Ok(true);
                }

                ativos.sort_unstable();
                let estado = EstadoTentativasSenha {
                    falhas_em: ativos.clone(),
                };
                // O bloqueio é recalculado no instante da tentativa estornada (o mais recente
                // que este pedido conhece); o relógio do chamador não estica nem encurta a janela.
                let ref_ts = ativos
                    .last()
                    .copied()
                    .unwrap_or(reservada_em)
                    .max(reservada_em);
                let bloqueado_ate = match verificar_bloqueio_senha(Some(&estado), ref_ts) {
                    Ok(()) => None,
                    Err(bloq) => Some(ref_ts.saturating_add(bloq.retry_after_s)),
                };
                let janela_inicio_em = ativos.first().copied().unwrap_or(reservada_em);
                let falhas_qtd =
                    i64::try_from(ativos.len()).unwrap_or(i64::from(RATE_LIMIT_SENHA_MAX_FALHAS));
                let falhas_em_json = serializar_json(&ativos)?;

                let upd = sqlx::query(
                    "UPDATE publicados_tentativas_senha \
                        SET falhas_em_json = ?3, janela_inicio_em = ?4, falhas = ?5, \
                            bloqueado_ate = ?6 \
                      WHERE pub_slug = ?1 AND ip_prefixo = ?2",
                )
                .bind(&slug)
                .bind(&prefixo_db)
                .bind(&falhas_em_json)
                .bind(janela_inicio_em)
                .bind(falhas_qtd)
                .bind(bloqueado_ate)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                Ok(upd.rows_affected() == 1)
            })
        })
        .await
    }

    /// Grava estado da prévia HTML isolada (`arquivos_estado_previa`, `<= 1 MiB`, opt-in via
    /// `hospedagem_config.previa_isolada_habilitada == 1` e `previa_estado_habilitado == 1`,
    /// exigindo acesso ativo à área e `pasta_rel` confinada, `C4-33.3`).
    pub async fn salvar_estado_previa(
        &self,
        pessoa: &str,
        area_id: &str,
        pasta_rel: &str,
        dados_blob: &[u8],
        ttl_s: i64,
        agora_unix_s: i64,
    ) -> Result<(), ErroC4> {
        validar_pasta_previa_rel(pasta_rel)?;
        if dados_blob.len() > PREVIA_ESTADO_MAX_BYTES {
            return Err(ErroC4::payload_grande(
                ERRO_PREVIA_ESTADO_GRANDE,
                format!(
                    "Estado de prévia excede o limite de {PREVIA_ESTADO_MAX_BYTES} bytes (1 MiB)."
                ),
            )
            .com_regra("C4-33.3"));
        }
        if !(1..=PREVIA_TTL_MAX_S).contains(&ttl_s) {
            return Err(ErroC4::entrada_invalida(
                ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                "TTL do estado de prévia fora da faixa 1..=43200 s.",
            )
            .com_regra("C4-33.3"));
        }

        let pasta_hash = sha256_hex(pasta_rel.as_bytes());
        let expira_em = agora_unix_s.saturating_add(ttl_s);
        let pes = pessoa.to_owned();
        let aid = area_id.to_owned();
        let blob = dados_blob.to_vec();

        em_transacao_imediata(&self.nucleo, move |conn| {
            Box::pin(async move {
                let flags = carregar_flags_previa_conn(&mut *conn).await?;
                if flags.previa_isolada_habilitada != 1 || flags.previa_estado_habilitado != 1 {
                    return Err(ErroC4::nao_encontrado(
                        ERRO_PREVIA_INDISPONIVEL,
                        "Estado de prévia isolada está desabilitado na instalação.",
                    )
                    .com_regra("C4-33.3"));
                }
                let conta = carregar_conta_conn(&mut *conn, &pes).await?;
                if conta.estado != "ativa" {
                    return Err(ErroC4::nao_autenticado(
                        ERRO_ACESSO_NAO_AUTENTICADO,
                        "Conta inativa ou suspensa.",
                    )
                    .com_regra("C4-33.3"));
                }
                if conta.escopo_acesso == "so_apps" {
                    return Err(ErroC4::proibido(
                        ERRO_ACESSO_SOMENTE_APPS,
                        "Conta somente_apps não pode gravar estado de prévia isolada.",
                    )
                    .com_regra("C4-33.3"));
                }
                if !verificar_acesso_area_conn(&mut *conn, &conta, &aid).await? {
                    return Err(ErroC4::proibido(
                        ERRO_APP_ACESSO_NEGADO,
                        "Pessoa sem acesso ativo à área da prévia isolada.",
                    )
                    .com_regra("C4-07.3"));
                }

                sqlx::query(
                    "INSERT INTO arquivos_estado_previa ( \
                         pessoa, area_id, pasta_hash, dados_blob, atualizado_em, expira_em \
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                     ON CONFLICT(pessoa, area_id, pasta_hash) DO UPDATE SET \
                         dados_blob = excluded.dados_blob, \
                         atualizado_em = excluded.atualizado_em, \
                         expira_em = excluded.expira_em",
                )
                .bind(&pes)
                .bind(&aid)
                .bind(&pasta_hash)
                .bind(&blob)
                .bind(agora_unix_s)
                .bind(expira_em)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                Ok(())
            })
        })
        .await
    }

    /// Lê estado vigente da prévia HTML isolada (`arquivos_estado_previa`), exigindo
    /// `previa_isolada_habilitada == 1`, `previa_estado_habilitado == 1`, caminho confinado e
    /// acesso ativo à área; devolve `None` se expirado ou sob recuo de relógio (`C4-33.3`).
    pub async fn obter_estado_previa(
        &self,
        pessoa: &str,
        area_id: &str,
        pasta_rel: &str,
        agora_unix_s: i64,
    ) -> Result<Option<Vec<u8>>, ErroC4> {
        validar_pasta_previa_rel(pasta_rel)?;
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sqlx)?;
        let flags = carregar_flags_previa_conn(&mut conn).await?;
        if flags.previa_isolada_habilitada != 1 || flags.previa_estado_habilitado != 1 {
            return Err(ErroC4::nao_encontrado(
                ERRO_PREVIA_INDISPONIVEL,
                "Estado de prévia isolada está desabilitado na instalação.",
            )
            .com_regra("C4-33.3"));
        }
        let conta = carregar_conta_conn(&mut conn, pessoa).await?;
        if conta.estado != "ativa" {
            return Err(ErroC4::nao_autenticado(
                ERRO_ACESSO_NAO_AUTENTICADO,
                "Conta inativa ou suspensa.",
            )
            .com_regra("C4-33.3"));
        }
        if conta.escopo_acesso == "so_apps" {
            return Err(ErroC4::proibido(
                ERRO_ACESSO_SOMENTE_APPS,
                "Conta somente_apps não pode ler estado de prévia isolada.",
            )
            .com_regra("C4-33.3"));
        }
        if !verificar_acesso_area_conn(&mut conn, &conta, area_id).await? {
            return Err(ErroC4::proibido(
                ERRO_APP_ACESSO_NEGADO,
                "Pessoa sem acesso ativo à área da prévia isolada.",
            )
            .com_regra("C4-07.3"));
        }

        let pasta_hash = sha256_hex(pasta_rel.as_bytes());
        let row_opt = sqlx::query_as::<_, EstadoPreviaSql>(
            "SELECT dados_blob, atualizado_em, expira_em FROM arquivos_estado_previa \
             WHERE pessoa = ?1 AND area_id = ?2 AND pasta_hash = ?3",
        )
        .bind(pessoa)
        .bind(area_id)
        .bind(&pasta_hash)
        .fetch_optional(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;

        let Some(row) = row_opt else {
            return Ok(None);
        };
        if agora_unix_s < row.atualizado_em || agora_unix_s >= row.expira_em {
            return Ok(None);
        }
        Ok(Some(row.dados_blob))
    }

    // ── I. Auditoria sanitizada e Eventos em `eventos.db` (`C4-36.2`) ───────────────────────

    /// Registra auditoria append-only em `eventos.db` (`registro`), passando `alvo` e `detalhe`
    /// pelo redator de segredos e máscara de cookies `__Host-*` (zero bilhetes crus, zero códigos
    /// de confirmação crus, zero cookies e zero chaves de app).
    pub async fn registrar_auditoria(
        &self,
        email: &str,
        via: &str,
        acao: &str,
        alvo: &str,
        detalhe: &str,
        agora_unix_s: i64,
    ) -> Result<i64, ErroC4> {
        let redator = RedatorSegredos::novo();
        let alvo_seg = mascarar_cookies_e_segredos(&redator, alvo, 256);
        let detalhe_seg = mascarar_cookies_e_segredos(&redator, detalhe, 1024);

        let res = sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(email)
        .bind(via)
        .bind(acao)
        .bind(&alvo_seg)
        .bind(&detalhe_seg)
        .bind(agora_unix_s)
        .execute(&self.eventos)
        .await
        .map_err(mapear_erro_sqlx)?;

        Ok(res.last_insert_rowid())
    }

    pub async fn listar_auditoria(
        &self,
        limite: i64,
    ) -> Result<Vec<RegistroAuditoriaLinha>, ErroC4> {
        sqlx::query_as::<_, RegistroAuditoriaLinha>(
            "SELECT id, email, via, acao, alvo, detalhe, em \
             FROM registro ORDER BY id DESC LIMIT ?1",
        )
        .bind(limite.clamp(1, 500))
        .fetch_all(&self.eventos)
        .await
        .map_err(mapear_erro_sqlx)
    }

    pub async fn listar_eventos_consumo(
        &self,
        limite: i64,
    ) -> Result<Vec<EventoConsumoLinha>, ErroC4> {
        sqlx::query_as::<_, EventoConsumoLinha>(
            "SELECT seq_global, area_id, pessoa, nome, envelope_json, tamanho_bytes, criado_em \
             FROM eventos_consumo ORDER BY seq_global DESC LIMIT ?1",
        )
        .bind(limite.clamp(1, 500))
        .fetch_all(&self.eventos)
        .await
        .map_err(mapear_erro_sqlx)
    }

    /// Drena em ordem estrita (`seq_global ASC`) as pendências de `nucleo.db::eventos_outbox`
    /// para `eventos.db::eventos_consumo` (`ON CONFLICT(seq_global) DO NOTHING`, `CM-2.4`),
    /// serializado pela trava de outbox e sem jamais sintetizar `MAX(seq_global) + 1`.
    pub async fn drenar_eventos_outbox(&self, agora_unix_s: i64) -> Result<u64, ErroC4> {
        let _guarda = self.trava_outbox.lock().await;
        let mut total_copiados = 0u64;

        loop {
            let pendentes: Vec<EventoOutboxSql> = sqlx::query_as::<_, EventoOutboxSql>(
                "SELECT seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, \
                 envelope_json, criado_em \
                 FROM eventos_outbox \
                 WHERE copiado_em IS NULL \
                 ORDER BY seq_global ASC \
                 LIMIT 500",
            )
            .fetch_all(&self.nucleo)
            .await
            .map_err(mapear_erro_sqlx)?;

            let Some(ultimo_seq) = pendentes.last().map(|e| e.seq_global) else {
                break;
            };
            let qtd_lote = pendentes.len();

            em_transacao_imediata(&self.eventos, move |conn| {
                Box::pin(async move {
                    for ev in &pendentes {
                        let tamanho_bytes = i64::try_from(ev.envelope_json.len()).unwrap_or(0);
                        sqlx::query(
                            "INSERT INTO eventos_consumo ( \
                                 seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, \
                                 hora, envelope_json, tamanho_bytes, criado_em \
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
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                    }
                    Ok(())
                })
            })
            .await?;

            em_transacao_imediata(&self.nucleo, move |conn| {
                Box::pin(async move {
                    sqlx::query(
                        "UPDATE eventos_outbox SET copiado_em = ?1 \
                          WHERE seq_global <= ?2 AND copiado_em IS NULL",
                    )
                    .bind(agora_unix_s)
                    .bind(ultimo_seq)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    Ok(())
                })
            })
            .await?;

            total_copiados = total_copiados.saturating_add(u64::try_from(qtd_lote).unwrap_or(0));
            if qtd_lote < 500 {
                break;
            }
        }

        Ok(total_copiados)
    }
}

/// Teto de linhas por chamada de [`RepositorioC4::podar_nonces_avisos_expirados`].
pub const PODA_NONCES_LOTE_MAX: u32 = 5_000;

/// Teto de tamanho de `alvo_slug` nas tabelas de bilhete/sessão (`CHECK BETWEEN 1 AND 64`).
const MAX_SLUG_ALVO_SQL: usize = 64;

struct SegredoHmacAppSql {
    segredo_hmac_enc: String,
    estado: String,
}
impl_from_row_sqlite!(SegredoHmacAppSql {
    segredo_hmac_enc,
    estado
});

/// Só o formato do slug (`[a-z0-9-]`, `1..=max_len`, sem hífen nas pontas), **sem** a lista de
/// reservados nem o prefixo `pv`: para leitura e remoção de linhas que já existem.
fn slug_formato_basico(slug: &str, max_len: usize) -> bool {
    let b = slug.as_bytes();
    !b.is_empty()
        && b.len() <= max_len
        && b.first() != Some(&b'-')
        && b.last() != Some(&b'-')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

// ── Funções auxiliares internas tipadas ─────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
async fn emitir_evento_app_estado_conn(
    conn: &mut SqliteConnection,
    slug: &str,
    area_id: &str,
    pessoa: &str,
    estado: &str,
    versao_ativa: i64,
    publicacao_id: Option<&str>,
    motivo_sanitizado: Option<&str>,
    agora_unix_s: i64,
) -> Result<i64, ErroC4> {
    let envelope = serde_json::json!({
        "slug": slug,
        "estado": estado,
        "versao_ativa": versao_ativa,
        "publicacao_id": publicacao_id,
        "motivo_sanitizado": motivo_sanitizado,
    });
    let envelope_json = serializar_json(&envelope)?;
    inserir_evento_outbox_conn(
        conn,
        area_id,
        pessoa,
        "app.estado",
        &envelope_json,
        agora_unix_s,
    )
    .await
}

async fn emitir_evento_publicado_estado_conn(
    conn: &mut SqliteConnection,
    pub_linha: &PublicadoLinha,
    pessoa: &str,
    agora_unix_s: i64,
) -> Result<i64, ErroC4> {
    let pede_externo = pub_linha.visibilidade != "time" || pub_linha.dominio_proprio.is_some();
    let pendente = pede_externo
        && pub_linha.aprovacao_hash_sha256.as_deref() != Some(&pub_linha.config_hash_sha256);
    let envelope = serde_json::json!({
        "slug": pub_linha.slug,
        "modo": pub_linha.modo,
        "estado": pub_linha.estado,
        "visibilidade": pub_linha.visibilidade,
        "pendente_liberacao": pendente,
        "origem_alterada": pub_linha.origem_alterada != 0,
    });
    let envelope_json = serializar_json(&envelope)?;
    inserir_evento_outbox_conn(
        conn,
        &pub_linha.area_id,
        pessoa,
        "publicado.estado",
        &envelope_json,
        agora_unix_s,
    )
    .await
}

async fn inserir_evento_outbox_conn(
    conn: &mut SqliteConnection,
    area_id: &str,
    pessoa: &str,
    nome: &str,
    envelope_json: &str,
    agora_unix_s: i64,
) -> Result<i64, ErroC4> {
    let res = sqlx::query(
        "INSERT INTO eventos_outbox (area_id, pessoa, nome, envelope_json, criado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )
    .bind(area_id)
    .bind(pessoa)
    .bind(nome)
    .bind(envelope_json)
    .bind(agora_unix_s)
    .execute(conn)
    .await
    .map_err(mapear_erro_sqlx)?;
    Ok(res.last_insert_rowid())
}

fn parsear_falhas_em_json_estrito(json: &str) -> Result<Vec<i64>, ErroC4> {
    serde_json::from_str::<Vec<i64>>(json).map_err(|_| {
        ErroC4::erro_interno(
            ERRO_REPOSITORIO_SQLITE,
            "falhas_em_json corrompido em publicados_tentativas_senha (fail-closed).",
        )
        .com_regra("C4-29.2")
    })
}

fn validar_pasta_previa_rel(pasta_rel: &str) -> Result<(), ErroC4> {
    if pasta_rel.is_empty()
        || pasta_rel.len() > 512
        || pasta_rel.starts_with('/')
        || pasta_rel.ends_with('/')
        || pasta_rel.contains('\\')
        || tem_controle_ou_m73(pasta_rel)
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
            "pasta_previa_rel inválida (vazia, absoluta, controle/M-73 ou travessia).",
        )
        .com_regra("C4-33.3"));
    }
    for seg in pasta_rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ErroC4::entrada_invalida(
                ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                "pasta_previa_rel contém segmento vazio ou relativo proibido.",
            )
            .com_regra("C4-33.3"));
        }
    }
    Ok(())
}

fn erro_sessao_isolada_401() -> ErroC4 {
    ErroC4::nao_autenticado(
        ERRO_ACESSO_NAO_AUTENTICADO,
        "Sessão isolada inválida, expirada ou revogada.",
    )
    .com_regra("C4-04.4")
}

/// `(sha256 do sid, host normalizado)`; `None` para sid vazio ou longo demais.
fn chave_sessao_isolada(sid_claro: &str, host_requisicao: &str) -> Option<(String, String)> {
    if sid_claro.is_empty() || sid_claro.len() > 256 {
        return None;
    }
    Some((
        sha256_hex(sid_claro.as_bytes()),
        host_requisicao.trim().to_ascii_lowercase(),
    ))
}

/// Conferência de `validar_sessao_isolada` sem gravar nada (`C4-04.4`, `C4-29.3`).
async fn conferir_sessao_isolada_conn(
    conn: &mut SqliteConnection,
    sessao_hash: &str,
    host_norm: &str,
    epoca_seguranca_global_atual: i64,
    agora_unix_s: i64,
) -> Result<SessaoIsoladaLinha, ErroC4> {
    let erro_401 = erro_sessao_isolada_401;
    let Some(s) = sqlx::query_as::<_, SessaoIsoladaLinha>(
        "SELECT sessao_hash, tipo_alvo, alvo_slug, host_exato, pessoa, origem_tipo, \
             sessao_origem_ref, modo_embutido, area_previa_id, pasta_previa_rel, \
             versao_seguranca, epoca_aparelhos, epoca_seguranca_global, versao_senha_pub, \
             criado_em, ultimo_uso_em, expira_em, revogada_em \
             FROM apps_sessoes WHERE sessao_hash = ?1",
    )
    .bind(sessao_hash)
    .fetch_optional(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?
    else {
        return Err(erro_401());
    };

    if s.revogada_em.is_some()
        || s.host_exato != host_norm
        || agora_unix_s < s.criado_em
        || agora_unix_s < s.ultimo_uso_em
        || agora_unix_s >= s.expira_em
    {
        return Err(erro_401());
    }

    if s.tipo_alvo == "previa_isolada" {
        let ttl = s.expira_em.saturating_sub(s.criado_em);
        let ocioso = agora_unix_s.saturating_sub(s.ultimo_uso_em);
        if ttl > PREVIA_TTL_MAX_S || ocioso > PREVIA_OCIOSIDADE_MAX_S {
            return Err(erro_401());
        }
    }

    if s.origem_tipo == "senha_pub" {
        let Some(info) = sqlx::query_as::<_, PublicadoSenhaInfoSql>(
            "SELECT visibilidade, versao_senha, estado, config_hash_sha256, \
                 aprovacao_hash_sha256 \
                 FROM publicados WHERE slug = ?1",
        )
        .bind(&s.alvo_slug)
        .fetch_optional(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?
        else {
            return Err(erro_401());
        };
        if info.visibilidade != "senha"
            || info.estado != "ativo"
            || s.versao_senha_pub != Some(info.versao_senha)
            || info.aprovacao_hash_sha256.as_deref() != Some(info.config_hash_sha256.as_str())
        {
            return Err(erro_401());
        }
    } else {
        if s.epoca_seguranca_global != epoca_seguranca_global_atual {
            return Err(erro_401());
        }
        let Some(ref pessoa) = s.pessoa else {
            return Err(erro_401());
        };
        let Ok(conta) = carregar_conta_conn(&mut *conn, pessoa).await else {
            return Err(erro_401());
        };
        if conta.estado != "ativa"
            || conta.versao_seguranca != s.versao_seguranca
            || conta.epoca_aparelhos != s.epoca_aparelhos
        {
            return Err(erro_401());
        }
        if s.tipo_alvo == "previa_isolada" {
            let Ok(flags) = carregar_flags_previa_conn(&mut *conn).await else {
                return Err(erro_401());
            };
            let Some(aid) = s.area_previa_id.as_deref() else {
                return Err(erro_401());
            };
            if flags.previa_isolada_habilitada != 1
                || !verificar_acesso_area_conn(&mut *conn, &conta, aid).await?
            {
                return Err(erro_401());
            }
        }
    }

    Ok(s)
}

async fn carregar_flags_previa_conn(conn: &mut SqliteConnection) -> Result<PreviaFlagsSql, ErroC4> {
    Ok(sqlx::query_as::<_, PreviaFlagsSql>(
        "SELECT previa_isolada_habilitada, previa_estado_habilitado \
         FROM hospedagem_config WHERE id = 1",
    )
    .fetch_optional(conn)
    .await
    .map_err(mapear_erro_sqlx)?
    .unwrap_or(PreviaFlagsSql {
        previa_isolada_habilitada: 0,
        previa_estado_habilitado: 0,
    }))
}

async fn verificar_acesso_area_conn(
    conn: &mut SqliteConnection,
    conta: &ContaSql,
    area_id: &str,
) -> Result<bool, ErroC4> {
    if conta.estado != "ativa" || conta.escopo_acesso != "completo" {
        return Ok(false);
    }
    let Some(area) = sqlx::query_as::<_, AreaAcessoSql>(
        "SELECT arquivada, politica_acesso FROM areas WHERE id = ?1",
    )
    .bind(area_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?
    else {
        return Ok(false);
    };
    if area.arquivada != 0 {
        return Ok(false);
    }
    if conta.papel == "administrador" {
        return Ok(true);
    }
    match area.politica_acesso.as_str() {
        "todos_membros" => Ok(true),
        "lista" => {
            let membro: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM areas_membros WHERE area_id = ?1 AND pessoa = ?2",
            )
            .bind(area_id)
            .bind(&conta.pessoa)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            Ok(membro > 0)
        }
        // `somente_admins` (ou desconhecida): nega não-admin mesmo com linha residual em `areas_membros`.
        _ => Ok(false),
    }
}

async fn existe_publicacao_em_curso_conn(
    conn: &mut SqliteConnection,
    app_slug: &str,
) -> Result<bool, ErroC4> {
    let qtd: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM apps_publicacoes \
          WHERE app_slug = ?1 AND estado = 'publicando'",
    )
    .bind(app_slug)
    .fetch_one(conn)
    .await
    .map_err(mapear_erro_sqlx)?;
    Ok(qtd > 0)
}

async fn obter_app_conn(
    conn: &mut SqliteConnection,
    slug: &str,
) -> Result<Option<AppHospedadoLinha>, ErroC4> {
    sqlx::query_as::<_, AppHospedadoLinha>(
        "SELECT slug, titulo, descricao, area_id, pasta_rel, visibilidade_areas, suporta_areas, \
         acesso_padrao, papeis_json, transporte_tipo, porta_local, socket_nome, saude_caminho, \
         saude_timeout_s, websocket_habilitado, palco_permitido_manifesto, palco_liberado, \
         cartoes_prefixos_json, rotas_publicas_json, coop_popups, cookies_proprios_json, \
         pacotes_sistema_json, chaves_declaradas_json, memoria_max_mb, cpu_quota_pct, \
         tarefas_max, dados_compartilhados_area, mcp_habilitado, mcp_caminho, \
         mcp_instrucoes_rel, versao_ativa, estado, erro_sanitizado, icone_rel, publicado_por, \
         publicado_em, dados_retidos_ate, criado_em, atualizado_em, etag \
         FROM apps_hospedados WHERE slug = ?1",
    )
    .bind(slug)
    .fetch_optional(conn)
    .await
    .map_err(mapear_erro_sqlx)
}

async fn obter_publicado_conn(
    conn: &mut SqliteConnection,
    slug: &str,
) -> Result<Option<PublicadoLinha>, ErroC4> {
    sqlx::query_as::<_, PublicadoLinha>(
        "SELECT slug, titulo, descricao, modo, area_id, origem_rel, arquivos_permitidos_json, \
         itens_qtd, tamanho_total_bytes, visibilidade, versao_senha, dominio_proprio, \
         dominio_tls_estado, porta_local, container_nome, memoria_max_mb, cpu_quota_pct, \
         hibernar_inativo, permitir_indexacao, permitir_embed_midia, estado, origem_sha256, \
         origem_alterada, config_hash_sha256, aprovacao_hash_sha256, liberado_por, liberado_em, \
         criado_por, ultimo_acesso_em, acessos_total, erro_sanitizado, criado_em, atualizado_em, \
         etag \
         FROM publicados WHERE slug = ?1",
    )
    .bind(slug)
    .fetch_optional(conn)
    .await
    .map_err(mapear_erro_sqlx)
}

async fn carregar_conta_conn(
    conn: &mut SqliteConnection,
    pessoa: &str,
) -> Result<ContaSql, ErroC4> {
    sqlx::query_as::<_, ContaSql>(
        "SELECT pessoa, papel, escopo_acesso, estado, versao_seguranca, epoca_aparelhos \
         FROM auth_contas WHERE pessoa = ?1",
    )
    .bind(pessoa)
    .fetch_optional(conn)
    .await
    .map_err(mapear_erro_sqlx)?
    .ok_or_else(|| {
        ErroC4::nao_autenticado(ERRO_ACESSO_NAO_AUTENTICADO, "Conta não encontrada.")
            .com_regra("C4-12.2.1")
    })
}

async fn resolver_acesso_app_conn(
    conn: &mut SqliteConnection,
    app_slug: &str,
    pessoa: &str,
) -> Result<String, ErroC4> {
    let conta_sql = carregar_conta_conn(conn, pessoa).await?;
    let conta = ContaAcessoApp {
        estado: parsear_estado_conta(&conta_sql.estado)?,
        papel: parsear_papel_conta(&conta_sql.papel)?,
        escopo_acesso: parsear_escopo_acesso(&conta_sql.escopo_acesso)?,
    };

    // Curto-circuito ANTES de consultar `apps_hospedados`/`apps_manuais` para eliminar oráculo
    // de existência de slugs tanto para contas inativas quanto para `so_apps` (`C4-12.2`).
    if conta.estado != EstadoConta::Ativa {
        return Err(ErroC4::nao_autenticado(
            ERRO_ACESSO_NAO_AUTENTICADO,
            "Conta inativa ou suspensa.",
        )
        .com_regra("C4-12.2.1"));
    }

    let acesso_base_str: Option<String> = sqlx::query_scalar(
        "SELECT papel_app FROM pessoas_apps_acesso WHERE pessoa = ?1 AND app_slug = ?2",
    )
    .bind(pessoa)
    .bind(app_slug)
    .fetch_optional(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;
    let acesso_base = match acesso_base_str.as_deref() {
        Some(s) => Some(parsear_papel_base(s)?),
        None => None,
    };

    if conta.escopo_acesso == EscopoAcesso::SoApps
        && !matches!(
            acesso_base,
            Some(PapelBaseApp::Administrador | PapelBaseApp::Operador | PapelBaseApp::Leitura)
        )
    {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_SOMENTE_APPS,
            "Conta somente_apps sem permissão explícita neste app.",
        )
        .com_regra("C4-12.2.2"));
    }

    let papel_custom: Option<String> = sqlx::query_scalar(
        "SELECT papel_custom FROM apps_papeis_pessoa WHERE app_slug = ?1 AND pessoa = ?2",
    )
    .bind(app_slug)
    .bind(pessoa)
    .fetch_optional(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;

    if let Some(app) = obter_app_conn(&mut *conn, app_slug).await? {
        let papeis: Vec<String> = serde_json::from_str(&app.papeis_json).map_err(|_| {
            ErroC4::erro_interno(
                ERRO_REPOSITORIO_SQLITE,
                "papeis_json inválido em apps_hospedados.",
            )
        })?;
        let acesso_padrao = parsear_acesso_padrao(&app.acesso_padrao)?;
        let tem_area = if let Some(ref aid) = app.area_id {
            verificar_acesso_area_conn(&mut *conn, &conta_sql, aid).await?
        } else {
            false
        };
        let politica = PoliticaAppAcesso {
            papeis,
            acesso_padrao,
            pessoa_tem_acesso_ativo_area: tem_area,
        };
        return resolver_papel_app(&conta, &politica, acesso_base, papel_custom.as_deref());
    }

    let manual_acesso: Option<String> =
        sqlx::query_scalar("SELECT acesso_padrao FROM apps_manuais WHERE slug = ?1 AND ativo = 1")
            .bind(app_slug)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
    if let Some(acesso_str) = manual_acesso {
        let politica = PoliticaAppAcesso {
            papeis: vec![
                "administrador".to_owned(),
                "operador".to_owned(),
                "leitura".to_owned(),
            ],
            acesso_padrao: parsear_acesso_padrao(&acesso_str)?,
            pessoa_tem_acesso_ativo_area: false,
        };
        return resolver_papel_app(&conta, &politica, acesso_base, None);
    }

    Err(ErroC4::nao_encontrado(ERRO_APP_ACESSO_NEGADO, "App não encontrado.").com_regra("C4-12"))
}

async fn listar_apps_autorizados_conn(
    conn: &mut SqliteConnection,
    pessoa: &str,
) -> Result<Vec<String>, ErroC4> {
    let mut candidatos: Vec<String> =
        sqlx::query_scalar("SELECT slug FROM apps_hospedados ORDER BY slug ASC")
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
    let manuais: Vec<String> =
        sqlx::query_scalar("SELECT slug FROM apps_manuais WHERE ativo = 1 ORDER BY slug ASC")
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
    candidatos.extend(manuais);

    let mut autorizados = Vec::new();
    for slug in candidatos {
        if resolver_acesso_app_conn(&mut *conn, &slug, pessoa)
            .await
            .is_ok()
        {
            autorizados.push(slug);
        }
    }
    Ok(autorizados)
}

async fn carregar_dominios_validados_conn(
    conn: &mut SqliteConnection,
) -> Result<DominiosHospedagemValidados, ErroC4> {
    let Some(cfg) = sqlx::query_as::<_, HospedagemConfigLinha>(
        "SELECT id, dominio_portal, dominio_apps, dominio_publicados, modo_dev_loopback, \
         bilhete_ttl_s, previa_isolada_habilitada, previa_estado_habilitado, \
         previa_segredo_enc, etag, atualizado_em, mesmo_site_aceito, host_hospedagem \
         FROM hospedagem_config WHERE id = 1",
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?
    else {
        return Err(ErroC4::nao_implementado(
            ERRO_HOSPEDAGEM_DOMINIO_PUBLICADOS_AUSENTE,
            "Configuração global de hospedagem não inicializada.",
        )
        .com_regra("C4-02.4"));
    };

    // Modo caminho: o host único faz as vezes de apps e publicados.
    if let Some(host) = cfg.host_hospedagem.as_deref() {
        return validar_hospedagem_por_caminho(
            &cfg.dominio_portal,
            host,
            cfg.mesmo_site_aceito == 1,
            &[],
            &[],
        );
    }
    // Reavalia com a opção gravada: sem ela, uma hospedagem aceita como irmã no mesmo
    // eTLD+1 seria recusada aqui e travaria publicar e prévia.
    validar_dominios_hospedagem_com(
        &ConfiguracaoDominiosHospedagem {
            dominio_portal: cfg.dominio_portal,
            dominio_apps: cfg.dominio_apps,
            dominio_publicados: if cfg.dominio_publicados.is_empty() {
                None
            } else {
                Some(cfg.dominio_publicados)
            },
        },
        &[],
        cfg.mesmo_site_aceito == 1,
    )
}

async fn coletar_portas_em_uso_conn(
    conn: &mut SqliteConnection,
    ignorar_slug: Option<&str>,
) -> Result<Vec<u16>, ErroC4> {
    let mut portas = Vec::new();
    let hosp: Vec<i64> = sqlx::query_scalar(
        "SELECT porta_local FROM apps_hospedados \
         WHERE porta_local IS NOT NULL AND (?1 IS NULL OR slug != ?1)",
    )
    .bind(ignorar_slug)
    .fetch_all(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;
    for p in hosp {
        if let Ok(u) = u16::try_from(p) {
            portas.push(u);
        }
    }

    let pubs: Vec<i64> = sqlx::query_scalar(
        "SELECT porta_local FROM publicados \
         WHERE porta_local IS NOT NULL AND (?1 IS NULL OR slug != ?1)",
    )
    .bind(ignorar_slug)
    .fetch_all(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;
    for p in pubs {
        if let Ok(u) = u16::try_from(p) {
            portas.push(u);
        }
    }

    let urls_man: Vec<String> = sqlx::query_scalar(
        "SELECT upstream_url FROM apps_manuais \
         WHERE upstream_url LIKE 'http://127.0.0.1:%' AND (?1 IS NULL OR slug != ?1)",
    )
    .bind(ignorar_slug)
    .fetch_all(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;
    for u in urls_man {
        if let Some(resto) = u.strip_prefix("http://127.0.0.1:") {
            let p_str = resto.split('/').next().unwrap_or("");
            if let Ok(p) = p_str.parse::<u16>() {
                portas.push(p);
            }
        }
    }
    Ok(portas)
}

fn validar_prova_humana_criptografica(
    prova_token: &str,
    esperado: &ContextoEsperadoProvaHumana,
    segredo_hmac: &[u8],
    agora_unix_s: i64,
) -> Result<(PayloadProvaHumana, String), ErroC4> {
    if segredo_hmac.len() < MIN_SEGREDO_HMAC_BYTES || prova_token.is_empty() {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Token de prova humana ausente ou segredo HMAC inválido.",
        )
        .com_regra("C4-24.2"));
    }
    let Some((payload_b64, sig_b64)) = prova_token.split_once('.') else {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Formato inválido de prova criptográfica humana.",
        )
        .com_regra("C4-24.2"));
    };
    if payload_b64.is_empty() || sig_b64.is_empty() || sig_b64.contains('.') {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Segmentos inválidos na prova criptográfica humana.",
        )
        .com_regra("C4-24.2"));
    }
    let Some(sig_vec) = decodificar_base64url_sem_padding(sig_b64) else {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Assinatura base64url inválida na prova humana.",
        )
        .com_regra("C4-24.2"));
    };
    let Ok(sig_arr): Result<[u8; 32], _> = sig_vec.try_into() else {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Assinatura HMAC deve ter exatamente 32 bytes.",
        )
        .com_regra("C4-24.2"));
    };

    let mut mac_esp = hmac_sha256(segredo_hmac, payload_b64.as_bytes());
    let mac_ok = igual_tempo_constante_32(&mac_esp, &sig_arr);
    zerar_array_anti_dse(&mut mac_esp);
    if !mac_ok {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Assinatura HMAC-SHA256 da prova humana inválida.",
        )
        .com_regra("C4-24.2"));
    }

    let Some(payload_bytes) = decodificar_base64url_sem_padding(payload_b64) else {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Payload base64url inválido na prova humana.",
        )
        .com_regra("C4-24.2"));
    };
    let payload: PayloadProvaHumana = serde_json::from_slice(&payload_bytes).map_err(|_| {
        ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Payload JSON inválido na prova humana.",
        )
        .com_regra("C4-24.2")
    })?;

    if payload.v != 1
        || payload.tipo_ator != TipoAtorMensagem::Pessoa
        || payload.origem_entrada != OrigemEntradaMensagem::App
        || !eh_hex_minusculo_exato(&payload.hash_texto_humano, 64)
        || payload.nonce.is_empty()
        || parsear_cursor_global(&payload.evento_seq_global).is_err()
    {
        return Err(ErroC4::proibido(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Prova humana não satisfaz invariante CM-28 (tipo_ator == pessoa e origem_entrada == app).",
        )
        .com_regra("C4-24.2"));
    }

    let ttl = payload.expira_em.saturating_sub(payload.emitido_em);
    if payload.expira_em <= payload.emitido_em
        || ttl > TTL_PROVA_HUMANA_MAX_S
        || agora_unix_s < payload.emitido_em
        || agora_unix_s > payload.expira_em
    {
        return Err(ErroC4::nao_autenticado(
            ERRO_APP_MCP_PROVA_HUMANA_EXPIRADA,
            "Prova humana expirada ou inválida sob recuo de relógio.",
        )
        .com_regra("C4-24.2"));
    }

    let msg_ok = esperado
        .mensagem_humana_id_esperada
        .as_deref()
        .is_none_or(|m| m == payload.mensagem_humana_id);
    let hash_ok = esperado
        .hash_texto_esperado
        .as_deref()
        .is_none_or(|h| igual_tempo_constante(h.as_bytes(), payload.hash_texto_humano.as_bytes()));

    if payload.conversa_id != esperado.conversa_id
        || payload.pessoa != esperado.pessoa
        || payload.app_slug != esperado.app_slug
        || payload.ferramenta != esperado.ferramenta
        || !msg_ok
        || !hash_ok
    {
        return Err(ErroC4::proibido(
            ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
            "Prova humana vinculada a outra conversa, pessoa, app ou ferramenta.",
        )
        .com_regra("C4-24.2"));
    }

    Ok((payload, sha256_hex(prova_token.as_bytes())))
}

fn config_hash_de_linha(linha: &PublicadoLinha) -> Result<ConfigHashPublicado, ErroC4> {
    let arquivos_permitidos: Vec<String> =
        serde_json::from_str(&linha.arquivos_permitidos_json).unwrap_or_default();
    Ok(ConfigHashPublicado {
        slug: linha.slug.clone(),
        modo: parsear_modo_publicado(&linha.modo)?,
        visibilidade: parsear_visibilidade_publicado(&linha.visibilidade)?,
        versao_senha: u64::try_from(linha.versao_senha).unwrap_or(1),
        dominio_proprio: linha.dominio_proprio.clone(),
        origem_rel: linha.origem_rel.clone(),
        arquivos_permitidos,
        porta_local: linha.porta_local.and_then(|p| u16::try_from(p).ok()),
        permitir_embed_midia: linha.permitir_embed_midia != 0,
        permitir_indexacao: linha.permitir_indexacao != 0,
    })
}

fn converter_cartao_sql(row: CartaoConfirmacaoSql) -> Result<CartaoConfirmacao2Passos, ErroC4> {
    let estado = match row.estado.as_str() {
        "pendente" => EstadoCartaoConfirmacao::Pendente,
        "confirmado" => EstadoCartaoConfirmacao::Confirmado,
        "recusado" => EstadoCartaoConfirmacao::Recusado,
        "expirado" => EstadoCartaoConfirmacao::Expirado,
        _ => {
            return Err(ErroC4::erro_interno(
                ERRO_REPOSITORIO_SQLITE,
                "Estado inválido em apps_cartoes_confirmacao.",
            ));
        }
    };
    Ok(CartaoConfirmacao2Passos {
        cartao_id: row.cartao_id,
        app_slug: row.app_slug,
        titular_pessoa: row.titular_pessoa,
        conversa_id: row.conversa_id,
        acao_resumo: row.acao_resumo,
        estado,
        criado_em: row.criado_em,
        expira_em: row.expira_em,
        decidido_em: row.decidido_em,
    })
}

fn serializar_json<T: Serialize>(valor: &T) -> Result<String, ErroC4> {
    serde_json::to_string(valor).map_err(|_| {
        ErroC4::erro_interno(
            ERRO_REPOSITORIO_SQLITE,
            "Falha ao serializar estrutura JSON no repositório C4.",
        )
        .com_regra("C4-36")
    })
}

fn sanitizar_texto_curto(redator: &RedatorSegredos, texto: &str, max_chars: usize) -> String {
    let red = redator.redigir(texto);
    let limpo = remover_invisiveis_m73_extras(&remover_controles_e_ansi(&red.texto));
    let (cortado, _) = truncar_utf8_chars(&limpo, max_chars);
    cortado.to_owned()
}

fn mascarar_cookies_e_segredos(redator: &RedatorSegredos, texto: &str, max_chars: usize) -> String {
    let red = redator.redigir(texto);
    let mut saida = remover_invisiveis_m73_extras(&remover_controles_e_ansi(&red.texto));
    for prefixo in [
        "__Host-app_",
        "__Host-pub_",
        "__Host-previa_",
        "__Host-motor_web",
        "__Secure-app_",
        "__Secure-pub_",
        "__Secure-motor_midia",
    ] {
        while let Some(pos) = saida.find(prefixo) {
            let fim = saida
                .get(pos..)
                .and_then(|resto| {
                    resto.find(|c: char| c.is_whitespace() || c == ';' || c == ',' || c == '"')
                })
                .map_or(saida.len(), |off| pos.saturating_add(off));
            saida.replace_range(pos..fim, "[COOKIE_REDACTED]");
        }
    }
    let (cortado, _) = truncar_utf8_chars(&saida, max_chars);
    cortado.to_owned()
}

fn cauda_utf8_bytes(texto: &str, max_bytes: usize) -> &str {
    if texto.len() <= max_bytes {
        return texto;
    }
    let mut ini = texto.len() - max_bytes;
    while ini < texto.len() && !texto.is_char_boundary(ini) {
        ini += 1;
    }
    texto.get(ini..).unwrap_or("")
}

const fn visibilidade_areas_str(v: VisibilidadeAreas) -> &'static str {
    match v {
        VisibilidadeAreas::AreaOrigem => "area_origem",
        VisibilidadeAreas::TodasAreas => "todas_areas",
        VisibilidadeAreas::Explicita => "explicita",
    }
}

const fn acesso_padrao_str(a: AcessoPadraoApp) -> &'static str {
    match a {
        AcessoPadraoApp::Area => "area",
        AcessoPadraoApp::TodosCompletos => "todos_completos",
        AcessoPadraoApp::SomenteAdmins => "somente_admins",
        AcessoPadraoApp::ListaExplicita => "lista_explicita",
    }
}

const fn transporte_tipo_str(t: TipoTransporteApp) -> &'static str {
    match t {
        TipoTransporteApp::TcpLoopback => "tcp_loopback",
        TipoTransporteApp::Uds => "uds",
    }
}

const fn tipo_alvo_str(t: TipoAlvoBilhete) -> &'static str {
    match t {
        TipoAlvoBilhete::App => "app",
        TipoAlvoBilhete::Publicado => "publicado",
        TipoAlvoBilhete::PreviaIsolada => "previa_isolada",
    }
}

fn parsear_estado_conta(s: &str) -> Result<EstadoConta, ErroC4> {
    match s {
        "ativa" => Ok(EstadoConta::Ativa),
        "suspensa" => Ok(EstadoConta::Suspensa),
        _ => Ok(EstadoConta::Inativa),
    }
}

fn parsear_papel_conta(s: &str) -> Result<PapelConta, ErroC4> {
    match s {
        "administrador" => Ok(PapelConta::Administrador),
        "usuario" => Ok(PapelConta::Usuario),
        _ => Err(ErroC4::erro_interno(
            ERRO_REPOSITORIO_SQLITE,
            "Papel de conta desconhecido em auth_contas.",
        )),
    }
}

fn parsear_escopo_acesso(s: &str) -> Result<EscopoAcesso, ErroC4> {
    match s {
        "completo" => Ok(EscopoAcesso::Completo),
        "so_apps" => Ok(EscopoAcesso::SoApps),
        _ => Err(ErroC4::erro_interno(
            ERRO_REPOSITORIO_SQLITE,
            "escopo_acesso desconhecido em auth_contas.",
        )),
    }
}

fn parsear_papel_base(s: &str) -> Result<PapelBaseApp, ErroC4> {
    match s {
        "administrador" => Ok(PapelBaseApp::Administrador),
        "operador" => Ok(PapelBaseApp::Operador),
        "leitura" => Ok(PapelBaseApp::Leitura),
        "sem_acesso" => Ok(PapelBaseApp::SemAcesso),
        _ => Err(ErroC4::erro_interno(
            ERRO_REPOSITORIO_SQLITE,
            "papel_app desconhecido em pessoas_apps_acesso.",
        )),
    }
}

fn parsear_acesso_padrao(s: &str) -> Result<AcessoPadraoApp, ErroC4> {
    match s {
        "area" => Ok(AcessoPadraoApp::Area),
        "todos_completos" => Ok(AcessoPadraoApp::TodosCompletos),
        "somente_admins" => Ok(AcessoPadraoApp::SomenteAdmins),
        "lista_explicita" => Ok(AcessoPadraoApp::ListaExplicita),
        _ => Err(ErroC4::erro_interno(
            ERRO_REPOSITORIO_SQLITE,
            "acesso_padrao desconhecido em apps.",
        )),
    }
}

fn parsear_modo_publicado(s: &str) -> Result<ModoPublicado, ErroC4> {
    match s {
        "foto" => Ok(ModoPublicado::Foto),
        "aovivo" => Ok(ModoPublicado::Aovivo),
        "docker" => Ok(ModoPublicado::Docker),
        "porta" => Ok(ModoPublicado::Porta),
        _ => Err(ErroC4::erro_interno(
            ERRO_REPOSITORIO_SQLITE,
            "modo desconhecido em publicados.",
        )),
    }
}

fn parsear_visibilidade_publicado(s: &str) -> Result<VisibilidadePublicado, ErroC4> {
    match s {
        "time" => Ok(VisibilidadePublicado::Time),
        "senha" => Ok(VisibilidadePublicado::Senha),
        "publico" => Ok(VisibilidadePublicado::Publico),
        _ => Err(ErroC4::erro_interno(
            ERRO_REPOSITORIO_SQLITE,
            "visibilidade desconhecida em publicados.",
        )),
    }
}
