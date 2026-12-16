#![forbid(unsafe_code)]

//! Camada de persistência SQLite tipada (`sqlx`) do Caderno 7 (`N4d` · v1.5 · §6 `C7-26`):
//! `nucleo.db` + `eventos.db` (zero `redb`, zero `INSERT OR REPLACE`, exclusivamente `try_get`).
//!
//! Reúne:
//! - DDL canônico idempotente (`2×`) para [`DDL_C7_NUCLEO`] (`12` tabelas próprias, `21` índices
//!   incluindo os `4` índices parciais de purga e `1` índice parcial de credenciais ativas, `58`
//!   triggers normativos e pré-requisitos mínimos incluindo `servico_auditoria_outbox` e
//!   `eventos_outbox`) e [`DDL_C7_EVENTOS`] (`3` tabelas próprias, `4` índices, `2` triggers
//!   anti-segredo `trg_registro_bloqueia_segredo_chrome_ins`/`_upd`, `1` trigger de projeção
//!   automática `trg_registro_projeta_nav_aud_ext` e pré-requisitos `registro` e
//!   `eventos_consumo_meta`), estruturalmente igual ao esquema oficial (migração consolidada dos
//!   cadernos; prova em `tests/c7_esquema_oficial.rs`) e aplicável só em banco isolado de teste;
//! - blindagem `sqlx-sqlite 0.8.6`: [`GuardaTxImediata`] RAII síncrona (`Drop` chama
//!   `close_on_drop()` se `!limpa || is_in_transaction`), macro `tx_imediata!` `Send`-safe sob
//!   `tokio::spawn` e `.after_release(|c, _| Box::pin(async move { Ok(!is_in_transaction(c)) }))`
//!   em [`abrir_pool_sqlite_c7`];
//! - segregação estrita de outbox (`CM-2.4`): auditoria C7 nunca grava em `eventos_outbox`
//!   (exclusivo de `eventos_consumo`); grava em `servico_auditoria_outbox` dentro da mesma
//!   transação `BEGIN IMMEDIATE` em `nucleo.db` e drena idempotentemente para `eventos.db`
//!   (`registro` + `navegador_auditoria_ext`) com marco monotônico em
//!   `eventos_consumo_meta.ultimo_auditoria_outbox_id`, validando bloqueio de segredos Chrome
//!   (`orqchrome:`, `CHR-XXXX-XXXX`, `ORQ-XXXX-XXXX` Crockford Base32, `localStorage`) e sem
//!   jamais propagar `?` de `eventos.db` após `COMMIT` em `nucleo.db`;
//! - [`RepositorioC7`] cobrindo todas as `15` tabelas do Caderno 7 com autorização fail-closed
//!   (`so_apps` barrado, conta ativa, isolamento `S-23`/`A7`, Nível 3 administrativo, terminais
//!   irreversíveis, CAS/etag e leitura `O(1)` de contadores em `navegador_contadores`).

use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::c7::consentimento_pc::{
    DecisaoConsentimentoPc, EntradaDecisaoHumanaPc, OrigemDecisaoHumana, OrigemSolicitacaoPc,
    PreferenciasProxyPc, RecursoPc, RegistroConsentimentoPc, ResultadoConsentimentoPc,
    TTL_DESTA_VEZ_MAX_S, TTL_PEDIDO_HUMANO_S, TipoAtorPc, avaliar_consentimento_pc,
    normalizar_dominio_alvo_pc, validar_decisao_humana_pc,
};
use crate::c7::obscura_warp::{
    AcaoRecuperacaoWarp, AmostraSondaWarp, AutorizacaoAjudanteC7, ConfigWarp, DecisaoVigiaWarp,
    EstadoCooldownWarp, EstadoPcSaida, EstadoVigiaWarp, EstadoWarp, ModoProxyWarpGerir,
    OperacaoAjudanteC7, OrigemAutorizacao, PreferenciaRotaSaida, ResultadoSondaWarp,
    RotaSaidaPessoa, SaidaRotaEscolhida, avaliar_sonda_warp, decidir_recuperacao_warp,
    escolher_saida_rota, validar_config_warp, validar_operacao_ajudante,
};
use crate::c7::politica_cdp::{
    ConfigPerfilNavegador, DURACAO_MAX_SESSAO_ASSISTIDA_S, FPS_ATIVO, ModoControle, MotorNavegador,
    SuperficieSessao, TipoPerfil, UrlRestauracaoEntrada, VIEWPORT_ALTURA_MAX, VIEWPORT_ALTURA_MIN,
    VIEWPORT_LARGURA_MAX, VIEWPORT_LARGURA_MIN, auditoria_url_sem_vazamento,
    sanitizar_urls_restauracao, validar_config_perfil,
};
use crate::c7::{
    ERRO_AJUDA_JA_ENCERRADA, ERRO_APARELHO_SOMENTE_LEITURA, ERRO_AUDITORIA_SEGREDO_CHROME,
    ERRO_CONFLITO, ERRO_CONFLITO_ETAG, ERRO_CONSENTIMENTO_REVOGADO, ERRO_CONTA_INATIVA,
    ERRO_CONTA_RECURSOS_NAVEGADOR_ATIVOS, ERRO_DOIS_PASSOS_OBRIGATORIO, ERRO_ENTRADA_INVALIDA,
    ERRO_EXTENSAO_OUTRO_TITULAR, ERRO_EXTENSAO_REVOGADA_IRREVERSIVEL,
    ERRO_EXTENSAO_SESSAO_REVOGADA, ERRO_INTERNO_C7, ERRO_LIMITE_ABAS, ERRO_NAO_AUTENTICADO,
    ERRO_NAO_ENCONTRADO, ERRO_NAVEGADOR_SOMENTE_DONO, ERRO_NO_ISOLAMENTO_A7,
    ERRO_PEDIDO_JA_DECIDIDO, ERRO_PERFIL_INVALIDO, ERRO_PROXY_BIND_NAO_LOOPBACK,
    ERRO_PROXY_CONFIG_INVALIDA, ERRO_PROXY_COOLDOWN_RECADASTRO, ERRO_PROXY_DECISAO_INVALIDA,
    ERRO_PROXY_DECISAO_SOMENTE_PESSOA, ERRO_PROXY_DESABILITADO_NO_PC, ERRO_PROXY_DOMINIO_INVALIDO,
    ERRO_REQUER_ADMIN_N3, ERRO_SESSAO_CDP_ENCERRADA, ERRO_SOMENTE_APPS, ERRO_SOMENTE_PESSOA,
    ERRO_WARP_CONFIG_PROTEGIDA, ERRO_WARP_VAZAMENTO_IP, ErroC7, eh_hex_exato,
};
use crate::chrome::arquivar_slug_revogado;
use crate::cookies_util::dominio_raiz;

/// Os `7` nomes canônicos de eventos de domínio C7 aceitos em `eventos_outbox` (`CM-2.4` / `§6.2`).
pub const EVENTOS_C7_CANONICOS: &[&str] = &[
    "navegador.ajuda_criada",
    "navegador.ajuda_resolvida",
    "navegador.sessao_estado",
    "proxy.pedido_criado",
    "proxy.pedido_decidido",
    "proxy.warp_estado",
    "extensao.sessao_estado",
];

/// Pré-requisitos verificados em `sqlite_master` antes de migração integrada (`C7-26.2`).
pub const PREREQUISITOS_C7_NUCLEO: &[&str] = &[
    "auth_contas",
    "auth_desafios",
    "areas",
    "nos_usuarios_so",
    "nos_autorizados_so",
    "navegadores_site",
    "chrome_sessoes",
];

/// Limite normativo de duração de credencial SOCKS5 efêmera no PC (`12 h` = `43.200 s`, `C7-18.2`).
pub const TTL_CREDENCIAL_PROXY_PC_MAX_S: i64 = 43_200;

/// Limite padrão de validade de um pedido `pedir_ajuda_navegador` (`12 h` = `43.200 s`, `C7-09.2`).
pub const TTL_AJUDA_NAVEGADOR_PADRAO_S: i64 = 43_200;

/// Teto em bytes UTF-8 de `motivo` e `recado_pessoa` em `navegador_ajudas` (`C7-26`).
pub const MAX_BYTES_MOTIVO_AJUDA: usize = 500;

/// Teto em bytes UTF-8 de `detalhe` em `navegador_auditoria_ext` (`C7-26`).
pub const MAX_BYTES_DETALHE_AUDITORIA: usize = 400;

/// Código de ação canônico em `auth_desafios.acao_codigo` para atualização de `proxy_warp_config` (`C7-15`).
pub const ACAO_N3_WARP_ATUALIZAR_CONFIG: &str = "c7.warp.atualizar_config";

/// Código de ação canônico em `auth_desafios.acao_codigo` para operações Nível 3 do `ajudante` (`C7-13.2`).
pub const ACAO_N3_WARP_AJUDANTE_OP: &str = "c7.warp.ajudante_op";

// ── DDL canônico idempotente (`CADERNO-7` v1.5 §6 `C7-26`) ──────────────────────────────────

macro_rules! sql_c7_nucleo_prereq {
    () => {
        r#"
-- 6.1.A Pré-requisitos mínimos para execução standalone (donos canônicos: 046 + 049)
-- Forma oficial de `auth_contas` (dono: 049-banco-unico.sql); copiada verbatim do esquema oficial.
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

-- Forma oficial de `auth_desafios` (dono: 049-banco-unico.sql); copiada verbatim do esquema oficial.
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

-- Forma oficial de `areas` (dono: 049-banco-unico.sql); copiada verbatim do esquema oficial.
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

-- Forma oficial de `nos_usuarios_so` (dono: 049-banco-unico.sql); copiada verbatim do esquema oficial.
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

CREATE TABLE IF NOT EXISTS nos_autorizados_so (
    no_id           TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    pessoa          TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    autorizado_por  TEXT NOT NULL,
    autorizado_em   INTEGER NOT NULL,
    PRIMARY KEY (no_id, pessoa)
);

-- Forma oficial de `navegadores_site` (dono: 046-esquema-nucleo.sql); copiada verbatim do esquema oficial.
CREATE TABLE IF NOT EXISTS navegadores_site (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL,
  slug TEXT NOT NULL,
  nome TEXT NOT NULL,
  url_inicial TEXT NOT NULL DEFAULT '',
  dominios TEXT NOT NULL DEFAULT '[]',
  descricao TEXT NOT NULL DEFAULT '',
  pedido TEXT NOT NULL DEFAULT '',
  pedido_acao TEXT NOT NULL DEFAULT '',
  pedido_em INTEGER,
  pedido_erro TEXT NOT NULL DEFAULT '',
  ligado_em INTEGER,
  usado_em INTEGER,
  cookies_importados_em INTEGER,
  cookies_qtd INTEGER NOT NULL DEFAULT 0,
  cookies_origem TEXT NOT NULL DEFAULT '',
  ajuda_motivo TEXT NOT NULL DEFAULT '',
  ajuda_conversa_id INTEGER,
  ajuda_em INTEGER,
  criado_em INTEGER NOT NULL,
  atualizado_em INTEGER NOT NULL
);

-- Forma oficial de `chrome_sessoes` (dono: 046-esquema-nucleo.sql); copiada verbatim do esquema oficial.
CREATE TABLE IF NOT EXISTS `chrome_sessoes` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`slug` text NOT NULL,
	`nome` text NOT NULL,
	`versao` text DEFAULT '' NOT NULL,
	`navegador` text DEFAULT '' NOT NULL,
	`token_hash` text NOT NULL,
	`token_dica` text DEFAULT '' NOT NULL,
	`modo` text DEFAULT 'todas' NOT NULL,
	`estado` text DEFAULT 'ativo' NOT NULL,
	`abas_total` integer DEFAULT 0 NOT NULL,
	`aba_ativa_titulo` text DEFAULT '' NOT NULL,
	`aba_ativa_url` text DEFAULT '' NOT NULL,
	`ajuda_motivo` text,
	`ajuda_conversa_id` integer,
	`ajuda_tab_id` integer,
	`ajuda_em` integer,
	`total_acoes` integer DEFAULT 0 NOT NULL,
	`total_erros` integer DEFAULT 0 NOT NULL,
	`ultimo_visto_em` integer,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
);

CREATE TABLE IF NOT EXISTS chrome_comandos (
    id              INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    sessao_id       INTEGER NOT NULL,
    email           TEXT NOT NULL,
    conversa_id     INTEGER,
    autor           TEXT DEFAULT '' NOT NULL,
    acao            TEXT NOT NULL,
    parametros      TEXT DEFAULT '{}' NOT NULL,
    estado          TEXT DEFAULT 'pendente' NOT NULL,
    resumo          TEXT DEFAULT '' NOT NULL,
    erro            TEXT DEFAULT '' NOT NULL,
    duracao_ms      INTEGER,
    criado_em       INTEGER NOT NULL,
    fim_em          INTEGER
);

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
CREATE INDEX IF NOT EXISTS idx_eventos_outbox_pendente
    ON eventos_outbox(seq_global) WHERE copiado_em IS NULL;
CREATE INDEX IF NOT EXISTS idx_eventos_outbox_copiado
    ON eventos_outbox(copiado_em) WHERE copiado_em IS NOT NULL;

CREATE TABLE IF NOT EXISTS servico_auditoria_outbox (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    email               TEXT NOT NULL,
    via                 TEXT NOT NULL,
    acao                TEXT NOT NULL,
    alvo                TEXT NOT NULL DEFAULT '',
    detalhe             TEXT NOT NULL,
    em                  INTEGER NOT NULL,
    copiado_em          INTEGER
);
CREATE INDEX IF NOT EXISTS idx_servico_aud_outbox_pend
    ON servico_auditoria_outbox(id) WHERE copiado_em IS NULL;
"#
    };
}

macro_rules! sql_c7_nucleo_proprio {
    () => {
        r#"
-- =============================================================================
-- CADERNO-7 · Esquema SQLite Incremental Canônico em nucleo.db (ZERO redb)
-- Compatível 1:1 com 046..050.
-- Executar sempre com:
--   PRAGMA foreign_keys = ON;
--   PRAGMA recursive_triggers = ON;
-- Proibido INSERT OR REPLACE: usar exclusivamente ON CONFLICT DO UPDATE.
-- =============================================================================

-- 1. Perfis gerenciados de navegador no nó (persistente 0700 vs efêmero limpo NAV-03)
CREATE TABLE IF NOT EXISTS navegador_perfis (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    area_id             TEXT REFERENCES areas(id) ON DELETE SET NULL,
    tipo                TEXT NOT NULL CHECK (tipo IN (
                            'persistente_pessoa',
                            'persistente_funcionario',
                            'persistente_site',
                            'efemero'
                        )),
    motor               TEXT NOT NULL DEFAULT 'chrome' CHECK (motor IN ('chrome', 'cloak')),
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    funcionario_id      INTEGER,
    site_id             INTEGER REFERENCES navegadores_site(id) ON DELETE CASCADE,
    no_id               TEXT REFERENCES nos_usuarios_so(no_id) ON DELETE SET NULL,
    dir_rel             TEXT NOT NULL
                        CHECK (
                            length(dir_rel) BETWEEN 1 AND 240
                            AND substr(dir_rel, 1, 1) != '/'
                            AND instr(dir_rel, '..') = 0
                            AND instr(dir_rel, '\') = 0
                        ),
    estado              TEXT NOT NULL DEFAULT 'desligado'
                        CHECK (estado IN ('desligado', 'iniciando', 'ligado', 'encerrando', 'erro')),
    max_abas            INTEGER NOT NULL DEFAULT 8 CHECK (max_abas BETWEEN 1 AND 8),
    ocioso_min          INTEGER NOT NULL DEFAULT 15 CHECK (ocioso_min BETWEEN 2 AND 120),
    abas_abertas_qtd    INTEGER NOT NULL DEFAULT 0 CHECK (abas_abertas_qtd BETWEEN 0 AND 8),
    abas_salvas_json    TEXT NOT NULL DEFAULT '[]',
    semente_fp_sha256   TEXT NOT NULL DEFAULT ''
                        CHECK (semente_fp_sha256 = '' OR length(semente_fp_sha256) = 64),
    ultimo_uso_em       INTEGER,
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    CHECK (tipo != 'efemero' OR (abas_salvas_json = '[]' AND ocioso_min <= 10)),
    CHECK (tipo != 'persistente_site' OR site_id IS NOT NULL),
    CHECK (tipo != 'persistente_funcionario' OR funcionario_id IS NOT NULL),
    CHECK (abas_abertas_qtd <= max_abas)
);
CREATE INDEX IF NOT EXISTS idx_nav_perfis_pessoa_estado ON navegador_perfis(pessoa, estado);
CREATE INDEX IF NOT EXISTS idx_nav_perfis_no            ON navegador_perfis(no_id) WHERE no_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_nav_perfis_site          ON navegador_perfis(site_id) WHERE site_id IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_nav_perfis_bloqueia_so_apps_ins
BEFORE INSERT ON navegador_perfis
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_perfis_bloqueia_so_apps_upd
BEFORE UPDATE OF pessoa ON navegador_perfis
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_perfis_exige_conta_ativa_ins
BEFORE INSERT ON navegador_perfis
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'conta.inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_perfis_exige_conta_ativa_upd
BEFORE UPDATE OF pessoa ON navegador_perfis
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'conta.inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_perfis_isolamento_a7_ins
BEFORE INSERT ON navegador_perfis
WHEN NEW.no_id IS NOT NULL
 AND NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_perfis_isolamento_a7_upd
BEFORE UPDATE OF no_id, pessoa ON navegador_perfis
WHEN NEW.no_id IS NOT NULL
 AND NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

-- 2. Contadores mantidos na escrita por pessoa (zero COUNT(*) em leitura de tela)
CREATE TABLE IF NOT EXISTS navegador_contadores (
    pessoa                      TEXT PRIMARY KEY REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    ajudas_abertas              INTEGER NOT NULL DEFAULT 0 CHECK (ajudas_abertas >= 0),
    consentimentos_pendentes    INTEGER NOT NULL DEFAULT 0 CHECK (consentimentos_pendentes >= 0),
    sessoes_cdp_ativas          INTEGER NOT NULL DEFAULT 0 CHECK (sessoes_cdp_ativas >= 0),
    atualizado_em               INTEGER NOT NULL
);

-- 3. Pedidos de intervenção humana no navegador (pedir_ajuda_navegador, NAV-06, Push neutro)
CREATE TABLE IF NOT EXISTS navegador_ajudas (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    origem_tipo         TEXT NOT NULL CHECK (origem_tipo IN (
                            'perfil_cdp', 'funcionario', 'site', 'extensao', 'pc_chrome', 'nuvem'
                        )),
    perfil_id           TEXT REFERENCES navegador_perfis(id) ON DELETE SET NULL,
    chrome_sessao_id    INTEGER REFERENCES chrome_sessoes(id) ON DELETE SET NULL,
    no_id               TEXT REFERENCES nos_usuarios_so(no_id) ON DELETE SET NULL,
    conversa_id         INTEGER,
    motivo              TEXT NOT NULL CHECK (length(CAST(motivo AS BLOB)) BETWEEN 1 AND 500),
    host_alvo           TEXT NOT NULL DEFAULT ''
                        CHECK (
                            length(host_alvo) <= 253
                            AND instr(host_alvo, '?') = 0
                            AND instr(host_alvo, '#') = 0
                            AND instr(host_alvo, '://') = 0
                        ),
    ref_push            TEXT NOT NULL UNIQUE CHECK (length(ref_push) >= 32),
    estado              TEXT NOT NULL DEFAULT 'aberta'
                        CHECK (estado IN ('aberta', 'assumida', 'devolvida', 'recusada', 'expirada')),
    recado_pessoa       TEXT NOT NULL DEFAULT '' CHECK (length(CAST(recado_pessoa AS BLOB)) <= 500),
    sinais_texto_json   TEXT NOT NULL DEFAULT '[]',
    purga_liberada      INTEGER NOT NULL DEFAULT 0 CHECK (purga_liberada IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    resolvido_em        INTEGER,
    expira_em           INTEGER NOT NULL,
    CHECK (expira_em > criado_em),
    CHECK ((estado IN ('devolvida', 'recusada', 'expirada')) = (resolvido_em IS NOT NULL)),
    CHECK (purga_liberada = 0 OR estado IN ('devolvida', 'recusada', 'expirada'))
);
CREATE INDEX IF NOT EXISTS idx_nav_ajudas_pessoa_estado ON navegador_ajudas(pessoa, estado, criado_em DESC);
CREATE INDEX IF NOT EXISTS idx_nav_ajudas_expira        ON navegador_ajudas(expira_em) WHERE estado IN ('aberta', 'assumida');
CREATE INDEX IF NOT EXISTS idx_nav_ajudas_purga         ON navegador_ajudas(resolvido_em) WHERE estado IN ('devolvida', 'recusada', 'expirada');

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_bloqueia_so_apps_ins
BEFORE INSERT ON navegador_ajudas
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_bloqueia_so_apps_upd
BEFORE UPDATE OF pessoa ON navegador_ajudas
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_exige_conta_ativa_ins
BEFORE INSERT ON navegador_ajudas
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'conta.inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_exige_conta_ativa_upd
BEFORE UPDATE OF pessoa ON navegador_ajudas
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'conta.inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_isolamento_a7_ins
BEFORE INSERT ON navegador_ajudas
WHEN NEW.no_id IS NOT NULL
 AND NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_isolamento_a7_upd
BEFORE UPDATE OF no_id, pessoa ON navegador_ajudas
WHEN NEW.no_id IS NOT NULL
 AND NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_terminal
BEFORE UPDATE OF estado ON navegador_ajudas
WHEN OLD.estado IN ('devolvida', 'recusada', 'expirada')
 AND NEW.estado != OLD.estado
BEGIN
    SELECT RAISE(ABORT, 'navegador.ajuda_ja_encerrada');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_protege_terminal_del
BEFORE DELETE ON navegador_ajudas
WHEN OLD.estado IN ('devolvida', 'recusada', 'expirada')
 AND OLD.purga_liberada = 0
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.pessoa)
BEGIN
    SELECT RAISE(ABORT, 'navegador.ajuda_ja_encerrada');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_cont_ins
AFTER INSERT ON navegador_ajudas
WHEN NEW.estado IN ('aberta', 'assumida')
BEGIN
    INSERT INTO navegador_contadores (pessoa, ajudas_abertas, consentimentos_pendentes, sessoes_cdp_ativas, atualizado_em)
    VALUES (NEW.pessoa, 1, 0, 0, NEW.criado_em)
    ON CONFLICT(pessoa) DO UPDATE SET
        ajudas_abertas = navegador_contadores.ajudas_abertas + 1,
        atualizado_em  = excluded.atualizado_em;
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_cont_upd
AFTER UPDATE OF estado ON navegador_ajudas
WHEN (OLD.estado IN ('aberta', 'assumida')) != (NEW.estado IN ('aberta', 'assumida'))
BEGIN
    UPDATE navegador_contadores
       SET ajudas_abertas = MAX(0, ajudas_abertas + CASE WHEN NEW.estado IN ('aberta', 'assumida') THEN 1 ELSE -1 END),
           atualizado_em  = COALESCE(NEW.resolvido_em, NEW.criado_em)
     WHERE pessoa = NEW.pessoa;
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_cont_del
AFTER DELETE ON navegador_ajudas
WHEN OLD.estado IN ('aberta', 'assumida')
BEGIN
    UPDATE navegador_contadores
       SET ajudas_abertas = MAX(0, ajudas_abertas - 1),
           atualizado_em  = OLD.criado_em
     WHERE pessoa = OLD.pessoa;
END;

-- 4. Sessões vivas de visualização e controle CDP ao vivo (PS-N3, PS-N5, S-23)
CREATE TABLE IF NOT EXISTS navegador_sessoes_cdp (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    perfil_id           TEXT NOT NULL REFERENCES navegador_perfis(id) ON DELETE CASCADE,
    dono_pessoa         TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    area_id             TEXT REFERENCES areas(id) ON DELETE SET NULL,
    modo_controle       TEXT NOT NULL DEFAULT 'observar' CHECK (modo_controle IN ('observar', 'assumido')),
    superficie          TEXT NOT NULL DEFAULT 'desktop' CHECK (superficie IN ('desktop', 'mobile', 'web')),
    estado              TEXT NOT NULL DEFAULT 'ativa' CHECK (estado IN ('ativa', 'pausada', 'encerrada')),
    fps_alvo            INTEGER NOT NULL DEFAULT 12 CHECK (fps_alvo BETWEEN 0 AND 12),
    largura             INTEGER NOT NULL DEFAULT 1280 CHECK (largura BETWEEN 320 AND 2560),
    altura              INTEGER NOT NULL DEFAULT 800 CHECK (altura BETWEEN 320 AND 1600),
    dpr_x100            INTEGER NOT NULL DEFAULT 100 CHECK (dpr_x100 BETWEEN 100 AND 200),
    assinantes_qtd      INTEGER NOT NULL DEFAULT 0 CHECK (assinantes_qtd >= 0),
    ajuda_id            TEXT REFERENCES navegador_ajudas(id) ON DELETE SET NULL,
    purga_liberada      INTEGER NOT NULL DEFAULT 0 CHECK (purga_liberada IN (0, 1)),
    iniciada_em         INTEGER NOT NULL,
    ultima_entrada_em   INTEGER,
    expira_em           INTEGER NOT NULL,
    encerrada_em        INTEGER,
    CHECK (expira_em > iniciada_em AND expira_em <= iniciada_em + 28800),
    CHECK ((estado = 'encerrada') = (encerrada_em IS NOT NULL)),
    CHECK (purga_liberada = 0 OR estado = 'encerrada')
);
CREATE INDEX IF NOT EXISTS idx_nav_sess_cdp_dono   ON navegador_sessoes_cdp(dono_pessoa, estado);
CREATE INDEX IF NOT EXISTS idx_nav_sess_cdp_perfil ON navegador_sessoes_cdp(perfil_id, estado);
CREATE INDEX IF NOT EXISTS idx_nav_sess_cdp_expira ON navegador_sessoes_cdp(expira_em) WHERE estado != 'encerrada';
CREATE INDEX IF NOT EXISTS idx_nav_sess_cdp_purga  ON navegador_sessoes_cdp(encerrada_em) WHERE estado = 'encerrada';

CREATE TRIGGER IF NOT EXISTS trg_nav_sess_cdp_dono_ins
BEFORE INSERT ON navegador_sessoes_cdp
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.dono_pessoa AND (escopo_acesso = 'so_apps' OR estado != 'ativa'))
  OR NOT EXISTS (SELECT 1 FROM navegador_perfis p WHERE p.id = NEW.perfil_id AND p.pessoa = NEW.dono_pessoa)
BEGIN
    SELECT RAISE(ABORT, 'navegador.somente_dono');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_sess_cdp_dono_upd
BEFORE UPDATE OF dono_pessoa, perfil_id ON navegador_sessoes_cdp
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.dono_pessoa AND (escopo_acesso = 'so_apps' OR estado != 'ativa'))
  OR NOT EXISTS (SELECT 1 FROM navegador_perfis p WHERE p.id = NEW.perfil_id AND p.pessoa = NEW.dono_pessoa)
BEGIN
    SELECT RAISE(ABORT, 'navegador.somente_dono');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_sess_cdp_terminal
BEFORE UPDATE OF estado ON navegador_sessoes_cdp
WHEN OLD.estado = 'encerrada' AND NEW.estado != 'encerrada'
BEGIN
    SELECT RAISE(ABORT, 'navegador.sessao_encerrada');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_sess_cdp_protege_terminal_del
BEFORE DELETE ON navegador_sessoes_cdp
WHEN OLD.estado = 'encerrada'
 AND OLD.purga_liberada = 0
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.dono_pessoa)
 AND EXISTS (SELECT 1 FROM navegador_perfis WHERE id = OLD.perfil_id)
BEGIN
    SELECT RAISE(ABORT, 'navegador.sessao_encerrada');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_sess_cdp_cont_ins
AFTER INSERT ON navegador_sessoes_cdp
WHEN NEW.estado IN ('ativa', 'pausada')
BEGIN
    INSERT INTO navegador_contadores (pessoa, ajudas_abertas, consentimentos_pendentes, sessoes_cdp_ativas, atualizado_em)
    VALUES (NEW.dono_pessoa, 0, 0, 1, NEW.iniciada_em)
    ON CONFLICT(pessoa) DO UPDATE SET
        sessoes_cdp_ativas = navegador_contadores.sessoes_cdp_ativas + 1,
        atualizado_em      = excluded.atualizado_em;
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_sess_cdp_cont_upd
AFTER UPDATE OF estado ON navegador_sessoes_cdp
WHEN (OLD.estado IN ('ativa', 'pausada')) != (NEW.estado IN ('ativa', 'pausada'))
BEGIN
    UPDATE navegador_contadores
       SET sessoes_cdp_ativas = MAX(0, sessoes_cdp_ativas + CASE WHEN NEW.estado IN ('ativa', 'pausada') THEN 1 ELSE -1 END),
           atualizado_em      = COALESCE(NEW.encerrada_em, NEW.iniciada_em)
     WHERE pessoa = NEW.dono_pessoa;
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_sess_cdp_cont_del
AFTER DELETE ON navegador_sessoes_cdp
WHEN OLD.estado IN ('ativa', 'pausada')
BEGIN
    UPDATE navegador_contadores
       SET sessoes_cdp_ativas = MAX(0, sessoes_cdp_ativas - 1),
           atualizado_em      = OLD.iniciada_em
     WHERE pessoa = OLD.dono_pessoa;
END;

-- 5. Configuração e estado vivo do Proxy SOCKS5 local WARP (singleton id = 1, bind estritamente loopback!)
CREATE TABLE IF NOT EXISTS proxy_warp_config (
    id                      INTEGER PRIMARY KEY CHECK (id = 1),
    habilitado              INTEGER NOT NULL DEFAULT 1 CHECK (habilitado IN (0, 1)),
    bind_host               TEXT NOT NULL DEFAULT '127.0.0.1'
                            CHECK (bind_host IN ('127.0.0.1', '::1')),
    bind_porta              INTEGER NOT NULL DEFAULT 40100 CHECK (bind_porta BETWEEN 1024 AND 65535),
    estado                  TEXT NOT NULL DEFAULT 'desligado'
                            CHECK (estado IN ('desligado', 'iniciando', 'saudavel', 'degradado', 'vazamento_ip', 'indisponivel')),
    url_sonda               TEXT NOT NULL DEFAULT 'https://cloudflare.com/cdn-cgi/trace'
                            CHECK (url_sonda LIKE 'https://%' AND instr(url_sonda, '@') = 0 AND length(url_sonda) <= 512),
    intervalo_sonda_s       INTEGER NOT NULL DEFAULT 180 CHECK (intervalo_sonda_s BETWEEN 60 AND 900),
    ultimo_ip_saida         TEXT NOT NULL DEFAULT '' CHECK (length(ultimo_ip_saida) <= 64),
    ip_direto_host          TEXT NOT NULL DEFAULT '' CHECK (length(ip_direto_host) <= 64),
    latencia_ms             INTEGER CHECK (latencia_ms IS NULL OR latencia_ms >= 0),
    falhas_seguidas         INTEGER NOT NULL DEFAULT 0 CHECK (falhas_seguidas >= 0),
    ultimo_reinicio_em      INTEGER,
    ultimo_recadastro_em    INTEGER,
    recadastro_origem       TEXT NOT NULL DEFAULT 'vigia_saude_warp'
                            CHECK (recadastro_origem IN ('vigia_saude_warp', 'nivel3_direto')),
    ultima_sonda_em         INTEGER,
    etag                    TEXT NOT NULL DEFAULT '',
    atualizado_em           INTEGER NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_proxy_warp_sem_vazamento_saudavel_ins
BEFORE INSERT ON proxy_warp_config
WHEN NEW.estado = 'saudavel'
 AND (NEW.ultimo_ip_saida = '' OR (NEW.ip_direto_host != '' AND NEW.ultimo_ip_saida = NEW.ip_direto_host))
BEGIN
    SELECT RAISE(ABORT, 'proxy.warp_vazamento_ip');
END;

CREATE TRIGGER IF NOT EXISTS trg_proxy_warp_sem_vazamento_saudavel_upd
BEFORE UPDATE OF estado, ultimo_ip_saida, ip_direto_host ON proxy_warp_config
WHEN NEW.estado = 'saudavel'
 AND (NEW.ultimo_ip_saida = '' OR (NEW.ip_direto_host != '' AND NEW.ultimo_ip_saida = NEW.ip_direto_host))
BEGIN
    SELECT RAISE(ABORT, 'proxy.warp_vazamento_ip');
END;

CREATE TRIGGER IF NOT EXISTS trg_proxy_warp_cooldown_recadastro
BEFORE UPDATE OF ultimo_recadastro_em ON proxy_warp_config
WHEN OLD.ultimo_recadastro_em IS NOT NULL
 AND NEW.recadastro_origem = 'vigia_saude_warp'
 AND (
     NEW.ultimo_recadastro_em IS NULL
     OR (NEW.ultimo_recadastro_em != OLD.ultimo_recadastro_em AND NEW.ultimo_recadastro_em < OLD.ultimo_recadastro_em + 21600)
 )
BEGIN
    SELECT RAISE(ABORT, 'proxy.warp_cooldown_recadastro');
END;

CREATE TRIGGER IF NOT EXISTS trg_proxy_warp_config_protege_singleton_del
BEFORE DELETE ON proxy_warp_config
WHEN OLD.id = 1
BEGIN
    SELECT RAISE(ABORT, 'proxy.warp_config_protegida');
END;

-- 6. Trilha de operações do Ajudante para WARP e binários de navegador (emenda C3-29/C3-31, sem FK RESTRICT!)
CREATE TABLE IF NOT EXISTS proxy_warp_ajudante_ops (
    id_operacao         TEXT PRIMARY KEY CHECK (length(id_operacao) BETWEEN 16 AND 128),
    acao                TEXT NOT NULL CHECK (acao IN (
                            'proxy_warp_iniciar',
                            'proxy_warp_parar',
                            'proxy_warp_reiniciar',
                            'proxy_warp_recadastrar',
                            'navegador_runtime_instalar',
                            'navegador_runtime_atualizar'
                        )),
    origem_autorizacao  TEXT NOT NULL CHECK (origem_autorizacao IN ('nivel3_direto', 'vigia_saude_warp')),
    solicitante_pessoa  TEXT REFERENCES auth_contas(pessoa) ON DELETE SET NULL,
    desafio_n3_id       TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    desafio_n3_hash     TEXT CHECK (desafio_n3_hash IS NULL OR length(desafio_n3_hash) = 64),
    estado              TEXT NOT NULL DEFAULT 'pendente'
                        CHECK (estado IN ('pendente', 'concluida', 'recusada', 'falhou')),
    resumo_sanitizado   TEXT NOT NULL DEFAULT '' CHECK (length(CAST(resumo_sanitizado AS BLOB)) <= 400),
    criado_em           INTEGER NOT NULL,
    concluido_em        INTEGER,
    CHECK (origem_autorizacao != 'vigia_saude_warp' OR acao IN ('proxy_warp_reiniciar', 'proxy_warp_recadastrar')),
    CHECK (origem_autorizacao != 'nivel3_direto' OR (solicitante_pessoa IS NOT NULL AND desafio_n3_hash IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_warp_aj_ops_criado ON proxy_warp_ajudante_ops(criado_em DESC);

-- 7. Regras de roteamento de saída por pessoa e domínio registrável (NAV-07, NAV-09)
CREATE TABLE IF NOT EXISTS navegador_rotas_saida (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    dominio_registravel TEXT NOT NULL
                        CHECK (
                            length(dominio_registravel) BETWEEN 4 AND 253
                            AND dominio_registravel = lower(dominio_registravel)
                            AND instr(dominio_registravel, '.') > 1
                            AND instr(dominio_registravel, '://') = 0
                            AND instr(dominio_registravel, '/') = 0
                            AND dominio_registravel NOT IN ('localhost', 'com.br', 'net.br', 'org.br', 'co.uk')
                            AND dominio_registravel NOT LIKE '%.localhost'
                            AND dominio_registravel NOT LIKE '%.local'
                            AND dominio_registravel NOT LIKE '%.internal'
                            AND dominio_registravel NOT LIKE '%.arpa'
                        ),
    preferencia         TEXT NOT NULL DEFAULT 'warp'
                        CHECK (preferencia IN ('pc_depois_warp', 'warp', 'pc', 'direto')),
    no_id               TEXT REFERENCES nos_usuarios_so(no_id) ON DELETE SET NULL,
    exigir_proxy        INTEGER NOT NULL DEFAULT 0 CHECK (exigir_proxy IN (0, 1)),
    incluir_subdominios INTEGER NOT NULL DEFAULT 1 CHECK (incluir_subdominios IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    UNIQUE (pessoa, dominio_registravel),
    CHECK (preferencia != 'pc' OR no_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_nav_rotas_pessoa ON navegador_rotas_saida(pessoa);

CREATE TRIGGER IF NOT EXISTS trg_nav_rotas_bloqueia_so_apps_ins
BEFORE INSERT ON navegador_rotas_saida
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_rotas_bloqueia_so_apps_upd
BEFORE UPDATE OF pessoa ON navegador_rotas_saida
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_rotas_exige_conta_ativa_ins
BEFORE INSERT ON navegador_rotas_saida
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'conta.inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_rotas_exige_conta_ativa_upd
BEFORE UPDATE OF pessoa ON navegador_rotas_saida
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'conta.inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_rotas_isolamento_a7_ins
BEFORE INSERT ON navegador_rotas_saida
WHEN NEW.no_id IS NOT NULL
 AND NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_rotas_isolamento_a7_upd
BEFORE UPDATE OF no_id, pessoa ON navegador_rotas_saida
WHEN NEW.no_id IS NOT NULL
 AND NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

-- 8. Preferências de proxy e Chrome no computador pareado (PC-08, PC-09, PC-12, A7)
CREATE TABLE IF NOT EXISTS no_proxy_preferencias (
    pessoa                      TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    no_id                       TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    modo_navegador              TEXT NOT NULL DEFAULT 'lista_sites'
                                CHECK (modo_navegador IN ('lista_sites', 'todos_sites')),
    permitir_sem_perguntar      INTEGER NOT NULL DEFAULT 0 CHECK (permitir_sem_perguntar IN (0, 1)),
    permitir_chrome_em_rotina   INTEGER NOT NULL DEFAULT 0 CHECK (permitir_chrome_em_rotina IN (0, 1)),
    proxy_habilitado_no_pc      INTEGER NOT NULL DEFAULT 1 CHECK (proxy_habilitado_no_pc IN (0, 1)),
    atualizado_em               INTEGER NOT NULL,
    PRIMARY KEY (pessoa, no_id)
);

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_pref_a7_ins
BEFORE INSERT ON no_proxy_preferencias
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_pref_a7_upd
BEFORE UPDATE OF no_id, pessoa ON no_proxy_preferencias
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

-- 9. Consentimentos granulares por (pessoa, no_id, dominio_registravel, recurso) (PC-08, A7)
CREATE TABLE IF NOT EXISTS no_proxy_consentimentos (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    no_id               TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    dominio_registravel TEXT NOT NULL
                        CHECK (
                            length(dominio_registravel) BETWEEN 4 AND 253
                            AND dominio_registravel = lower(dominio_registravel)
                            AND instr(dominio_registravel, '.') > 1
                            AND instr(dominio_registravel, '://') = 0
                            AND instr(dominio_registravel, '/') = 0
                            AND dominio_registravel NOT IN ('localhost', 'com.br', 'net.br', 'org.br', 'co.uk')
                            AND dominio_registravel NOT LIKE '%.localhost'
                            AND dominio_registravel NOT LIKE '%.local'
                            AND dominio_registravel NOT LIKE '%.internal'
                            AND dominio_registravel NOT LIKE '%.arpa'
                        ),
    recurso             TEXT NOT NULL CHECK (recurso IN ('proxy_pc', 'chrome_pc')),
    decisao             TEXT NOT NULL CHECK (decisao IN ('desta_vez', 'sempre', 'negar')),
    aprovado_por_ator   TEXT NOT NULL DEFAULT 'pessoa' CHECK (aprovado_por_ator = 'pessoa'),
    origem_decisao      TEXT NOT NULL CHECK (origem_decisao IN ('pessoa_tela', 'pessoa_por_ti')),
    conversa_id         INTEGER,
    expira_em           INTEGER,
    revogado_em         INTEGER,
    purga_liberada      INTEGER NOT NULL DEFAULT 0 CHECK (purga_liberada IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    CHECK (
        (decisao = 'desta_vez' AND conversa_id IS NOT NULL AND expira_em IS NOT NULL AND expira_em > criado_em AND expira_em <= criado_em + 43200)
        OR (decisao IN ('sempre', 'negar') AND expira_em IS NULL)
    ),
    CHECK (purga_liberada = 0 OR revogado_em IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_no_proxy_cons_ativo_perm
    ON no_proxy_consentimentos(pessoa, no_id, dominio_registravel, recurso)
    WHERE decisao IN ('sempre', 'negar') AND revogado_em IS NULL;
CREATE INDEX IF NOT EXISTS idx_no_proxy_cons_expira
    ON no_proxy_consentimentos(expira_em)
    WHERE expira_em IS NOT NULL AND revogado_em IS NULL;
CREATE INDEX IF NOT EXISTS idx_no_proxy_cons_purga
    ON no_proxy_consentimentos(revogado_em)
    WHERE revogado_em IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_cons_a7_ins
BEFORE INSERT ON no_proxy_consentimentos
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_cons_a7_upd
BEFORE UPDATE OF no_id, pessoa ON no_proxy_consentimentos
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_cons_revogacao_irreversivel
BEFORE UPDATE OF revogado_em ON no_proxy_consentimentos
WHEN OLD.revogado_em IS NOT NULL AND NEW.revogado_em IS NULL
BEGIN
    SELECT RAISE(ABORT, 'proxy.consentimento_revogado');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_cons_protege_revogado_del
BEFORE DELETE ON no_proxy_consentimentos
WHEN OLD.revogado_em IS NOT NULL
 AND OLD.purga_liberada = 0
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.pessoa)
 AND EXISTS (SELECT 1 FROM nos_usuarios_so WHERE no_id = OLD.no_id)
BEGIN
    SELECT RAISE(ABORT, 'proxy.consentimento_revogado');
END;

-- 10. Pedidos pendentes de aprovação de domínio inédito no PC (conversa e rotina pausada)
CREATE TABLE IF NOT EXISTS no_proxy_pedidos (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    no_id               TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    dominio_registravel TEXT NOT NULL
                        CHECK (
                            length(dominio_registravel) BETWEEN 4 AND 253
                            AND dominio_registravel = lower(dominio_registravel)
                            AND instr(dominio_registravel, '.') > 1
                            AND instr(dominio_registravel, '://') = 0
                            AND instr(dominio_registravel, '/') = 0
                        ),
    recurso             TEXT NOT NULL CHECK (recurso IN ('proxy_pc', 'chrome_pc')),
    origem              TEXT NOT NULL CHECK (origem IN ('conversa', 'rotina')),
    conversa_id         INTEGER,
    rotina_execucao_id  TEXT,
    motivo              TEXT NOT NULL DEFAULT '' CHECK (length(CAST(motivo AS BLOB)) <= 300),
    ref_push            TEXT NOT NULL UNIQUE CHECK (length(ref_push) >= 32),
    estado              TEXT NOT NULL DEFAULT 'pendente'
                        CHECK (estado IN ('pendente', 'aprovado_desta_vez', 'aprovado_sempre', 'negado', 'expirado')),
    consentimento_id    TEXT REFERENCES no_proxy_consentimentos(id) ON DELETE SET NULL,
    purga_liberada      INTEGER NOT NULL DEFAULT 0 CHECK (purga_liberada IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    decidido_em         INTEGER,
    expira_em           INTEGER NOT NULL,
    CHECK (expira_em > criado_em),
    CHECK ((estado != 'pendente') = (decidido_em IS NOT NULL)),
    CHECK (origem != 'rotina' OR estado != 'aprovado_desta_vez'),
    CHECK (purga_liberada = 0 OR estado != 'pendente')
);
CREATE INDEX IF NOT EXISTS idx_no_proxy_ped_pessoa_estado ON no_proxy_pedidos(pessoa, estado, criado_em DESC);
CREATE INDEX IF NOT EXISTS idx_no_proxy_ped_expira        ON no_proxy_pedidos(expira_em) WHERE estado = 'pendente';
CREATE INDEX IF NOT EXISTS idx_no_proxy_ped_purga         ON no_proxy_pedidos(decidido_em) WHERE estado != 'pendente';

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_ped_a7_ins
BEFORE INSERT ON no_proxy_pedidos
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_ped_a7_upd
BEFORE UPDATE OF no_id, pessoa, estado ON no_proxy_pedidos
WHEN NEW.estado IN ('pendente', 'aprovado_desta_vez', 'aprovado_sempre')
 AND NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_ped_terminal
BEFORE UPDATE OF estado ON no_proxy_pedidos
WHEN OLD.estado != 'pendente' AND NEW.estado != OLD.estado
BEGIN
    SELECT RAISE(ABORT, 'proxy.pedido_ja_decidido');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_ped_protege_terminal_del
BEFORE DELETE ON no_proxy_pedidos
WHEN OLD.estado != 'pendente'
 AND OLD.purga_liberada = 0
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.pessoa)
 AND EXISTS (SELECT 1 FROM nos_usuarios_so WHERE no_id = OLD.no_id)
BEGIN
    SELECT RAISE(ABORT, 'proxy.pedido_ja_decidido');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_ped_cont_ins
AFTER INSERT ON no_proxy_pedidos
WHEN NEW.estado = 'pendente'
BEGIN
    INSERT INTO navegador_contadores (pessoa, ajudas_abertas, consentimentos_pendentes, sessoes_cdp_ativas, atualizado_em)
    VALUES (NEW.pessoa, 0, 1, 0, NEW.criado_em)
    ON CONFLICT(pessoa) DO UPDATE SET
        consentimentos_pendentes = navegador_contadores.consentimentos_pendentes + 1,
        atualizado_em            = excluded.atualizado_em;
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_ped_cont_upd
AFTER UPDATE OF estado ON no_proxy_pedidos
WHEN (OLD.estado = 'pendente') != (NEW.estado = 'pendente')
BEGIN
    UPDATE navegador_contadores
       SET consentimentos_pendentes = MAX(0, consentimentos_pendentes + CASE WHEN NEW.estado = 'pendente' THEN 1 ELSE -1 END),
           atualizado_em            = COALESCE(NEW.decidido_em, NEW.criado_em)
     WHERE pessoa = NEW.pessoa;
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_ped_cont_del
AFTER DELETE ON no_proxy_pedidos
WHEN OLD.estado = 'pendente'
BEGIN
    UPDATE navegador_contadores
       SET consentimentos_pendentes = MAX(0, consentimentos_pendentes - 1),
           atualizado_em            = OLD.criado_em
     WHERE pessoa = OLD.pessoa;
END;

-- 11. Credenciais efêmeras SOCKS5 do PC pareado (TTL <= 12 h, apenas hash SHA-256, purga livre)
CREATE TABLE IF NOT EXISTS no_proxy_credenciais (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    no_id               TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    usuario_efemero     TEXT NOT NULL UNIQUE CHECK (length(usuario_efemero) BETWEEN 16 AND 64),
    segredo_hash        TEXT NOT NULL UNIQUE CHECK (length(segredo_hash) = 64),
    dominios_json       TEXT NOT NULL DEFAULT '[]',
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    revogado_em         INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 43200)
);
CREATE INDEX IF NOT EXISTS idx_no_proxy_cred_expira ON no_proxy_credenciais(expira_em);
CREATE INDEX IF NOT EXISTS idx_no_proxy_cred_pessoa_no_ativo
    ON no_proxy_credenciais(pessoa, no_id)
    WHERE revogado_em IS NULL;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_cred_a7_ins
BEFORE INSERT ON no_proxy_credenciais
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_cred_a7_upd
BEFORE UPDATE OF no_id, pessoa ON no_proxy_credenciais
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

-- 12. Extensão aditiva v0.3 sobre chrome_sessoes (046) + trava de revogação irreversível (409)
CREATE TABLE IF NOT EXISTS chrome_sessoes_ext_v3 (
    sessao_id               INTEGER PRIMARY KEY REFERENCES chrome_sessoes(id) ON DELETE CASCADE,
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    allowlist_transfer_json TEXT NOT NULL DEFAULT '[]',
    perguntar_dominio_novo  INTEGER NOT NULL DEFAULT 1 CHECK (perguntar_dominio_novo IN (0, 1)),
    tab_group_cor           TEXT NOT NULL DEFAULT 'purple' CHECK (tab_group_cor = 'purple'),
    revogada_em             INTEGER,
    motivo_revogacao        TEXT NOT NULL DEFAULT '' CHECK (length(CAST(motivo_revogacao AS BLOB)) <= 240),
    atualizado_em           INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chrome_ext_v3_pessoa ON chrome_sessoes_ext_v3(pessoa);

CREATE TRIGGER IF NOT EXISTS trg_chrome_ext_v3_bloqueia_so_apps_ins
BEFORE INSERT ON chrome_sessoes_ext_v3
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_chrome_ext_v3_bloqueia_so_apps_upd
BEFORE UPDATE OF pessoa ON chrome_sessoes_ext_v3
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_chrome_ext_v3_exige_conta_ativa_ins
BEFORE INSERT ON chrome_sessoes_ext_v3
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'conta.inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_chrome_ext_v3_exige_conta_ativa_upd
BEFORE UPDATE OF pessoa ON chrome_sessoes_ext_v3
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'conta.inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_chrome_ext_v3_dono_email_ins
BEFORE INSERT ON chrome_sessoes_ext_v3
WHEN NOT EXISTS (
    SELECT 1
      FROM auth_contas c
      JOIN chrome_sessoes s ON s.id = NEW.sessao_id
     WHERE c.pessoa = NEW.pessoa
       AND lower(c.email) = lower(s.email)
)
BEGIN
    SELECT RAISE(ABORT, 'extensao.sessao_outro_titular');
END;

CREATE TRIGGER IF NOT EXISTS trg_chrome_ext_v3_dono_email_upd
BEFORE UPDATE OF sessao_id, pessoa ON chrome_sessoes_ext_v3
WHEN NOT EXISTS (
    SELECT 1
      FROM auth_contas c
      JOIN chrome_sessoes s ON s.id = NEW.sessao_id
     WHERE c.pessoa = NEW.pessoa
       AND lower(c.email) = lower(s.email)
)
BEGIN
    SELECT RAISE(ABORT, 'extensao.sessao_outro_titular');
END;

CREATE TRIGGER IF NOT EXISTS trg_chrome_sessoes_revogacao_irreversivel
BEFORE UPDATE OF estado ON chrome_sessoes
WHEN OLD.estado = 'revogado' AND NEW.estado != 'revogado'
BEGIN
    SELECT RAISE(ABORT, 'extensao.sessao_revogada_irreversivel');
END;

CREATE TRIGGER IF NOT EXISTS trg_chrome_sessoes_revogada_protege_del
BEFORE DELETE ON chrome_sessoes
WHEN OLD.estado = 'revogado'
BEGIN
    SELECT RAISE(ABORT, 'extensao.sessao_revogada_irreversivel');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_rebaixar_so_apps_c7
BEFORE UPDATE OF escopo_acesso ON auth_contas
WHEN NEW.escopo_acesso = 'so_apps'
 AND (
     EXISTS (SELECT 1 FROM navegador_perfis WHERE pessoa = NEW.pessoa)
     OR EXISTS (SELECT 1 FROM navegador_sessoes_cdp WHERE dono_pessoa = NEW.pessoa AND estado != 'encerrada')
     OR EXISTS (SELECT 1 FROM navegador_ajudas WHERE pessoa = NEW.pessoa AND estado IN ('aberta', 'assumida'))
     OR EXISTS (SELECT 1 FROM navegador_rotas_saida WHERE pessoa = NEW.pessoa)
     OR EXISTS (SELECT 1 FROM no_proxy_preferencias WHERE pessoa = NEW.pessoa)
     OR EXISTS (SELECT 1 FROM no_proxy_consentimentos WHERE pessoa = NEW.pessoa AND revogado_em IS NULL)
     OR EXISTS (SELECT 1 FROM no_proxy_pedidos WHERE pessoa = NEW.pessoa AND estado = 'pendente')
     OR EXISTS (SELECT 1 FROM no_proxy_credenciais WHERE pessoa = NEW.pessoa AND revogado_em IS NULL)
     OR EXISTS (
         SELECT 1
           FROM chrome_sessoes_ext_v3 e
           JOIN chrome_sessoes s ON s.id = e.sessao_id
          WHERE e.pessoa = NEW.pessoa AND s.estado != 'revogado'
     )
     OR EXISTS (
         SELECT 1
           FROM chrome_sessoes s
          WHERE lower(s.email) = lower(NEW.email) AND s.estado != 'revogado'
     )
 )
BEGIN
    SELECT RAISE(ABORT, 'conta.so_apps_recursos_navegador_ativos');
END;
"#
    };
}

/// Pré-requisitos mínimos de `nucleo.db` para execução standalone (idênticos em interface às
/// migrações oficiais `046`..`050` de `crates/fundacao`, no-op via `IF NOT EXISTS` quando já
/// existem).
pub const DDL_C7_NUCLEO_PREREQ: &str = sql_c7_nucleo_prereq!();

/// DDL normativo próprio do Caderno 7 (`§6.1.B`) em `nucleo.db`: `12` tabelas, `21` índices
/// nomeados (`16` normativos + `4` índices parciais de purga + `1` parcial de credenciais ativas)
/// e `58` triggers normativos (sem pré-requisitos standalone).
pub const DDL_C7_NUCLEO_PROPRIO: &str = sql_c7_nucleo_proprio!();

/// DDL completo idempotente (`2×`) do Caderno 7 para `nucleo.db`: pré-requisitos mínimos
/// (`046`..`050` + `servico_auditoria_outbox` + `eventos_outbox`) + `12` tabelas próprias +
/// `21` índices + `58` triggers normativos.
pub const DDL_C7_NUCLEO: &str = concat!(sql_c7_nucleo_prereq!(), "\n", sql_c7_nucleo_proprio!());

/// DDL canônico idempotente (`2×`) do Caderno 7 v1.5 para `eventos.db` (`§6.2`):
/// pré-requisitos `registro` e `eventos_consumo_meta` + `3` tabelas próprias + `4` índices +
/// `2` triggers anti-segredo (`trg_registro_bloqueia_segredo_chrome_ins`/`_upd`) + `1` trigger de
/// projeção automática (`trg_registro_projeta_nav_aud_ext`), compatível 1:1 com `001..004`.
pub const DDL_C7_EVENTOS: &str = r#"
-- Pré-requisitos mínimos de eventos.db (idênticos a 001 + 003)
CREATE TABLE IF NOT EXISTS registro (
    id       INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    email    TEXT NOT NULL,
    via      TEXT NOT NULL,
    acao     TEXT NOT NULL,
    alvo     TEXT DEFAULT '' NOT NULL,
    detalhe  TEXT DEFAULT '' NOT NULL,
    em       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS registro_em ON registro (em);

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

-- =============================================================================
-- CADERNO-7 · Esquema SQLite Incremental em eventos.db (append-only, ZERO redb)
-- =============================================================================

-- 1. Auditoria append-only de operações de navegador CDP, proxy PC e extensão
CREATE TABLE IF NOT EXISTS navegador_auditoria_ext (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    pessoa          TEXT NOT NULL,
    subsistema      TEXT NOT NULL CHECK (subsistema IN (
                        'cdp_ao_vivo', 'obscura', 'proxy_warp', 'proxy_pc', 'chrome_pc', 'extensao_v3', 'nuvem'
                    )),
    acao            TEXT NOT NULL CHECK (length(acao) BETWEEN 1 AND 80),
    alvo_id         TEXT NOT NULL DEFAULT '' CHECK (length(alvo_id) <= 128),
    host_alvo       TEXT NOT NULL DEFAULT ''
                    CHECK (
                        length(host_alvo) <= 253
                        AND instr(host_alvo, '?') = 0
                        AND instr(host_alvo, '#') = 0
                        AND instr(host_alvo, '://') = 0
                    ),
    resultado       TEXT NOT NULL CHECK (resultado IN ('ok', 'negado', 'bloqueado_ssrf', 'erro')),
    detalhe         TEXT NOT NULL DEFAULT ''
                    CHECK (
                        length(CAST(detalhe AS BLOB)) <= 400
                        AND instr(lower(detalhe), 'orqchrome:') = 0
                        AND NOT (upper(detalhe) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*')
                        AND NOT (detalhe GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*')
                        AND instr(lower(detalhe), 'localstorage') = 0
                    ),
    em              INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nav_aud_pessoa_em ON navegador_auditoria_ext(pessoa, em DESC);
CREATE INDEX IF NOT EXISTS idx_nav_aud_sub_em    ON navegador_auditoria_ext(subsistema, em DESC);

-- 2. Histórico de sondas de saúde e verificação de IP do proxy WARP (retenção 14 dias)
CREATE TABLE IF NOT EXISTS proxy_sondas_hist (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    estado              TEXT NOT NULL CHECK (estado IN ('saudavel', 'degradado', 'vazamento_ip', 'indisponivel')),
    ip_saida            TEXT NOT NULL DEFAULT '' CHECK (length(ip_saida) <= 64),
    ip_direto_host      TEXT NOT NULL DEFAULT '' CHECK (length(ip_direto_host) <= 64),
    vazamento_detectado INTEGER NOT NULL DEFAULT 0 CHECK (vazamento_detectado IN (0, 1)),
    latencia_ms         INTEGER CHECK (latencia_ms IS NULL OR latencia_ms >= 0),
    acao_recuperacao    TEXT NOT NULL DEFAULT 'nenhuma'
                        CHECK (acao_recuperacao IN ('nenhuma', 'reiniciar', 'recadastrar', 'alarme')),
    erro_sanitizado     TEXT NOT NULL DEFAULT '' CHECK (length(CAST(erro_sanitizado AS BLOB)) <= 300),
    em                  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_proxy_sondas_em ON proxy_sondas_hist(em DESC);

-- 3. Trilha leve de execuções do motor headless Obscura
CREATE TABLE IF NOT EXISTS obscura_execucoes_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    pessoa          TEXT NOT NULL,
    sessao_id       TEXT NOT NULL DEFAULT '' CHECK (length(sessao_id) <= 128),
    host_alvo       TEXT NOT NULL DEFAULT ''
                    CHECK (length(host_alvo) <= 253 AND instr(host_alvo, '?') = 0 AND instr(host_alvo, '://') = 0),
    acao            TEXT NOT NULL CHECK (length(acao) BETWEEN 1 AND 64),
    duracao_ms      INTEGER NOT NULL DEFAULT 0 CHECK (duracao_ms >= 0),
    rss_pico_kib    INTEGER NOT NULL DEFAULT 0 CHECK (rss_pico_kib >= 0),
    bloqueado_ssrf  INTEGER NOT NULL DEFAULT 0 CHECK (bloqueado_ssrf IN (0, 1)),
    em              INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_obscura_log_pessoa_em ON obscura_execucoes_log(pessoa, em DESC);

-- 4. Guarda anti-vazamento em `registro` (001)
CREATE TRIGGER IF NOT EXISTS trg_registro_bloqueia_segredo_chrome_ins
BEFORE INSERT ON registro
WHEN instr(lower(NEW.detalhe), 'orqchrome:') > 0
  OR instr(lower(NEW.alvo), 'orqchrome:') > 0
  OR upper(NEW.detalhe) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*'
  OR upper(NEW.alvo) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*'
  OR NEW.detalhe GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*'
  OR NEW.alvo GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*'
BEGIN
    SELECT RAISE(ABORT, 'auditoria.segredo_chrome_proibido');
END;

CREATE TRIGGER IF NOT EXISTS trg_registro_bloqueia_segredo_chrome_upd
BEFORE UPDATE OF detalhe, alvo ON registro
WHEN instr(lower(NEW.detalhe), 'orqchrome:') > 0
  OR instr(lower(NEW.alvo), 'orqchrome:') > 0
  OR upper(NEW.detalhe) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*'
  OR upper(NEW.alvo) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*'
  OR NEW.detalhe GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*'
  OR NEW.alvo GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*'
BEGIN
    SELECT RAISE(ABORT, 'auditoria.segredo_chrome_proibido');
END;

-- 5. Projeção automática de `registro` (`via GLOB 'c7:*'`) para `navegador_auditoria_ext`:
-- garante projeção única independentemente de qual drenador (`servico`, `c11` ou `c7`)
-- copiou a linha de `servico_auditoria_outbox` para `eventos.db::registro`.
CREATE TRIGGER IF NOT EXISTS trg_registro_projeta_nav_aud_ext
AFTER INSERT ON registro
WHEN NEW.via GLOB 'c7:*'
 AND substr(NEW.via, 4) IN (
     'cdp_ao_vivo', 'obscura', 'proxy_warp', 'proxy_pc', 'chrome_pc', 'extensao_v3', 'nuvem'
 )
BEGIN
    INSERT INTO navegador_auditoria_ext
        (pessoa, subsistema, acao, alvo_id, host_alvo, resultado, detalhe, em)
    VALUES (
        NEW.email,
        substr(NEW.via, 4),
        CASE WHEN length(NEW.acao) = 0 THEN 'desconhecida' ELSE substr(NEW.acao, 1, 80) END,
        substr(COALESCE(NEW.alvo, ''), 1, 128),
        CASE
            WHEN json_valid(NEW.detalhe)
             AND json_type(NEW.detalhe, '$.h') = 'text'
             AND length(json_extract(NEW.detalhe, '$.h')) <= 253
             AND instr(json_extract(NEW.detalhe, '$.h'), '?') = 0
             AND instr(json_extract(NEW.detalhe, '$.h'), '#') = 0
             AND instr(json_extract(NEW.detalhe, '$.h'), '://') = 0
             AND instr(lower(json_extract(NEW.detalhe, '$.h')), 'localstorage') = 0
             AND instr(lower(json_extract(NEW.detalhe, '$.h')), 'orqchrome:') = 0
             AND NOT (upper(json_extract(NEW.detalhe, '$.h')) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*')
             AND NOT (json_extract(NEW.detalhe, '$.h') GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*')
            THEN json_extract(NEW.detalhe, '$.h')
            ELSE ''
        END,
        CASE
            WHEN json_valid(NEW.detalhe)
             AND json_extract(NEW.detalhe, '$.r') IN ('ok', 'negado', 'bloqueado_ssrf', 'erro')
            THEN json_extract(NEW.detalhe, '$.r')
            ELSE 'ok'
        END,
        CASE
            WHEN json_valid(NEW.detalhe) AND json_type(NEW.detalhe, '$.d') = 'text' THEN
                CASE
                    WHEN instr(lower(json_extract(NEW.detalhe, '$.d')), 'localstorage') > 0
                      OR instr(lower(json_extract(NEW.detalhe, '$.d')), 'orqchrome:') > 0
                      OR upper(json_extract(NEW.detalhe, '$.d')) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*'
                      OR json_extract(NEW.detalhe, '$.d') GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*'
                    THEN '[redigido]'
                    WHEN length(CAST(json_extract(NEW.detalhe, '$.d') AS BLOB)) <= 400 THEN json_extract(NEW.detalhe, '$.d')
                    ELSE substr(json_extract(NEW.detalhe, '$.d'), 1, 100)
                END
            ELSE
                CASE
                    WHEN instr(lower(NEW.detalhe), 'localstorage') > 0
                      OR instr(lower(NEW.detalhe), 'orqchrome:') > 0
                      OR upper(NEW.detalhe) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*'
                      OR NEW.detalhe GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*'
                      OR (
                          json_valid(NEW.detalhe)
                          AND EXISTS (
                              SELECT 1 FROM json_tree(NEW.detalhe) AS jt
                              WHERE (
                                  jt.type = 'text'
                                  AND (
                                      instr(lower(jt.value), 'localstorage') > 0
                                      OR instr(lower(jt.value), 'orqchrome:') > 0
                                      OR upper(jt.value) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*'
                                      OR jt.value GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*'
                                  )
                              )
                              OR (
                                  jt.key IS NOT NULL
                                  AND (
                                      instr(lower(jt.key), 'localstorage') > 0
                                      OR instr(lower(jt.key), 'orqchrome:') > 0
                                      OR upper(jt.key) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*'
                                      OR jt.key GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*'
                                  )
                              )
                          )
                      )
                    THEN '[redigido]'
                    WHEN length(CAST(NEW.detalhe AS BLOB)) <= 400 THEN NEW.detalhe
                    ELSE substr(NEW.detalhe, 1, 100)
                END
        END,
        CASE
            WHEN json_valid(NEW.detalhe) AND json_type(NEW.detalhe, '$.e') = 'integer'
            THEN CAST(json_extract(NEW.detalhe, '$.e') AS INTEGER)
            WHEN NEW.em >= 100000000000 THEN NEW.em / 1000
            ELSE NEW.em
        END
    );
END;
"#;

// ── Macros obrigatórias: `impl_from_row_sqlite!` e `tx_imediata!` ───────────────────────────

/// Implementa `sqlx::FromRow<'r, sqlx::sqlite::SqliteRow>` usando estritamente `sqlx::Row::try_get`
/// (zero `row.get(`).
macro_rules! impl_from_row_sqlite {
    (
        $tipo:ident {
            $( $campo:ident : $coluna:literal $( => $conv:expr )? ),+ $(,)?
        }
    ) => {
        impl<'r> sqlx::FromRow<'r, sqlx::sqlite::SqliteRow> for $tipo {
            fn from_row(row: &'r sqlx::sqlite::SqliteRow) -> Result<Self, sqlx::Error> {
                Ok(Self {
                    $(
                        $campo: impl_from_row_sqlite!(@campo row, $coluna $( => $conv )?),
                    )+
                })
            }
        }
    };
    (@campo $row:ident, $coluna:literal) => {
        sqlx::Row::try_get($row, $coluna)?
    };
    (@campo $row:ident, $coluna:literal => $conv:expr) => {{
        let bruto = sqlx::Row::try_get($row, $coluna)?;
        ($conv)(bruto).map_err(|msg: String| sqlx::Error::ColumnDecode {
            index: $coluna.to_owned(),
            source: Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)),
        })?
    }};
}

/// Guarda RAII síncrona contra vazamento de transação em `sqlx-sqlite 0.8.6` sob cancelamento/drop:
/// caso a futura seja descartada em qualquer ponto `.await` antes da conclusão limpa com
/// `!is_in_transaction`, `Drop` aciona `close_on_drop()` para descartar a conexão (com rollback
/// automático no fechamento SQLite) sem nunca devolvê-la em transação aberta ao pool.
struct GuardaTxImediata {
    conn: Option<sqlx::pool::PoolConnection<sqlx::Sqlite>>,
    limpa: bool,
}

impl GuardaTxImediata {
    const fn nova(conn: sqlx::pool::PoolConnection<sqlx::Sqlite>) -> Self {
        Self {
            conn: Some(conn),
            limpa: false,
        }
    }

    fn conn_mut(&mut self) -> Result<&mut sqlx::sqlite::SqliteConnection, ErroC7> {
        self.conn.as_deref_mut().ok_or_else(|| {
            ErroC7::nova(
                500,
                ERRO_INTERNO_C7,
                "Conexão SQLite ausente na guarda de transação.",
                true,
                Some("C7-26"),
            )
        })
    }

    fn marcar_limpa_se_fora_de_transacao(&mut self) {
        if let Some(conn) = self.conn.as_deref()
            && !sqlx::Connection::is_in_transaction(conn)
        {
            self.limpa = true;
        }
    }
}

impl Drop for GuardaTxImediata {
    fn drop(&mut self) {
        if let Some(mut conn) = self.conn.take()
            && (!self.limpa || sqlx::Connection::is_in_transaction(&*conn))
        {
            conn.close_on_drop();
        }
    }
}

/// Executa bloco assíncrono sob transação exclusiva `BEGIN IMMEDIATE`, `Send`-safe sob
/// `tokio::spawn`, com `COMMIT` em `Ok`, `ROLLBACK` limpo em `Err` e [`GuardaTxImediata`] RAII.
macro_rules! tx_imediata {
    ($pool:expr, |$conn:ident| $corpo:expr) => {{
        let __pool_conn = ($pool)
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("acquire_tx", e))?;
        let mut __guarda = GuardaTxImediata::nova(__pool_conn);
        let (__res_final, __tx_limpa): (Result<_, ErroC7>, bool) = {
            let mut __tx = sqlx::Connection::begin_with(__guarda.conn_mut()?, "BEGIN IMMEDIATE")
                .await
                .map_err(|e| mapear_erro_sqlite("begin_immediate", e))?;
            let __res: Result<_, ErroC7> = async {
                let $conn: &mut sqlx::sqlite::SqliteConnection = &mut *__tx;
                $corpo
            }
            .await;
            match __res {
                Ok(__valor) => match __tx.commit().await {
                    Ok(()) => (Ok(__valor), true),
                    Err(__e) => (Err(mapear_erro_sqlite("commit", __e)), false),
                },
                Err(__erro) => {
                    let __rb_ok = __tx.rollback().await.is_ok();
                    (Err(__erro), __rb_ok)
                }
            }
        };
        if __tx_limpa {
            __guarda.marcar_limpa_se_fora_de_transacao();
        }
        __res_final
    }};
}

// ── Tipos de autorização (`C7-04`, `C7-27`) e enums persistidos (`C7-26`) ──────────────────

/// Papel global da conta em `auth_contas` (`S-4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapelContaC7 {
    Administrador,
    Usuario,
}

/// Escopo de acesso global da conta (`W-98`, `C3-18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAcessoC7 {
    Completo,
    SoApps,
}

/// Escopo de aparelho (`CM-13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAparelhoC7 {
    Leitura,
    Operacao,
    Admin,
}

/// Tipo de ator na cadeia `C7-04` / `C7-27`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAtorC7 {
    Pessoa,
    Servico,
    Extensao,
}

/// Ator autenticado avaliado pela camada de persistência do Caderno 7 (`C7-04`, `C7-27`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AtorC7 {
    pub pessoa: String,
    pub email: String,
    pub papel: PapelContaC7,
    pub escopo_acesso: EscopoAcessoC7,
    pub tipo_ator: TipoAtorC7,
    pub escopo_aparelho: EscopoAparelhoC7,
    pub dois_passos_ok: bool,
}

/// Prova de Nível 3 já conferida e queimada por quem chama (`i2_comum::exigir_nivel3` do
/// `servico` devolve `ProvaUsada { desafio_id, acao_hash }`; a Z13 copia os dois campos para cá).
/// `acao_hash` é o hash do C3 sobre `{acao, alvo}` (`calcular_acao_hash_confirmacao`), que fica
/// gravado em `auth_desafios.acao_hash_sha256`; o C7 não recalcula hash próprio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvaNivel3C7 {
    pub desafio_id: String,
    pub acao_hash: String,
}

/// Estado operacional de um perfil em `navegador_perfis`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoPerfilNavegador {
    Desligado,
    Iniciando,
    Ligado,
    Encerrando,
    Erro,
}

impl EstadoPerfilNavegador {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Desligado => "desligado",
            Self::Iniciando => "iniciando",
            Self::Ligado => "ligado",
            Self::Encerrando => "encerrando",
            Self::Erro => "erro",
        }
    }
}

/// Origem de um pedido em `navegador_ajudas`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemAjudaNavegador {
    PerfilCdp,
    Funcionario,
    Site,
    Extensao,
    PcChrome,
    Nuvem,
}

impl OrigemAjudaNavegador {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PerfilCdp => "perfil_cdp",
            Self::Funcionario => "funcionario",
            Self::Site => "site",
            Self::Extensao => "extensao",
            Self::PcChrome => "pc_chrome",
            Self::Nuvem => "nuvem",
        }
    }
}

/// Estado de um pedido em `navegador_ajudas` (`aberta`, `assumida` são ativos; os demais terminais).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoAjudaNavegador {
    Aberta,
    Assumida,
    Devolvida,
    Recusada,
    Expirada,
}

impl EstadoAjudaNavegador {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aberta => "aberta",
            Self::Assumida => "assumida",
            Self::Devolvida => "devolvida",
            Self::Recusada => "recusada",
            Self::Expirada => "expirada",
        }
    }

    pub const fn eh_terminal(self) -> bool {
        matches!(self, Self::Devolvida | Self::Recusada | Self::Expirada)
    }
}

/// Ação humana de encerramento de ajuda (`POST .../ajudas/{id}/resolver`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolucaoAjuda {
    Devolver,
    Recusar,
}

/// Estado de uma sessão em `navegador_sessoes_cdp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoSessaoCdp {
    Ativa,
    Pausada,
    Encerrada,
}

impl EstadoSessaoCdp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ativa => "ativa",
            Self::Pausada => "pausada",
            Self::Encerrada => "encerrada",
        }
    }
}

/// Estado de uma operação em `proxy_warp_ajudante_ops`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoOperacaoAjudante {
    Pendente,
    Concluida,
    Recusada,
    Falhou,
}

impl EstadoOperacaoAjudante {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pendente => "pendente",
            Self::Concluida => "concluida",
            Self::Recusada => "recusada",
            Self::Falhou => "falhou",
        }
    }
}

/// Modo de navegador no PC em `no_proxy_preferencias`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoNavegadorPc {
    ListaSites,
    TodosSites,
}

impl ModoNavegadorPc {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ListaSites => "lista_sites",
            Self::TodosSites => "todos_sites",
        }
    }
}

/// Estado de um pedido em `no_proxy_pedidos`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoPedidoProxyPc {
    Pendente,
    AprovadoDestaVez,
    AprovadoSempre,
    Negado,
    Expirado,
}

impl EstadoPedidoProxyPc {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pendente => "pendente",
            Self::AprovadoDestaVez => "aprovado_desta_vez",
            Self::AprovadoSempre => "aprovado_sempre",
            Self::Negado => "negado",
            Self::Expirado => "expirado",
        }
    }
}

/// Estado operacional em `chrome_sessoes` (`046` + trava irreversível `C7-21.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoChromeSessao {
    Ativo,
    Pausado,
    Revogado,
}

impl EstadoChromeSessao {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ativo => "ativo",
            Self::Pausado => "pausado",
            Self::Revogado => "revogado",
        }
    }
}

/// Subsistema auditado em `eventos.db::navegador_auditoria_ext`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubsistemaAuditoriaC7 {
    CdpAoVivo,
    Obscura,
    ProxyWarp,
    ProxyPc,
    ChromePc,
    ExtensaoV3,
    Nuvem,
}

impl SubsistemaAuditoriaC7 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CdpAoVivo => "cdp_ao_vivo",
            Self::Obscura => "obscura",
            Self::ProxyWarp => "proxy_warp",
            Self::ProxyPc => "proxy_pc",
            Self::ChromePc => "chrome_pc",
            Self::ExtensaoV3 => "extensao_v3",
            Self::Nuvem => "nuvem",
        }
    }

    pub fn from_via_outbox(via: &str) -> Option<Self> {
        let sub = via.strip_prefix("c7:")?;
        match sub {
            "cdp_ao_vivo" => Some(Self::CdpAoVivo),
            "obscura" => Some(Self::Obscura),
            "proxy_warp" => Some(Self::ProxyWarp),
            "proxy_pc" => Some(Self::ProxyPc),
            "chrome_pc" => Some(Self::ChromePc),
            "extensao_v3" => Some(Self::ExtensaoV3),
            "nuvem" => Some(Self::Nuvem),
            _ => None,
        }
    }
}

/// Resultado gravado em `navegador_auditoria_ext`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultadoAuditoriaC7 {
    Ok,
    Negado,
    BloqueadoSsrf,
    Erro,
}

impl ResultadoAuditoriaC7 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Negado => "negado",
            Self::BloqueadoSsrf => "bloqueado_ssrf",
            Self::Erro => "erro",
        }
    }
}

/// Ação de recuperação gravada em `eventos.db::proxy_sondas_hist`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoRecuperacaoSondaHist {
    Nenhuma,
    Reiniciar,
    Recadastrar,
    Alarme,
}

impl AcaoRecuperacaoSondaHist {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nenhuma => "nenhuma",
            Self::Reiniciar => "reiniciar",
            Self::Recadastrar => "recadastrar",
            Self::Alarme => "alarme",
        }
    }

    pub const fn de_decisao_vigia(acao: AcaoRecuperacaoWarp) -> Self {
        match acao {
            AcaoRecuperacaoWarp::Nenhuma | AcaoRecuperacaoWarp::AguardarCooldown => Self::Nenhuma,
            AcaoRecuperacaoWarp::Reiniciar => Self::Reiniciar,
            AcaoRecuperacaoWarp::Recadastrar => Self::Recadastrar,
            AcaoRecuperacaoWarp::AlertarIndisponivel => Self::Alarme,
        }
    }
}

// ── Conversores de coluna SQLite (zero panic, erro tipado) ─────────────────────────────────

fn conv_bool(v: i64) -> Result<bool, String> {
    match v {
        0 => Ok(false),
        1 => Ok(true),
        outro => Err(format!("booleano SQLite inválido: {outro}")),
    }
}

fn conv_u8(v: i64) -> Result<u8, String> {
    u8::try_from(v).map_err(|_| format!("valor fora de u8: {v}"))
}

fn conv_u16(v: i64) -> Result<u16, String> {
    u16::try_from(v).map_err(|_| format!("valor fora de u16: {v}"))
}

fn conv_u32(v: i64) -> Result<u32, String> {
    u32::try_from(v).map_err(|_| format!("valor fora de u32: {v}"))
}

fn conv_opt_u32(v: Option<i64>) -> Result<Option<u32>, String> {
    v.map(conv_u32).transpose()
}

fn conv_u64(v: i64) -> Result<u64, String> {
    u64::try_from(v).map_err(|_| format!("valor negativo para u64: {v}"))
}

fn conv_vec_string_json(v: String) -> Result<Vec<String>, String> {
    serde_json::from_str::<Vec<String>>(&v).map_err(|e| format!("JSON array inválido: {e}"))
}

fn conv_tipo_perfil(s: String) -> Result<TipoPerfil, String> {
    match s.as_str() {
        "persistente_pessoa" => Ok(TipoPerfil::PersistentePessoa),
        "persistente_funcionario" => Ok(TipoPerfil::PersistenteFuncionario),
        "persistente_site" => Ok(TipoPerfil::PersistenteSite),
        "efemero" => Ok(TipoPerfil::Efemero),
        _ => Err(format!("tipo de perfil inválido: {s}")),
    }
}

fn conv_motor_navegador(s: String) -> Result<MotorNavegador, String> {
    match s.as_str() {
        "chrome" => Ok(MotorNavegador::Chrome),
        "cloak" => Ok(MotorNavegador::Cloak),
        _ => Err(format!("motor de navegador inválido: {s}")),
    }
}

fn conv_estado_perfil(s: String) -> Result<EstadoPerfilNavegador, String> {
    match s.as_str() {
        "desligado" => Ok(EstadoPerfilNavegador::Desligado),
        "iniciando" => Ok(EstadoPerfilNavegador::Iniciando),
        "ligado" => Ok(EstadoPerfilNavegador::Ligado),
        "encerrando" => Ok(EstadoPerfilNavegador::Encerrando),
        "erro" => Ok(EstadoPerfilNavegador::Erro),
        _ => Err(format!("estado de perfil inválido: {s}")),
    }
}

fn conv_origem_ajuda(s: String) -> Result<OrigemAjudaNavegador, String> {
    match s.as_str() {
        "perfil_cdp" => Ok(OrigemAjudaNavegador::PerfilCdp),
        "funcionario" => Ok(OrigemAjudaNavegador::Funcionario),
        "site" => Ok(OrigemAjudaNavegador::Site),
        "extensao" => Ok(OrigemAjudaNavegador::Extensao),
        "pc_chrome" => Ok(OrigemAjudaNavegador::PcChrome),
        "nuvem" => Ok(OrigemAjudaNavegador::Nuvem),
        _ => Err(format!("origem_tipo de ajuda inválido: {s}")),
    }
}

fn conv_estado_ajuda(s: String) -> Result<EstadoAjudaNavegador, String> {
    match s.as_str() {
        "aberta" => Ok(EstadoAjudaNavegador::Aberta),
        "assumida" => Ok(EstadoAjudaNavegador::Assumida),
        "devolvida" => Ok(EstadoAjudaNavegador::Devolvida),
        "recusada" => Ok(EstadoAjudaNavegador::Recusada),
        "expirada" => Ok(EstadoAjudaNavegador::Expirada),
        _ => Err(format!("estado de ajuda inválido: {s}")),
    }
}

fn conv_modo_controle(s: String) -> Result<ModoControle, String> {
    match s.as_str() {
        "observar" => Ok(ModoControle::Observar),
        "assumido" => Ok(ModoControle::Assumido),
        _ => Err(format!("modo_controle inválido: {s}")),
    }
}

const fn modo_controle_str(m: ModoControle) -> &'static str {
    match m {
        ModoControle::Observar => "observar",
        ModoControle::Assumido => "assumido",
    }
}

fn conv_superficie(s: String) -> Result<SuperficieSessao, String> {
    match s.as_str() {
        "desktop" => Ok(SuperficieSessao::Desktop),
        "mobile" => Ok(SuperficieSessao::Mobile),
        "web" => Ok(SuperficieSessao::Web),
        _ => Err(format!("superficie inválida: {s}")),
    }
}

const fn superficie_str(s: SuperficieSessao) -> &'static str {
    match s {
        SuperficieSessao::Desktop => "desktop",
        SuperficieSessao::Mobile => "mobile",
        SuperficieSessao::Web => "web",
    }
}

fn conv_estado_sessao_cdp(s: String) -> Result<EstadoSessaoCdp, String> {
    match s.as_str() {
        "ativa" => Ok(EstadoSessaoCdp::Ativa),
        "pausada" => Ok(EstadoSessaoCdp::Pausada),
        "encerrada" => Ok(EstadoSessaoCdp::Encerrada),
        _ => Err(format!("estado de sessão CDP inválido: {s}")),
    }
}

fn conv_estado_warp(s: String) -> Result<EstadoWarp, String> {
    match s.as_str() {
        "desligado" => Ok(EstadoWarp::Desligado),
        "iniciando" => Ok(EstadoWarp::Iniciando),
        "saudavel" => Ok(EstadoWarp::Saudavel),
        "degradado" => Ok(EstadoWarp::Degradado),
        "vazamento_ip" => Ok(EstadoWarp::VazamentoIp),
        "indisponivel" => Ok(EstadoWarp::Indisponivel),
        _ => Err(format!("estado WARP inválido: {s}")),
    }
}

const fn estado_warp_str(e: EstadoWarp) -> &'static str {
    match e {
        EstadoWarp::Desligado => "desligado",
        EstadoWarp::Iniciando => "iniciando",
        EstadoWarp::Saudavel => "saudavel",
        EstadoWarp::Degradado => "degradado",
        EstadoWarp::VazamentoIp => "vazamento_ip",
        EstadoWarp::Indisponivel => "indisponivel",
    }
}

fn conv_origem_autorizacao(s: String) -> Result<OrigemAutorizacao, String> {
    match s.as_str() {
        "nivel3_direto" => Ok(OrigemAutorizacao::Nivel3Direto),
        "vigia_saude_warp" => Ok(OrigemAutorizacao::VigiaSaudeWarp),
        _ => Err(format!("origem_autorizacao inválida: {s}")),
    }
}

const fn origem_autorizacao_str(o: OrigemAutorizacao) -> &'static str {
    match o {
        OrigemAutorizacao::Nivel3Direto => "nivel3_direto",
        OrigemAutorizacao::VigiaSaudeWarp => "vigia_saude_warp",
    }
}

fn conv_estado_op_ajudante(s: String) -> Result<EstadoOperacaoAjudante, String> {
    match s.as_str() {
        "pendente" => Ok(EstadoOperacaoAjudante::Pendente),
        "concluida" => Ok(EstadoOperacaoAjudante::Concluida),
        "recusada" => Ok(EstadoOperacaoAjudante::Recusada),
        "falhou" => Ok(EstadoOperacaoAjudante::Falhou),
        _ => Err(format!("estado de operação do ajudante inválido: {s}")),
    }
}

fn conv_preferencia_rota(s: String) -> Result<PreferenciaRotaSaida, String> {
    match s.as_str() {
        "pc_depois_warp" => Ok(PreferenciaRotaSaida::PcDepoisWarp),
        "warp" => Ok(PreferenciaRotaSaida::Warp),
        "pc" => Ok(PreferenciaRotaSaida::Pc),
        "direto" => Ok(PreferenciaRotaSaida::Direto),
        _ => Err(format!("preferencia de rota inválida: {s}")),
    }
}

const fn preferencia_rota_str(p: PreferenciaRotaSaida) -> &'static str {
    match p {
        PreferenciaRotaSaida::PcDepoisWarp => "pc_depois_warp",
        PreferenciaRotaSaida::Warp => "warp",
        PreferenciaRotaSaida::Pc => "pc",
        PreferenciaRotaSaida::Direto => "direto",
    }
}

fn conv_modo_nav_pc(s: String) -> Result<ModoNavegadorPc, String> {
    match s.as_str() {
        "lista_sites" => Ok(ModoNavegadorPc::ListaSites),
        "todos_sites" => Ok(ModoNavegadorPc::TodosSites),
        _ => Err(format!("modo_navegador inválido: {s}")),
    }
}

fn conv_recurso_pc(s: String) -> Result<RecursoPc, String> {
    match s.as_str() {
        "proxy_pc" => Ok(RecursoPc::ProxyPc),
        "chrome_pc" => Ok(RecursoPc::ChromePc),
        _ => Err(format!("recurso PC inválido: {s}")),
    }
}

const fn recurso_pc_str(r: RecursoPc) -> &'static str {
    match r {
        RecursoPc::ProxyPc => "proxy_pc",
        RecursoPc::ChromePc => "chrome_pc",
    }
}

fn conv_decisao_pc(s: String) -> Result<DecisaoConsentimentoPc, String> {
    match s.as_str() {
        "desta_vez" => Ok(DecisaoConsentimentoPc::DestaVez),
        "sempre" => Ok(DecisaoConsentimentoPc::Sempre),
        "negar" => Ok(DecisaoConsentimentoPc::Negar),
        _ => Err(format!("decisao PC inválida: {s}")),
    }
}

const fn decisao_pc_str(d: DecisaoConsentimentoPc) -> &'static str {
    match d {
        DecisaoConsentimentoPc::DestaVez => "desta_vez",
        DecisaoConsentimentoPc::Sempre => "sempre",
        DecisaoConsentimentoPc::Negar => "negar",
    }
}

fn conv_origem_decisao(s: String) -> Result<OrigemDecisaoHumana, String> {
    match s.as_str() {
        "pessoa_tela" => Ok(OrigemDecisaoHumana::PessoaTela),
        "pessoa_por_ti" => Ok(OrigemDecisaoHumana::PessoaPorTi),
        _ => Err(format!("origem_decisao inválida: {s}")),
    }
}

const fn origem_decisao_str(o: OrigemDecisaoHumana) -> &'static str {
    match o {
        OrigemDecisaoHumana::PessoaTela => "pessoa_tela",
        OrigemDecisaoHumana::PessoaPorTi => "pessoa_por_ti",
    }
}

fn conv_origem_pedido_pc(s: String) -> Result<OrigemSolicitacaoPc, String> {
    match s.as_str() {
        "conversa" => Ok(OrigemSolicitacaoPc::ConversaHumana),
        "rotina" => Ok(OrigemSolicitacaoPc::RotinaAutonoma),
        _ => Err(format!("origem de pedido PC inválida: {s}")),
    }
}

const fn origem_pedido_pc_str(o: OrigemSolicitacaoPc) -> &'static str {
    match o {
        OrigemSolicitacaoPc::ConversaHumana => "conversa",
        OrigemSolicitacaoPc::RotinaAutonoma => "rotina",
    }
}

fn conv_estado_pedido_pc(s: String) -> Result<EstadoPedidoProxyPc, String> {
    match s.as_str() {
        "pendente" => Ok(EstadoPedidoProxyPc::Pendente),
        "aprovado_desta_vez" => Ok(EstadoPedidoProxyPc::AprovadoDestaVez),
        "aprovado_sempre" => Ok(EstadoPedidoProxyPc::AprovadoSempre),
        "negado" => Ok(EstadoPedidoProxyPc::Negado),
        "expirado" => Ok(EstadoPedidoProxyPc::Expirado),
        _ => Err(format!("estado de pedido PC inválido: {s}")),
    }
}

fn conv_subsistema_aud(s: String) -> Result<SubsistemaAuditoriaC7, String> {
    match s.as_str() {
        "cdp_ao_vivo" => Ok(SubsistemaAuditoriaC7::CdpAoVivo),
        "obscura" => Ok(SubsistemaAuditoriaC7::Obscura),
        "proxy_warp" => Ok(SubsistemaAuditoriaC7::ProxyWarp),
        "proxy_pc" => Ok(SubsistemaAuditoriaC7::ProxyPc),
        "chrome_pc" => Ok(SubsistemaAuditoriaC7::ChromePc),
        "extensao_v3" => Ok(SubsistemaAuditoriaC7::ExtensaoV3),
        "nuvem" => Ok(SubsistemaAuditoriaC7::Nuvem),
        _ => Err(format!("subsistema de auditoria inválido: {s}")),
    }
}

fn conv_resultado_aud(s: String) -> Result<ResultadoAuditoriaC7, String> {
    match s.as_str() {
        "ok" => Ok(ResultadoAuditoriaC7::Ok),
        "negado" => Ok(ResultadoAuditoriaC7::Negado),
        "bloqueado_ssrf" => Ok(ResultadoAuditoriaC7::BloqueadoSsrf),
        "erro" => Ok(ResultadoAuditoriaC7::Erro),
        _ => Err(format!("resultado de auditoria inválido: {s}")),
    }
}

fn conv_acao_sonda_hist(s: String) -> Result<AcaoRecuperacaoSondaHist, String> {
    match s.as_str() {
        "nenhuma" => Ok(AcaoRecuperacaoSondaHist::Nenhuma),
        "reiniciar" => Ok(AcaoRecuperacaoSondaHist::Reiniciar),
        "recadastrar" => Ok(AcaoRecuperacaoSondaHist::Recadastrar),
        "alarme" => Ok(AcaoRecuperacaoSondaHist::Alarme),
        _ => Err(format!("acao_recuperacao de sonda inválida: {s}")),
    }
}

// ── Guarda anti-segredo Chrome/ORQ- Crockford Base32 (`C7-23.3`) e utilitários ─────────────

const fn eh_crockford_b32_maiusculo(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9' | b'A'..=b'H' | b'J'..=b'K' | b'M'..=b'N' | b'P'..=b'T' | b'V'..=b'Z'
    )
}

/// Detecta padrões proibidos em `eventos.db` (`C7-23.3` / `C7-26.2`):
/// - `orqchrome:` (case-insensitive);
/// - `corppane-chrome:` (case-insensitive);
/// - `CPC-<>=32 base64url>` (segredo de 256 bits do pareamento Chrome);
/// - `localstorage` (case-insensitive);
/// - `CHR-[0-9A-Z]{4}-[0-9A-Z]{4}` (case-insensitive);
/// - `ORQ-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}` (Crockford Base32 sensível a caixa,
///   preservando 100% dos nomes operacionais legítimos em minúsculas `orq-*`).
pub fn contem_segredo_chrome_proibido(texto: &str) -> bool {
    let lower = texto.to_ascii_lowercase();
    if lower.contains("orqchrome:")
        || lower.contains("corppane-chrome:")
        || lower.contains("localstorage")
    {
        return true;
    }

    let bytes = texto.as_bytes();
    for (i, w) in bytes.windows(36).enumerate() {
        if w[..4].eq_ignore_ascii_case(b"CPC-")
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && w[4..]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_'))
        {
            return true;
        }
    }

    let upper_bytes = texto.to_ascii_uppercase();
    for w in upper_bytes.as_bytes().windows(13) {
        if &w[0..4] == b"CHR-"
            && w[8] == b'-'
            && w[4..8].iter().all(u8::is_ascii_alphanumeric)
            && w[9..13].iter().all(u8::is_ascii_alphanumeric)
        {
            return true;
        }
    }

    for w in texto.as_bytes().windows(13) {
        if &w[0..4] == b"ORQ-"
            && w[8] == b'-'
            && w[4..8].iter().copied().all(eh_crockford_b32_maiusculo)
            && w[9..13].iter().copied().all(eh_crockford_b32_maiusculo)
        {
            return true;
        }
    }

    false
}

/// Rejeita textos que contenham segredo Chrome/pareamento proibido (`400 auditoria.segredo_chrome_proibido`).
pub fn validar_sem_segredo_chrome(texto: &str, campo: &str) -> Result<(), ErroC7> {
    if contem_segredo_chrome_proibido(texto) {
        return Err(ErroC7::entrada_invalida(
            ERRO_AUDITORIA_SEGREDO_CHROME,
            format!(
                "Campo {campo} contém padrão de segredo Chrome/pareamento proibido em auditoria."
            ),
        )
        .com_regra("C7-23.3"));
    }
    Ok(())
}

/// Redige padrões de segredo Chrome/pareamento (`orqchrome:`, `CHR-XXXX-XXXX`, `ORQ-XXXX-XXXX`
/// Crockford Base32 e opcionalmente `localStorage`) em ponto fixo para evitar pílulas de veneno
/// durante o dreno de `servico_auditoria_outbox` (`C7-23.3`).
fn sanitizar_segredos_chrome_em_texto(texto: &str, incluir_localstorage: bool) -> String {
    fn passo(entrada: &str, incluir_localstorage: bool) -> String {
        let bytes = entrada.as_bytes();
        let mut out = String::with_capacity(entrada.len());
        let mut i = 0usize;
        while i < bytes.len() {
            let resto = &bytes[i..];
            if resto.len() >= 10 && resto[..10].eq_ignore_ascii_case(b"orqchrome:") {
                out.push_str("[redigido]");
                i += 10;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'"' | b'\'' | b',' | b'}' | b']' | b')')
                {
                    i += 1;
                }
                continue;
            }
            if resto.len() >= 16 && resto[..16].eq_ignore_ascii_case(b"corppane-chrome:") {
                out.push_str("[redigido]");
                i += 16;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'"' | b'\'' | b',' | b'}' | b']' | b')')
                {
                    i += 1;
                }
                continue;
            }
            if resto.len() >= 36
                && resto[..4].eq_ignore_ascii_case(b"CPC-")
                && resto[4..36]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_'))
            {
                out.push_str("[redigido]");
                i += 4;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_'))
                {
                    i += 1;
                }
                continue;
            }
            if incluir_localstorage
                && resto.len() >= 12
                && resto[..12].eq_ignore_ascii_case(b"localstorage")
            {
                out.push_str("[redigido]");
                i += 12;
                continue;
            }
            if resto.len() >= 13
                && resto[..4].eq_ignore_ascii_case(b"CHR-")
                && resto[8] == b'-'
                && resto[4..8].iter().all(u8::is_ascii_alphanumeric)
                && resto[9..13].iter().all(u8::is_ascii_alphanumeric)
            {
                out.push_str("[redigido]");
                i += 13;
                continue;
            }
            if resto.len() >= 13
                && &resto[..4] == b"ORQ-"
                && resto[8] == b'-'
                && resto[4..8].iter().copied().all(eh_crockford_b32_maiusculo)
                && resto[9..13].iter().copied().all(eh_crockford_b32_maiusculo)
            {
                out.push_str("[redigido]");
                i += 13;
                continue;
            }
            if let Some(ch) = entrada[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        out
    }

    let mut atual = texto.to_owned();
    for _ in 0..4 {
        let prox = passo(&atual, incluir_localstorage);
        if prox == atual {
            break;
        }
        atual = prox;
    }
    if incluir_localstorage && contem_segredo_chrome_proibido(&atual) {
        return "[redigido]".to_owned();
    }
    atual
}

/// Redige recursivamente padrões de segredo Chrome/pareamento dentro de todos os textos de um
/// envelope JSON para garantir que eventos `CM-2.4` emitidos em revogações/cascatas jamais
/// abortem a transação por colisão de texto escolhido pela pessoa (ex.: slug `notebook-chr-casa-2024`).
fn sanitizar_valor_json_segredos(val: &Value) -> Value {
    match val {
        Value::String(s) => {
            if contem_segredo_chrome_proibido(s) {
                Value::String(sanitizar_segredos_chrome_em_texto(s, true))
            } else {
                Value::String(s.clone())
            }
        }
        Value::Array(itens) => {
            Value::Array(itens.iter().map(sanitizar_valor_json_segredos).collect())
        }
        Value::Object(mapa) => {
            let mut novo = serde_json::Map::with_capacity(mapa.len());
            for (k, v) in mapa {
                novo.insert(k.clone(), sanitizar_valor_json_segredos(v));
            }
            Value::Object(novo)
        }
        outro => outro.clone(),
    }
}

#[derive(Serialize)]
struct CanonAcaoConfigWarp<'a> {
    acao: &'static str,
    habilitado: bool,
    bind_host: &'a str,
    bind_porta: u16,
    url_sonda: &'a str,
    intervalo_sonda_s: u32,
}

/// Calcula o hash SHA-256 hex canônico (64 chars) vinculado a `ACAO_N3_WARP_ATUALIZAR_CONFIG`
/// e aos parâmetros exatos de [`ConfigWarp`] (`C7-15` / padrão `C6-09.3`).
pub fn hash_acao_n3_config_warp(cfg: &ConfigWarp) -> String {
    let canon = CanonAcaoConfigWarp {
        acao: ACAO_N3_WARP_ATUALIZAR_CONFIG,
        habilitado: cfg.habilitado,
        bind_host: cfg.bind_host.trim(),
        bind_porta: cfg.bind_porta,
        url_sonda: cfg.url_sonda.trim(),
        intervalo_sonda_s: cfg.intervalo_sonda_s,
    };
    let json = serde_json::to_string(&canon).unwrap_or_default();
    sha256_hex_bytes(json.as_bytes())
}

#[derive(Serialize)]
struct CanonAcaoAjudanteC7<'a> {
    acao: &'static str,
    verbo: &'static str,
    operacao: &'a OperacaoAjudanteC7,
}

/// Calcula o hash SHA-256 hex canônico (64 chars) vinculado a `ACAO_N3_WARP_AJUDANTE_OP`
/// e aos parâmetros exatos de [`OperacaoAjudanteC7`] (`C7-13.2` / padrão `C6-09.3`).
pub fn hash_acao_n3_operacao_ajudante(op: &OperacaoAjudanteC7) -> String {
    let canon = CanonAcaoAjudanteC7 {
        acao: ACAO_N3_WARP_AJUDANTE_OP,
        verbo: op.verbo_canonico(),
        operacao: op,
    };
    let json = serde_json::to_string(&canon).unwrap_or_default();
    sha256_hex_bytes(json.as_bytes())
}

/// Formata timestamp Unix em segundos para ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`) sem dependências
/// externas (algoritmo civil-from-days de Howard Hinnant).
fn formatar_iso8601_utc(unix_s: i64) -> String {
    let dias = unix_s.div_euclid(86_400);
    let seg_dia = unix_s.rem_euclid(86_400);
    let hora = seg_dia / 3_600;
    let min = (seg_dia % 3_600) / 60;
    let seg = seg_dia % 60;

    let z = dias.saturating_add(719_468);
    let era = if z >= 0 { z } else { z.saturating_sub(146_096) } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut ano = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dia = doy - (153 * mp + 2) / 5 + 1;
    let mes = if mp < 10 { mp + 3 } else { mp - 9 };
    if mes <= 2 {
        ano += 1;
    }
    format!("{ano:04}-{mes:02}-{dia:02}T{hora:02}:{min:02}:{seg:02}Z")
}

fn truncar_utf8_bytes(texto: &str, max_bytes: usize) -> String {
    let limpo: String = texto
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if limpo.len() <= max_bytes {
        return limpo;
    }
    let mut fim = max_bytes;
    while fim > 0 && !limpo.is_char_boundary(fim) {
        fim -= 1;
    }
    limpo[..fim].to_owned()
}

fn sanitizar_host_auditoria(raw: &str) -> Result<String, ErroC7> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.contains("://") {
        let aud = auditoria_url_sem_vazamento(trimmed)?;
        if aud.host.len() > 253 {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "host_alvo excede 253 bytes.",
            )
            .com_regra("C7-08.3"));
        }
        return Ok(redigir_host_auditoria(aud.host));
    }
    if trimmed.len() > 253
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('/')
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(ErroC7::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "host_alvo deve conter apenas host sanitizado (sem esquema, caminho, query ou fragmento).",
        )
        .com_regra("C7-08.3"));
    }
    Ok(redigir_host_auditoria(trimmed.to_ascii_lowercase()))
}

/// Host é texto do mundo (`chr-ab12-cd34.exemplo.com.br` é um host válido): quando ele cai no
/// padrão de segredo de pareamento (`C7-23.3`), redige em vez de rejeitar, para a auditoria
/// nunca abortar a mutação que a acompanha. O resto do host fica, para a trilha continuar útil.
fn redigir_host_auditoria(host: String) -> String {
    if contem_segredo_chrome_proibido(&host) {
        sanitizar_segredos_chrome_em_texto(&host, true)
    } else {
        host
    }
}

fn sha256_hex_bytes(dados: &[u8]) -> String {
    let digest = Sha256::digest(dados);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_csprng(num_bytes: usize) -> Result<String, ErroC7> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::fill(&mut buf).map_err(|e| {
        ErroC7::nova(
            500,
            ERRO_INTERNO_C7,
            format!("Falha ao gerar entropia CSPRNG: {e}"),
            true,
            Some("C7-18.2"),
        )
    })?;
    let mut out = String::with_capacity(num_bytes * 2);
    for b in buf {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn calcular_etag_warp(
    habilitado: bool,
    bind_host: &str,
    bind_porta: u16,
    estado: EstadoWarp,
    url_sonda: &str,
    intervalo_sonda_s: u32,
    ultimo_ip_saida: &str,
    ip_direto_host: &str,
    falhas_seguidas: u32,
    ultimo_reinicio_em: Option<i64>,
    ultimo_recadastro_em: Option<i64>,
    ultima_sonda_em: Option<i64>,
    atualizado_em: i64,
) -> String {
    let canon = format!(
        "{habilitado}|{bind_host}|{bind_porta}|{}|{url_sonda}|{intervalo_sonda_s}|{ultimo_ip_saida}|{ip_direto_host}|{falhas_seguidas}|{ultimo_reinicio_em:?}|{ultimo_recadastro_em:?}|{ultima_sonda_em:?}|{atualizado_em}",
        estado_warp_str(estado)
    );
    sha256_hex_bytes(canon.as_bytes())
}

/// Traduz erros SQLite (incluindo todos os `58 + 2` triggers `RAISE(ABORT, ...)` e índices
/// únicos / restrições `CHECK`) para o envelope tipado [`ErroC7`] (`S-44`).
fn mapear_erro_sqlite(contexto: &str, err: sqlx::Error) -> ErroC7 {
    if let sqlx::Error::Database(db_err) = &err {
        let msg = db_err.message();
        let mapeado = [
            ("acesso.somente_apps", 403, ERRO_SOMENTE_APPS),
            ("conta.inativa", 403, ERRO_CONTA_INATIVA),
            ("no.isolamento_usuario_so", 403, ERRO_NO_ISOLAMENTO_A7),
            ("navegador.somente_dono", 403, ERRO_NAVEGADOR_SOMENTE_DONO),
            ("navegador.ajuda_ja_encerrada", 409, ERRO_AJUDA_JA_ENCERRADA),
            ("navegador.sessao_encerrada", 409, ERRO_SESSAO_CDP_ENCERRADA),
            ("proxy.warp_vazamento_ip", 409, ERRO_WARP_VAZAMENTO_IP),
            (
                "proxy.warp_cooldown_recadastro",
                429,
                ERRO_PROXY_COOLDOWN_RECADASTRO,
            ),
            (
                "proxy.warp_config_protegida",
                409,
                ERRO_WARP_CONFIG_PROTEGIDA,
            ),
            (
                "proxy.consentimento_revogado",
                409,
                ERRO_CONSENTIMENTO_REVOGADO,
            ),
            ("proxy.pedido_ja_decidido", 409, ERRO_PEDIDO_JA_DECIDIDO),
            (
                "extensao.sessao_outro_titular",
                403,
                ERRO_EXTENSAO_OUTRO_TITULAR,
            ),
            (
                "extensao.sessao_revogada_irreversivel",
                409,
                ERRO_EXTENSAO_REVOGADA_IRREVERSIVEL,
            ),
            (
                "extensao.sessao_revogada",
                409,
                ERRO_EXTENSAO_SESSAO_REVOGADA,
            ),
            (
                "conta.so_apps_recursos_navegador_ativos",
                409,
                ERRO_CONTA_RECURSOS_NAVEGADOR_ATIVOS,
            ),
            (
                "auditoria.segredo_chrome_proibido",
                400,
                ERRO_AUDITORIA_SEGREDO_CHROME,
            ),
        ];
        for (padrao, status, codigo) in mapeado {
            if msg.contains(padrao) {
                let pode_repetir = status == 429;
                return ErroC7::nova(status, codigo, msg.to_owned(), pode_repetir, Some("C7-26"));
            }
        }
        if msg.contains("UNIQUE constraint failed") || msg.contains("FOREIGN KEY constraint failed")
        {
            return ErroC7::conflito(ERRO_CONFLITO, format!("{contexto}: {msg}"))
                .com_regra("C7-26");
        }
        if msg.contains("CHECK constraint failed") {
            if msg.contains("bind_host") {
                return ErroC7::entrada_invalida(
                    ERRO_PROXY_BIND_NAO_LOOPBACK,
                    format!("{contexto}: {msg}"),
                )
                .com_regra("C7-13.1");
            }
            return ErroC7::entrada_invalida(ERRO_ENTRADA_INVALIDA, format!("{contexto}: {msg}"))
                .com_regra("C7-26");
        }
    }
    ErroC7::nova(
        500,
        ERRO_INTERNO_C7,
        format!("Erro SQLite em {contexto}: {err}"),
        true,
        Some("C7-26"),
    )
}

// ── Abertura de pool, aplicação idempotente 2× e integridade (`C7-02`, `C7-26`) ────────────

/// Abre um `SqlitePool` configurado segundo `C7-02.1` + blindagem `sqlx-sqlite 0.8.6`:
/// `WAL`, `busy_timeout = 15s`, `foreign_keys = ON`, `recursive_triggers = ON` e `.after_release`
/// descartando qualquer conexão ainda em transação.
pub async fn abrir_pool_sqlite_c7(caminho: &Path, max_conexoes: u32) -> Result<SqlitePool, ErroC7> {
    let opcoes = SqliteConnectOptions::new()
        .filename(caminho)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(15))
        .foreign_keys(true)
        .pragma("recursive_triggers", "ON");
    SqlitePoolOptions::new()
        .max_connections(max_conexoes.max(1))
        .after_release(|c, _| Box::pin(async move { Ok(!sqlx::Connection::is_in_transaction(c)) }))
        .connect_with(opcoes)
        .await
        .map_err(|e| mapear_erro_sqlite("abrir_pool_sqlite_c7", e))
}

/// Verifica em `sqlite_master` os `7` pré-requisitos de `C7-26.2` antes de aplicar o esquema
/// próprio em modo integrado sobre `046..050`.
pub async fn verificar_prerequisitos_c7_nucleo(pool: &SqlitePool) -> Result<(), ErroC7> {
    let mut faltando = Vec::new();
    for tabela in PREREQUISITOS_C7_NUCLEO {
        let existe: Option<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1")
                .bind(*tabela)
                .fetch_optional(pool)
                .await
                .map_err(|e| mapear_erro_sqlite("verificar_prerequisitos_c7_nucleo", e))?;
        if existe.is_none() {
            faltando.push(*tabela);
        }
    }
    if !faltando.is_empty() {
        return Err(ErroC7::conflito(
            ERRO_CONFLITO,
            format!(
                "Pré-requisitos ausentes em nucleo.db para migração C7: {}",
                faltando.join(", ")
            ),
        )
        .com_regra("C7-26.2"));
    }
    Ok(())
}

/// Recusa o DDL embutido em banco oficial (`PRAGMA user_version != 0` ou tabela sentinela do
/// caminho oficial presente, ver `nucleo_fundacao::esquema::motivo_banco_oficial`): o esquema oficial vem só
/// das migrações versionadas da fundação (`nucleo_fundacao::esquema`). O DDL embutido serve
/// apenas ao caminho de teste isolado (banco vazio).
async fn recusar_ddl_embutido_em_banco_oficial(
    pool: &SqlitePool,
    contexto: &str,
) -> Result<(), ErroC7> {
    let motivo = nucleo_fundacao::esquema::motivo_banco_oficial(pool)
        .await
        .map_err(|e| {
            ErroC7::conflito("esquema.versao_ilegivel", e.to_string()).com_regra("C7-26")
        })?;
    if let Some(motivo) = motivo {
        return Err(ErroC7::conflito(
            "esquema.oficial_sem_ddl_embutido",
            format!(
                "{contexto}: banco do esquema oficial ({motivo}); DDL embutido só vale para teste isolado."
            ),
        )
        .com_regra("C7-26"));
    }
    Ok(())
}

/// Aplica [`DDL_C7_NUCLEO`] de forma atômica (`BEGIN IMMEDIATE`) e idempotente (`2×`) em
/// `nucleo.db` isolado (só teste); em banco oficial (`user_version > 0`) recusa com
/// `esquema.oficial_sem_ddl_embutido`, porque o esquema vem da migração consolidada.
pub async fn aplicar_esquema_c7_nucleo(pool: &SqlitePool) -> Result<(), ErroC7> {
    recusar_ddl_embutido_em_banco_oficial(pool, "aplicar_esquema_c7_nucleo").await?;
    tx_imediata!(pool, |conn| {
        sqlx::raw_sql(DDL_C7_NUCLEO)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("aplicar_esquema_c7_nucleo", e))?;
        Ok(())
    })
}

/// Confere um `nucleo.db` oficial para o C7: os `7` pré-requisitos em `sqlite_master` (`C7-26.2`)
/// e a versão do esquema oficial (`VERSAO_ESQUEMA_NUCLEO`), que já traz o DDL próprio do C7 pela
/// migração consolidada dos cadernos. Não roda DDL: banco fora da versão falha fechado.
pub async fn aplicar_esquema_c7_nucleo_integrado(pool: &SqlitePool) -> Result<(), ErroC7> {
    verificar_prerequisitos_c7_nucleo(pool).await?;
    nucleo_fundacao::esquema::conferir_esquema_oficial(pool, None)
        .await
        .map_err(|e| {
            ErroC7::conflito("esquema.versao_inesperada", e.to_string()).com_regra("C7-26")
        })?;
    Ok(())
}

/// Aplica [`DDL_C7_EVENTOS`] de forma atômica (`BEGIN IMMEDIATE`) e idempotente (`2×`) em
/// `eventos.db` isolado (só teste); em banco oficial (`user_version > 0`) recusa com
/// `esquema.oficial_sem_ddl_embutido`, porque o esquema vem da migração consolidada.
pub async fn aplicar_esquema_c7_eventos(pool: &SqlitePool) -> Result<(), ErroC7> {
    recusar_ddl_embutido_em_banco_oficial(pool, "aplicar_esquema_c7_eventos").await?;
    tx_imediata!(pool, |conn| {
        sqlx::raw_sql(DDL_C7_EVENTOS)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("aplicar_esquema_c7_eventos", e))?;
        Ok(())
    })
}

/// Confere `PRAGMA integrity_check == "ok"` e `PRAGMA foreign_key_check` vazio (`TC7-17`).
pub async fn verificar_integridade_sqlite_c7(pool: &SqlitePool) -> Result<(), ErroC7> {
    let linha = sqlx::query("PRAGMA integrity_check")
        .fetch_one(pool)
        .await
        .map_err(|e| mapear_erro_sqlite("integrity_check", e))?;
    let estado: String =
        sqlx::Row::try_get(&linha, 0).map_err(|e| mapear_erro_sqlite("integrity_check.col0", e))?;
    if estado != "ok" {
        return Err(ErroC7::nova(
            500,
            ERRO_INTERNO_C7,
            format!("PRAGMA integrity_check retornou '{estado}'."),
            false,
            Some("C7-26"),
        ));
    }

    let fk_violacoes = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(pool)
        .await
        .map_err(|e| mapear_erro_sqlite("foreign_key_check", e))?;
    if !fk_violacoes.is_empty() {
        return Err(ErroC7::nova(
            500,
            ERRO_INTERNO_C7,
            format!(
                "PRAGMA foreign_key_check retornou {} violação(ões).",
                fk_violacoes.len()
            ),
            false,
            Some("C7-26"),
        ));
    }
    Ok(())
}

// ── Registros tipados (`impl_from_row_sqlite!`, 100% `snake_case`) ──────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaPerfilNavegador {
    pub id: String,
    pub pessoa: String,
    pub area_id: Option<String>,
    pub tipo: TipoPerfil,
    pub motor: MotorNavegador,
    pub nome: String,
    pub funcionario_id: Option<i64>,
    pub site_id: Option<i64>,
    pub no_id: Option<String>,
    pub dir_rel: String,
    pub estado: EstadoPerfilNavegador,
    pub max_abas: u8,
    pub ocioso_min: u32,
    pub abas_abertas_qtd: u8,
    pub abas_salvas: Vec<String>,
    pub semente_fp_sha256: String,
    pub ultimo_uso_em: Option<i64>,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

impl_from_row_sqlite!(LinhaPerfilNavegador {
    id: "id",
    pessoa: "pessoa",
    area_id: "area_id",
    tipo: "tipo" => conv_tipo_perfil,
    motor: "motor" => conv_motor_navegador,
    nome: "nome",
    funcionario_id: "funcionario_id",
    site_id: "site_id",
    no_id: "no_id",
    dir_rel: "dir_rel",
    estado: "estado" => conv_estado_perfil,
    max_abas: "max_abas" => conv_u8,
    ocioso_min: "ocioso_min" => conv_u32,
    abas_abertas_qtd: "abas_abertas_qtd" => conv_u8,
    abas_salvas: "abas_salvas_json" => conv_vec_string_json,
    semente_fp_sha256: "semente_fp_sha256",
    ultimo_uso_em: "ultimo_uso_em",
    criado_em: "criado_em",
    atualizado_em: "atualizado_em",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaContadoresNavegador {
    pub pessoa: String,
    pub ajudas_abertas: u64,
    pub consentimentos_pendentes: u64,
    pub sessoes_cdp_ativas: u64,
    pub atualizado_em: i64,
}

impl_from_row_sqlite!(LinhaContadoresNavegador {
    pessoa: "pessoa",
    ajudas_abertas: "ajudas_abertas" => conv_u64,
    consentimentos_pendentes: "consentimentos_pendentes" => conv_u64,
    sessoes_cdp_ativas: "sessoes_cdp_ativas" => conv_u64,
    atualizado_em: "atualizado_em",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaAjudaNavegador {
    pub id: String,
    pub pessoa: String,
    pub origem_tipo: OrigemAjudaNavegador,
    pub perfil_id: Option<String>,
    pub chrome_sessao_id: Option<i64>,
    pub no_id: Option<String>,
    pub conversa_id: Option<i64>,
    pub motivo: String,
    pub host_alvo: String,
    pub ref_push: String,
    pub estado: EstadoAjudaNavegador,
    pub recado_pessoa: String,
    pub sinais_texto: Vec<String>,
    pub purga_liberada: bool,
    pub criado_em: i64,
    pub resolvido_em: Option<i64>,
    pub expira_em: i64,
}

impl_from_row_sqlite!(LinhaAjudaNavegador {
    id: "id",
    pessoa: "pessoa",
    origem_tipo: "origem_tipo" => conv_origem_ajuda,
    perfil_id: "perfil_id",
    chrome_sessao_id: "chrome_sessao_id",
    no_id: "no_id",
    conversa_id: "conversa_id",
    motivo: "motivo",
    host_alvo: "host_alvo",
    ref_push: "ref_push",
    estado: "estado" => conv_estado_ajuda,
    recado_pessoa: "recado_pessoa",
    sinais_texto: "sinais_texto_json" => conv_vec_string_json,
    purga_liberada: "purga_liberada" => conv_bool,
    criado_em: "criado_em",
    resolvido_em: "resolvido_em",
    expira_em: "expira_em",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaSessaoCdp {
    pub id: String,
    pub perfil_id: String,
    pub dono_pessoa: String,
    pub area_id: Option<String>,
    pub modo_controle: ModoControle,
    pub superficie: SuperficieSessao,
    pub estado: EstadoSessaoCdp,
    pub fps_alvo: u8,
    pub largura: u32,
    pub altura: u32,
    pub dpr_x100: u16,
    pub assinantes_qtd: u32,
    pub ajuda_id: Option<String>,
    pub purga_liberada: bool,
    pub iniciada_em: i64,
    pub ultima_entrada_em: Option<i64>,
    pub expira_em: i64,
    pub encerrada_em: Option<i64>,
}

impl_from_row_sqlite!(LinhaSessaoCdp {
    id: "id",
    perfil_id: "perfil_id",
    dono_pessoa: "dono_pessoa",
    area_id: "area_id",
    modo_controle: "modo_controle" => conv_modo_controle,
    superficie: "superficie" => conv_superficie,
    estado: "estado" => conv_estado_sessao_cdp,
    fps_alvo: "fps_alvo" => conv_u8,
    largura: "largura" => conv_u32,
    altura: "altura" => conv_u32,
    dpr_x100: "dpr_x100" => conv_u16,
    assinantes_qtd: "assinantes_qtd" => conv_u32,
    ajuda_id: "ajuda_id",
    purga_liberada: "purga_liberada" => conv_bool,
    iniciada_em: "iniciada_em",
    ultima_entrada_em: "ultima_entrada_em",
    expira_em: "expira_em",
    encerrada_em: "encerrada_em",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaProxyWarpConfig {
    pub id: i64,
    pub habilitado: bool,
    pub bind_host: String,
    pub bind_porta: u16,
    pub estado: EstadoWarp,
    pub url_sonda: String,
    pub intervalo_sonda_s: u32,
    pub ultimo_ip_saida: String,
    pub ip_direto_host: String,
    pub latencia_ms: Option<u32>,
    pub falhas_seguidas: u32,
    pub ultimo_reinicio_em: Option<i64>,
    pub ultimo_recadastro_em: Option<i64>,
    pub recadastro_origem: OrigemAutorizacao,
    pub ultima_sonda_em: Option<i64>,
    pub etag: String,
    pub atualizado_em: i64,
}

impl_from_row_sqlite!(LinhaProxyWarpConfig {
    id: "id",
    habilitado: "habilitado" => conv_bool,
    bind_host: "bind_host",
    bind_porta: "bind_porta" => conv_u16,
    estado: "estado" => conv_estado_warp,
    url_sonda: "url_sonda",
    intervalo_sonda_s: "intervalo_sonda_s" => conv_u32,
    ultimo_ip_saida: "ultimo_ip_saida",
    ip_direto_host: "ip_direto_host",
    latencia_ms: "latencia_ms" => conv_opt_u32,
    falhas_seguidas: "falhas_seguidas" => conv_u32,
    ultimo_reinicio_em: "ultimo_reinicio_em",
    ultimo_recadastro_em: "ultimo_recadastro_em",
    recadastro_origem: "recadastro_origem" => conv_origem_autorizacao,
    ultima_sonda_em: "ultima_sonda_em",
    etag: "etag",
    atualizado_em: "atualizado_em",
});

/// Visão sanitizada de `GET /api/v1/conexoes/proxy/warp/estado` para membros não administradores
/// (oculta IPs completos e detalhes administrativos conforme `C7-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResumoEstadoWarpMembro {
    pub habilitado: bool,
    pub estado: EstadoWarp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latencia_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultima_sonda_em: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaOperacaoAjudanteWarp {
    pub id_operacao: String,
    pub acao: String,
    pub origem_autorizacao: OrigemAutorizacao,
    pub solicitante_pessoa: Option<String>,
    pub desafio_n3_id: Option<String>,
    pub desafio_n3_hash: Option<String>,
    pub estado: EstadoOperacaoAjudante,
    pub resumo_sanitizado: String,
    pub criado_em: i64,
    pub concluido_em: Option<i64>,
}

impl_from_row_sqlite!(LinhaOperacaoAjudanteWarp {
    id_operacao: "id_operacao",
    acao: "acao",
    origem_autorizacao: "origem_autorizacao" => conv_origem_autorizacao,
    solicitante_pessoa: "solicitante_pessoa",
    desafio_n3_id: "desafio_n3_id",
    desafio_n3_hash: "desafio_n3_hash",
    estado: "estado" => conv_estado_op_ajudante,
    resumo_sanitizado: "resumo_sanitizado",
    criado_em: "criado_em",
    concluido_em: "concluido_em",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaRotaSaida {
    pub id: i64,
    pub pessoa: String,
    pub dominio_registravel: String,
    pub preferencia: PreferenciaRotaSaida,
    pub no_id: Option<String>,
    pub exigir_proxy: bool,
    pub incluir_subdominios: bool,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

impl_from_row_sqlite!(LinhaRotaSaida {
    id: "id",
    pessoa: "pessoa",
    dominio_registravel: "dominio_registravel",
    preferencia: "preferencia" => conv_preferencia_rota,
    no_id: "no_id",
    exigir_proxy: "exigir_proxy" => conv_bool,
    incluir_subdominios: "incluir_subdominios" => conv_bool,
    criado_em: "criado_em",
    atualizado_em: "atualizado_em",
});

impl LinhaRotaSaida {
    pub fn para_dominio(&self) -> RotaSaidaPessoa {
        RotaSaidaPessoa {
            dominio_registravel: self.dominio_registravel.clone(),
            preferencia: self.preferencia,
            no_id: self.no_id.clone(),
            exigir_proxy: self.exigir_proxy,
            incluir_subdominios: self.incluir_subdominios,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaPreferenciasProxyPc {
    pub pessoa: String,
    pub no_id: String,
    pub modo_navegador: ModoNavegadorPc,
    pub permitir_sem_perguntar: bool,
    pub permitir_chrome_em_rotina: bool,
    pub proxy_habilitado_no_pc: bool,
    pub atualizado_em: i64,
}

impl_from_row_sqlite!(LinhaPreferenciasProxyPc {
    pessoa: "pessoa",
    no_id: "no_id",
    modo_navegador: "modo_navegador" => conv_modo_nav_pc,
    permitir_sem_perguntar: "permitir_sem_perguntar" => conv_bool,
    permitir_chrome_em_rotina: "permitir_chrome_em_rotina" => conv_bool,
    proxy_habilitado_no_pc: "proxy_habilitado_no_pc" => conv_bool,
    atualizado_em: "atualizado_em",
});

impl LinhaPreferenciasProxyPc {
    pub const fn para_dominio(&self) -> PreferenciasProxyPc {
        PreferenciasProxyPc {
            permitir_sem_perguntar: self.permitir_sem_perguntar,
            permitir_chrome_em_rotina: self.permitir_chrome_em_rotina,
            proxy_habilitado_no_pc: self.proxy_habilitado_no_pc,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaConsentimentoProxyPc {
    pub id: String,
    pub pessoa: String,
    pub no_id: String,
    pub dominio_registravel: String,
    pub recurso: RecursoPc,
    pub decisao: DecisaoConsentimentoPc,
    pub aprovado_por_ator: String,
    pub origem_decisao: OrigemDecisaoHumana,
    pub conversa_id: Option<i64>,
    pub expira_em: Option<i64>,
    pub revogado_em: Option<i64>,
    pub purga_liberada: bool,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

impl_from_row_sqlite!(LinhaConsentimentoProxyPc {
    id: "id",
    pessoa: "pessoa",
    no_id: "no_id",
    dominio_registravel: "dominio_registravel",
    recurso: "recurso" => conv_recurso_pc,
    decisao: "decisao" => conv_decisao_pc,
    aprovado_por_ator: "aprovado_por_ator",
    origem_decisao: "origem_decisao" => conv_origem_decisao,
    conversa_id: "conversa_id",
    expira_em: "expira_em",
    revogado_em: "revogado_em",
    purga_liberada: "purga_liberada" => conv_bool,
    criado_em: "criado_em",
    atualizado_em: "atualizado_em",
});

impl LinhaConsentimentoProxyPc {
    pub fn para_dominio(&self) -> RegistroConsentimentoPc {
        RegistroConsentimentoPc {
            dominio_registravel: self.dominio_registravel.clone(),
            recurso: self.recurso,
            decisao: self.decisao,
            conversa_id: self.conversa_id,
            criado_em: self.criado_em,
            expira_em: self.expira_em,
            revogado_em: self.revogado_em,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaPedidoProxyPc {
    pub id: String,
    pub pessoa: String,
    pub no_id: String,
    pub dominio_registravel: String,
    pub recurso: RecursoPc,
    pub origem: OrigemSolicitacaoPc,
    pub conversa_id: Option<i64>,
    pub rotina_execucao_id: Option<String>,
    pub motivo: String,
    pub ref_push: String,
    pub estado: EstadoPedidoProxyPc,
    pub consentimento_id: Option<String>,
    pub purga_liberada: bool,
    pub criado_em: i64,
    pub decidido_em: Option<i64>,
    pub expira_em: i64,
}

impl_from_row_sqlite!(LinhaPedidoProxyPc {
    id: "id",
    pessoa: "pessoa",
    no_id: "no_id",
    dominio_registravel: "dominio_registravel",
    recurso: "recurso" => conv_recurso_pc,
    origem: "origem" => conv_origem_pedido_pc,
    conversa_id: "conversa_id",
    rotina_execucao_id: "rotina_execucao_id",
    motivo: "motivo",
    ref_push: "ref_push",
    estado: "estado" => conv_estado_pedido_pc,
    consentimento_id: "consentimento_id",
    purga_liberada: "purga_liberada" => conv_bool,
    criado_em: "criado_em",
    decidido_em: "decidido_em",
    expira_em: "expira_em",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaCredencialProxyPc {
    pub id: String,
    pub pessoa: String,
    pub no_id: String,
    pub usuario_efemero: String,
    pub segredo_hash: String,
    pub dominios: Vec<String>,
    pub criado_em: i64,
    pub expira_em: i64,
    pub revogado_em: Option<i64>,
}

impl_from_row_sqlite!(LinhaCredencialProxyPc {
    id: "id",
    pessoa: "pessoa",
    no_id: "no_id",
    usuario_efemero: "usuario_efemero",
    segredo_hash: "segredo_hash",
    dominios: "dominios_json" => conv_vec_string_json,
    criado_em: "criado_em",
    expira_em: "expira_em",
    revogado_em: "revogado_em",
});

/// Credencial SOCKS5 efêmera emitida (`C7-18.2`, `C7-29.5`): o segredo cru permanece em
/// [`Zeroizing`] e `Debug` nunca o imprime (`[REDACTED]`).
pub struct CredencialProxyEmitida {
    pub registro: LinhaCredencialProxyPc,
    segredo: Zeroizing<String>,
}

impl CredencialProxyEmitida {
    pub fn segredo_sensivel(&self) -> &str {
        self.segredo.as_str()
    }
}

impl fmt::Debug for CredencialProxyEmitida {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredencialProxyEmitida")
            .field("registro", &self.registro)
            .field("segredo", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaChromeSessaoExtV3 {
    pub sessao_id: i64,
    pub pessoa: String,
    pub allowlist_transfer: Vec<String>,
    pub perguntar_dominio_novo: bool,
    pub tab_group_cor: String,
    pub revogada_em: Option<i64>,
    pub motivo_revogacao: String,
    pub atualizado_em: i64,
}

impl_from_row_sqlite!(LinhaChromeSessaoExtV3 {
    sessao_id: "sessao_id",
    pessoa: "pessoa",
    allowlist_transfer: "allowlist_transfer_json" => conv_vec_string_json,
    perguntar_dominio_novo: "perguntar_dominio_novo" => conv_bool,
    tab_group_cor: "tab_group_cor",
    revogada_em: "revogada_em",
    motivo_revogacao: "motivo_revogacao",
    atualizado_em: "atualizado_em",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaAuditoriaNavegador {
    pub id: i64,
    pub pessoa: String,
    pub subsistema: SubsistemaAuditoriaC7,
    pub acao: String,
    pub alvo_id: String,
    pub host_alvo: String,
    pub resultado: ResultadoAuditoriaC7,
    pub detalhe: String,
    pub em: i64,
}

impl_from_row_sqlite!(LinhaAuditoriaNavegador {
    id: "id",
    pessoa: "pessoa",
    subsistema: "subsistema" => conv_subsistema_aud,
    acao: "acao",
    alvo_id: "alvo_id",
    host_alvo: "host_alvo",
    resultado: "resultado" => conv_resultado_aud,
    detalhe: "detalhe",
    em: "em",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaSondaWarpHist {
    pub id: i64,
    pub estado: EstadoWarp,
    pub ip_saida: String,
    pub ip_direto_host: String,
    pub vazamento_detectado: bool,
    pub latencia_ms: Option<u32>,
    pub acao_recuperacao: AcaoRecuperacaoSondaHist,
    pub erro_sanitizado: String,
    pub em: i64,
}

impl_from_row_sqlite!(LinhaSondaWarpHist {
    id: "id",
    estado: "estado" => conv_estado_warp,
    ip_saida: "ip_saida",
    ip_direto_host: "ip_direto_host",
    vazamento_detectado: "vazamento_detectado" => conv_bool,
    latencia_ms: "latencia_ms" => conv_opt_u32,
    acao_recuperacao: "acao_recuperacao" => conv_acao_sonda_hist,
    erro_sanitizado: "erro_sanitizado",
    em: "em",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaObscuraExecucaoLog {
    pub id: i64,
    pub pessoa: String,
    pub sessao_id: String,
    pub host_alvo: String,
    pub acao: String,
    pub duracao_ms: u64,
    pub rss_pico_kib: u64,
    pub bloqueado_ssrf: bool,
    pub em: i64,
}

impl_from_row_sqlite!(LinhaObscuraExecucaoLog {
    id: "id",
    pessoa: "pessoa",
    sessao_id: "sessao_id",
    host_alvo: "host_alvo",
    acao: "acao",
    duracao_ms: "duracao_ms" => conv_u64,
    rss_pico_kib: "rss_pico_kib" => conv_u64,
    bloqueado_ssrf: "bloqueado_ssrf" => conv_bool,
    em: "em",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaRegistroAuditoria {
    pub id: i64,
    pub email: String,
    pub via: String,
    pub acao: String,
    pub alvo: String,
    pub detalhe: String,
    pub em: i64,
}

impl_from_row_sqlite!(LinhaRegistroAuditoria {
    id: "id",
    email: "email",
    via: "via",
    acao: "acao",
    alvo: "alvo",
    detalhe: "detalhe",
    em: "em",
});

// ── DTOs de entrada/saída do `RepositorioC7` ───────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaCriarPerfil {
    pub id: String,
    pub area_id: Option<String>,
    pub tipo: TipoPerfil,
    pub motor: MotorNavegador,
    pub nome: String,
    pub funcionario_id: Option<i64>,
    pub site_id: Option<i64>,
    pub no_id: Option<String>,
    pub dir_rel: String,
    pub max_abas: Option<usize>,
    pub ocioso_min: Option<u32>,
    pub semente_fp_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaCriarAjuda {
    pub id: String,
    pub pessoa: String,
    pub origem_tipo: OrigemAjudaNavegador,
    pub perfil_id: Option<String>,
    pub chrome_sessao_id: Option<i64>,
    pub no_id: Option<String>,
    pub conversa_id: Option<i64>,
    pub motivo: String,
    pub host_alvo: String,
    pub sinais_texto: Vec<String>,
    pub ttl_s: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaAbrirSessaoCdp {
    pub id: String,
    pub perfil_id: String,
    pub area_id: Option<String>,
    pub modo_controle: ModoControle,
    pub superficie: SuperficieSessao,
    pub largura: u32,
    pub altura: u32,
    pub dpr_x100: u16,
    pub ajuda_id: Option<String>,
    pub duracao_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaAtualizarConfigWarp {
    pub etag_base: Option<String>,
    pub desafio_n3_id: String,
    pub config: ConfigWarp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoSondaPersistida {
    pub config: LinhaProxyWarpConfig,
    pub sonda: ResultadoSondaWarp,
    pub decisao_vigia: DecisaoVigiaWarp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaOperacaoAjudanteC7 {
    pub id_operacao: String,
    pub operacao: OperacaoAjudanteC7,
    pub origem_autorizacao: OrigemAutorizacao,
    pub desafio_n3_id: Option<String>,
    pub desafio_n3_hash: Option<String>,
    pub resumo_sanitizado: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaRotaSaida {
    pub dominio: String,
    pub preferencia: PreferenciaRotaSaida,
    pub no_id: Option<String>,
    pub exigir_proxy: bool,
    pub incluir_subdominios: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaPreferenciasProxyPc {
    pub modo_navegador: ModoNavegadorPc,
    pub permitir_sem_perguntar: bool,
    pub permitir_chrome_em_rotina: bool,
    pub proxy_habilitado_no_pc: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaCriarConsentimentoPc {
    pub id: String,
    pub no_id: String,
    pub dominio: String,
    pub recurso: RecursoPc,
    pub decisao: DecisaoConsentimentoPc,
    pub origem_decisao: OrigemDecisaoHumana,
    pub conversa_id: Option<i64>,
    pub ttl_desta_vez_s: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaAvaliarProxyPc {
    pub pedido_id: String,
    pub no_id: String,
    pub alvo: String,
    pub origem: OrigemSolicitacaoPc,
    pub recurso: RecursoPc,
    pub conversa_id: Option<i64>,
    pub rotina_execucao_id: Option<String>,
    pub motivo: String,
    pub ref_push: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoAvaliacaoPersistidaPc {
    pub avaliacao: ResultadoConsentimentoPc,
    pub pedido_criado: Option<LinhaPedidoProxyPc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaDecidirPedidoPc {
    pub pedido_id: String,
    pub consentimento_id: String,
    pub decisao: DecisaoConsentimentoPc,
    pub origem_decisao: OrigemDecisaoHumana,
    pub ttl_desta_vez_s: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoDecisaoPedidoPc {
    pub pedido: LinhaPedidoProxyPc,
    pub consentimento: LinhaConsentimentoProxyPc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaEmitirCredencialPc {
    pub id: String,
    pub no_id: String,
    pub dominios_solicitados: Vec<String>,
    pub origem: OrigemSolicitacaoPc,
    pub conversa_id: Option<i64>,
    pub ttl_s: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaChromeExtV3 {
    pub sessao_id: i64,
    pub allowlist_transfer: Vec<String>,
    pub perguntar_dominio_novo: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoRevogacaoChrome {
    pub sessao_id: i64,
    pub slug_arquivado: String,
    pub comandos_cancelados: u64,
    pub revogada_em: i64,
}

/// Modo de cascata de encerramento de recursos C7 (`C7-05.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoCascata {
    /// Logout, revogação de aparelho, troca de senha, reset de 2FA ou saída de área (`PS-C1`):
    /// encerra apenas sessões CDP, perfis efêmeros e credenciais SOCKS5 efêmeras, preservando
    /// perfis persistentes, sessões da extensão Chrome e consentimentos permanentes.
    Leve,
    /// Suspensão de conta: além do modo `Leve`, revoga irreversivelmente `chrome_sessoes`,
    /// cancela ajudas/pedidos pendentes e revoga consentimentos ativos.
    Suspensao,
    /// Rebaixamento `completo -> so_apps`: além de `Suspensao`, remove todos os perfis,
    /// rotas de saída e preferências de proxy, liberando `trg_auth_contas_rebaixar_so_apps_c7`.
    SoApps,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResumoLimpezaContaC7 {
    pub sessoes_cdp_encerradas: u64,
    pub perfis_removidos: u64,
    pub ajudas_canceladas: u64,
    pub pedidos_proxy_cancelados: u64,
    pub consentimentos_revogados: u64,
    pub credenciais_revogadas: u64,
    pub rotas_removidas: u64,
    pub preferencias_removidas: u64,
    pub chrome_sessoes_revogadas: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaAuditoriaNavegador {
    pub pessoa: String,
    pub subsistema: SubsistemaAuditoriaC7,
    pub acao: String,
    pub alvo_id: String,
    pub host_alvo: String,
    pub resultado: ResultadoAuditoriaC7,
    pub detalhe: String,
    pub em: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaLogObscura {
    pub pessoa: String,
    pub sessao_id: String,
    pub host_alvo: String,
    pub acao: String,
    pub duracao_ms: u64,
    pub rss_pico_kib: u64,
    pub bloqueado_ssrf: bool,
    pub em: i64,
}

// ── Helpers internos de autorização, isolamento A7 e outbox segregado (`CM-2.4`) ──────────

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PayloadAuditoriaOutboxC7 {
    r: String,
    h: String,
    d: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    e: Option<i64>,
}

/// Comprovante de desafio `admin_nivel3` já consumido em `auth_desafios` (validado contra
/// `acao_codigo` + hash canônico recalculado no repositório e queimado atomicamente na mesma
/// transação `BEGIN IMMEDIATE`, conforme padrão `C6-09.3` / `C3-12.1`).
#[derive(Debug, Clone, Copy)]
struct DesafioNivel3C7<'a> {
    id: &'a str,
    acao_codigo: &'static str,
    hash_sha256: &'a str,
    agora_s: i64,
}

struct RequisitoAuthC7 {
    exigir_pessoa: bool,
    exigir_escrita: bool,
    exigir_dois_passos: bool,
    exigir_admin_n3: bool,
}

impl RequisitoAuthC7 {
    const LEITURA_CONTA: Self = Self {
        exigir_pessoa: false,
        exigir_escrita: false,
        exigir_dois_passos: false,
        exigir_admin_n3: false,
    };

    const ESCRITA_PESSOA: Self = Self {
        exigir_pessoa: true,
        exigir_escrita: true,
        exigir_dois_passos: false,
        exigir_admin_n3: false,
    };

    const INTERATIVO_CDP_PESSOA: Self = Self {
        exigir_pessoa: true,
        exigir_escrita: true,
        exigir_dois_passos: true,
        exigir_admin_n3: false,
    };

    const ADMIN_NIVEL3: Self = Self {
        exigir_pessoa: true,
        exigir_escrita: true,
        exigir_dois_passos: true,
        exigir_admin_n3: true,
    };

    /// Mesmas travas de [`Self::ADMIN_NIVEL3`] menos a conferência do desafio pelo hash do C7:
    /// o desafio chega como [`ProvaNivel3C7`] e é conferido em [`autorizar_admin_com_prova_conn`].
    const ADMIN_COM_PROVA: Self = Self {
        exigir_pessoa: true,
        exigir_escrita: true,
        exigir_dois_passos: true,
        exigir_admin_n3: false,
    };
}

struct ContaDbInfo {
    email: String,
    papel: String,
    escopo_acesso: String,
    estado: String,
}

/// Autorização de Nível 3 com a prova já conferida pelo `servico` (Z12a item 6):
/// administrador completo, pessoa, aparelho admin e dois passos (como
/// [`RequisitoAuthC7::ADMIN_NIVEL3`]); conta ativa em `auth_contas`; e o desafio da prova é o
/// `admin_nivel3` `consumido` desta pessoa, para `acao_codigo`, com o MESMO `acao_hash` que o C3
/// gravou. Queima o desafio no banco na mesma transação (uso único também no domínio). Não
/// confere `expira_em`: o prazo da confirmação (120 s de `consumido_em`) é do `servico`.
/// Devolve a prova normalizada (hash em minúsculas).
async fn autorizar_admin_com_prova_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    ator: &AtorC7,
    prova: &ProvaNivel3C7,
    acao_codigo: &'static str,
) -> Result<ProvaNivel3C7, ErroC7> {
    let desafio_id = prova.desafio_id.trim();
    let acao_hash = prova.acao_hash.trim().to_ascii_lowercase();
    if desafio_id.is_empty()
        || desafio_id.len() > 128
        || !desafio_id.bytes().all(|b| b.is_ascii_graphic())
        || !eh_hex_exato(&acao_hash, 64)
    {
        return Err(
            ErroC7::proibido(ERRO_REQUER_ADMIN_N3, "Prova de Nível 3 fora do formato.")
                .com_regra("C7-04.1.8"),
        );
    }
    let ator_ok = ator.papel == PapelContaC7::Administrador
        && ator.escopo_acesso == EscopoAcessoC7::Completo
        && ator.tipo_ator == TipoAtorC7::Pessoa
        && ator.escopo_aparelho == EscopoAparelhoC7::Admin;
    if !ator_ok {
        return Err(ErroC7::proibido(
            ERRO_REQUER_ADMIN_N3,
            "Operação exige administrador completo, pessoa e aparelho admin.",
        )
        .com_regra("C7-04.1.8"));
    }
    let info =
        carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ADMIN_COM_PROVA, None).await?;
    if info.papel != "administrador" {
        return Err(ErroC7::proibido(
            ERRO_REQUER_ADMIN_N3,
            "Operação exige administrador ativo em auth_contas.",
        )
        .com_regra("C7-04.1.8"));
    }
    let queimado = sqlx::query(
        "UPDATE auth_desafios \
            SET estado = 'queimado' \
          WHERE id = ?1 \
            AND tipo = 'admin_nivel3' \
            AND pessoa = ?2 \
            AND estado = 'consumido' \
            AND acao_codigo = ?3 \
            AND lower(acao_hash_sha256) = ?4",
    )
    .bind(desafio_id)
    .bind(&ator.pessoa)
    .bind(acao_codigo)
    .bind(&acao_hash)
    .execute(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite("autorizar_com_prova.queimar_n3", e))?;
    if queimado.rows_affected() != 1 {
        return Err(ErroC7::proibido(
            ERRO_REQUER_ADMIN_N3,
            "Desafio admin_nivel3 ausente, de outra pessoa ou ação, com hash divergente ou já usado.",
        )
        .com_regra("C7-04.1.8"));
    }
    Ok(ProvaNivel3C7 {
        desafio_id: desafio_id.to_owned(),
        acao_hash,
    })
}

/// Sufixo do detalhe de auditoria com a prova (`desafio_id` passa pelo redator de segredos do
/// Chrome: um id opaco nunca pode fazer a auditoria recusar a mutação).
fn sufixo_auditoria_prova(prova: &ProvaNivel3C7) -> String {
    format!(
        " n3h={} n3={}",
        prova.acao_hash,
        sanitizar_segredos_chrome_em_texto(&prova.desafio_id, true)
    )
}

/// Gravação de `proxy_warp_config` depois da autorização (CAS em `etag_base`, upsert, auditoria no
/// outbox), comum a [`RepositorioC7::atualizar_config_warp`] e
/// [`RepositorioC7::atualizar_config_warp_com_prova`]. `sufixo_auditoria` vai no fim do detalhe.
async fn gravar_config_warp_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    entrada: &EntradaAtualizarConfigWarp,
    pessoa: &str,
    sufixo_auditoria: &str,
    agora_s: i64,
) -> Result<LinhaProxyWarpConfig, ErroC7> {
    let atual_opt: Option<LinhaProxyWarpConfig> =
        sqlx::query_as("SELECT * FROM proxy_warp_config WHERE id = 1")
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("atualizar_config_warp.select", e))?;

    if let Some(etag_esperado) = entrada.etag_base.as_deref() {
        let etag_atual = atual_opt.as_ref().map(|c| c.etag.as_str()).unwrap_or("");
        if etag_atual != etag_esperado {
            return Err(ErroC7::conflito(
                ERRO_CONFLITO_ETAG,
                "ETag divergente ao atualizar proxy_warp_config (conflito otimista CAS).",
            )
            .com_regra("C7-15"));
        }
    }

    let estado = atual_opt
        .as_ref()
        .map(|c| c.estado)
        .unwrap_or(EstadoWarp::Desligado);
    let ultimo_ip = atual_opt
        .as_ref()
        .map(|c| c.ultimo_ip_saida.as_str())
        .unwrap_or("");
    let ip_host = atual_opt
        .as_ref()
        .map(|c| c.ip_direto_host.as_str())
        .unwrap_or("");
    let falhas = atual_opt.as_ref().map(|c| c.falhas_seguidas).unwrap_or(0);
    let ult_rein = atual_opt.as_ref().and_then(|c| c.ultimo_reinicio_em);
    let ult_recad = atual_opt.as_ref().and_then(|c| c.ultimo_recadastro_em);
    let ult_sonda = atual_opt.as_ref().and_then(|c| c.ultima_sonda_em);

    let bind_host = entrada.config.bind_host.trim();
    let url_sonda = entrada.config.url_sonda.trim();
    let novo_etag = calcular_etag_warp(
        entrada.config.habilitado,
        bind_host,
        entrada.config.bind_porta,
        estado,
        url_sonda,
        entrada.config.intervalo_sonda_s,
        ultimo_ip,
        ip_host,
        falhas,
        ult_rein,
        ult_recad,
        ult_sonda,
        agora_s,
    );

    sqlx::query(
        "INSERT INTO proxy_warp_config \
            (id, habilitado, bind_host, bind_porta, url_sonda, intervalo_sonda_s, etag, atualizado_em) \
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7) \
         ON CONFLICT(id) DO UPDATE SET \
            habilitado        = excluded.habilitado, \
            bind_host         = excluded.bind_host, \
            bind_porta        = excluded.bind_porta, \
            url_sonda         = excluded.url_sonda, \
            intervalo_sonda_s = excluded.intervalo_sonda_s, \
            etag              = excluded.etag, \
            atualizado_em     = excluded.atualizado_em",
    )
    .bind(i64::from(entrada.config.habilitado))
    .bind(bind_host)
    .bind(i64::from(entrada.config.bind_porta))
    .bind(url_sonda)
    .bind(i64::from(entrada.config.intervalo_sonda_s))
    .bind(&novo_etag)
    .bind(agora_s)
    .execute(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite("atualizar_config_warp.upsert", e))?;

    let salvo: LinhaProxyWarpConfig =
        sqlx::query_as("SELECT * FROM proxy_warp_config WHERE id = 1")
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("atualizar_config_warp.reload", e))?;

    let _ = enfileirar_auditoria_c7_outbox_conn(
        conn,
        pessoa,
        SubsistemaAuditoriaC7::ProxyWarp,
        "warp_config_atualizar",
        "proxy_warp_config:1",
        "",
        ResultadoAuditoriaC7::Ok,
        &format!(
            "habilitado={} bind={}:{} intervalo={}s{}",
            salvo.habilitado,
            salvo.bind_host,
            salvo.bind_porta,
            salvo.intervalo_sonda_s,
            sufixo_auditoria
        ),
        agora_s,
    )
    .await?;
    Ok(salvo)
}

/// Gravação da operação do `ajudante` depois da autorização (`C7-13.2`): valida a operação e os
/// cooldowns, grava `proxy_warp_ajudante_ops`, atualiza os cooldowns em `proxy_warp_config` e
/// audita no outbox. Comum a [`RepositorioC7::registrar_operacao_ajudante_warp`] e
/// [`RepositorioC7::registrar_operacao_ajudante_warp_com_prova`].
async fn gravar_operacao_ajudante_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    entrada: &EntradaOperacaoAjudanteC7,
    cfg: &LinhaProxyWarpConfig,
    solicitante_pessoa: Option<String>,
    desafio_n3_id: Option<&str>,
    hash_n3_verificado: Option<String>,
    agora_s: i64,
) -> Result<LinhaOperacaoAjudanteWarp, ErroC7> {
    let auth_dom = AutorizacaoAjudanteC7 {
        origem: entrada.origem_autorizacao,
        solicitante_pessoa: solicitante_pessoa.clone(),
        desafio_n3_hash: hash_n3_verificado.clone(),
    };
    let cooldown = EstadoCooldownWarp {
        ultimo_reinicio_em: cfg.ultimo_reinicio_em,
        ultimo_recadastro_em: cfg.ultimo_recadastro_em,
    };
    let verbo = validar_operacao_ajudante(&entrada.operacao, &auth_dom, &cooldown, agora_s)?;

    let resumo_limpo = truncar_utf8_bytes(&entrada.resumo_sanitizado, 400);
    sqlx::query(
        "INSERT INTO proxy_warp_ajudante_ops \
            (id_operacao, acao, origem_autorizacao, solicitante_pessoa, desafio_n3_id, \
             desafio_n3_hash, estado, resumo_sanitizado, criado_em, concluido_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pendente', ?7, ?8, NULL)",
    )
    .bind(&entrada.id_operacao)
    .bind(verbo)
    .bind(origem_autorizacao_str(entrada.origem_autorizacao))
    .bind(&solicitante_pessoa)
    .bind(desafio_n3_id)
    .bind(&hash_n3_verificado)
    .bind(&resumo_limpo)
    .bind(agora_s)
    .execute(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite("registrar_operacao_ajudante_warp.insert", e))?;

    if let OperacaoAjudanteC7::ProxyWarpGerir { modo, .. } = &entrada.operacao {
        match modo {
            ModoProxyWarpGerir::Reiniciar => {
                let novo_etag = calcular_etag_warp(
                    cfg.habilitado,
                    &cfg.bind_host,
                    cfg.bind_porta,
                    cfg.estado,
                    &cfg.url_sonda,
                    cfg.intervalo_sonda_s,
                    &cfg.ultimo_ip_saida,
                    &cfg.ip_direto_host,
                    cfg.falhas_seguidas,
                    Some(agora_s),
                    cfg.ultimo_recadastro_em,
                    cfg.ultima_sonda_em,
                    agora_s,
                );
                sqlx::query(
                    "UPDATE proxy_warp_config \
                        SET ultimo_reinicio_em = ?1, etag = ?2, atualizado_em = ?1 \
                      WHERE id = 1",
                )
                .bind(agora_s)
                .bind(&novo_etag)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("registrar_operacao_ajudante_warp.reinicio", e))?;
            }
            ModoProxyWarpGerir::Recadastrar => {
                let novo_etag = calcular_etag_warp(
                    cfg.habilitado,
                    &cfg.bind_host,
                    cfg.bind_porta,
                    cfg.estado,
                    &cfg.url_sonda,
                    cfg.intervalo_sonda_s,
                    &cfg.ultimo_ip_saida,
                    &cfg.ip_direto_host,
                    cfg.falhas_seguidas,
                    cfg.ultimo_reinicio_em,
                    Some(agora_s),
                    cfg.ultima_sonda_em,
                    agora_s,
                );
                sqlx::query(
                    "UPDATE proxy_warp_config \
                        SET ultimo_recadastro_em = ?1, recadastro_origem = ?2, \
                            etag = ?3, atualizado_em = ?1 \
                      WHERE id = 1",
                )
                .bind(agora_s)
                .bind(origem_autorizacao_str(entrada.origem_autorizacao))
                .bind(&novo_etag)
                .execute(&mut *conn)
                .await
                .map_err(|e| {
                    mapear_erro_sqlite("registrar_operacao_ajudante_warp.recadastro", e)
                })?;
            }
            ModoProxyWarpGerir::Iniciar | ModoProxyWarpGerir::Parar => {}
        }
    }

    let salva: LinhaOperacaoAjudanteWarp =
        sqlx::query_as("SELECT * FROM proxy_warp_ajudante_ops WHERE id_operacao = ?1")
            .bind(&entrada.id_operacao)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("registrar_operacao_ajudante_warp.reload", e))?;

    let email_aud = solicitante_pessoa
        .as_deref()
        .unwrap_or("sistema:vigia_warp");
    let _ = enfileirar_auditoria_c7_outbox_conn(
        conn,
        email_aud,
        SubsistemaAuditoriaC7::ProxyWarp,
        verbo,
        &entrada.id_operacao,
        "",
        ResultadoAuditoriaC7::Ok,
        &format!(
            "origem={}",
            origem_autorizacao_str(entrada.origem_autorizacao)
        ),
        agora_s,
    )
    .await?;
    Ok(salva)
}

/// Garante a linha `proxy_warp_config` (id 1) e a devolve (cooldowns soberanos do ajudante).
async fn carregar_cfg_warp_semeada_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    agora_s: i64,
) -> Result<LinhaProxyWarpConfig, ErroC7> {
    sqlx::query(
        "INSERT INTO proxy_warp_config (id, atualizado_em) VALUES (1, ?1) \
         ON CONFLICT(id) DO NOTHING",
    )
    .bind(agora_s)
    .execute(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite("registrar_operacao_ajudante_warp.seed", e))?;
    sqlx::query_as("SELECT * FROM proxy_warp_config WHERE id = 1")
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("registrar_operacao_ajudante_warp.cfg", e))
}

async fn carregar_e_autorizar_conta_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    ator: &AtorC7,
    req: RequisitoAuthC7,
    desafio_n3: Option<DesafioNivel3C7<'_>>,
) -> Result<ContaDbInfo, ErroC7> {
    if ator.escopo_acesso == EscopoAcessoC7::SoApps {
        return Err(ErroC7::proibido(
            ERRO_SOMENTE_APPS,
            "Contas com escopo so_apps não têm acesso ao subsistema de navegadores/proxy.",
        )
        .com_regra("C7-04.1.7"));
    }

    if req.exigir_dois_passos && !ator.dois_passos_ok {
        return Err(ErroC7::proibido(
            ERRO_DOIS_PASSOS_OBRIGATORIO,
            "Operação exige 2FA verificado.",
        )
        .com_regra("C7-04.1.5"));
    }

    if req.exigir_pessoa && ator.tipo_ator != TipoAtorC7::Pessoa {
        return Err(ErroC7::proibido(
            ERRO_SOMENTE_PESSOA,
            "Operação restrita a ator humano autenticado (tipo_ator == pessoa).",
        )
        .com_regra("C7-04.1.6"));
    }

    if req.exigir_escrita && ator.escopo_aparelho == EscopoAparelhoC7::Leitura {
        return Err(ErroC7::proibido(
            ERRO_APARELHO_SOMENTE_LEITURA,
            "Aparelho em escopo somente leitura não pode executar mutações.",
        )
        .com_regra("C7-04.1.8"));
    }

    if req.exigir_admin_n3 {
        let n3_ok = ator.papel == PapelContaC7::Administrador
            && ator.escopo_acesso == EscopoAcessoC7::Completo
            && ator.tipo_ator == TipoAtorC7::Pessoa
            && ator.escopo_aparelho == EscopoAparelhoC7::Admin
            && desafio_n3.is_some_and(|d| d.id.len() >= 32 && eh_hex_exato(d.hash_sha256, 64));
        if !n3_ok {
            return Err(ErroC7::proibido(
                ERRO_REQUER_ADMIN_N3,
                "Operação exige administrador completo, pessoa, aparelho admin e desafio admin_nivel3 válido (id >= 32 e hash 64 hex).",
            )
            .com_regra("C7-04.1.8"));
        }
    }

    let row = sqlx::query(
        "SELECT email, papel, escopo_acesso, estado \
           FROM auth_contas \
          WHERE pessoa = ?1",
    )
    .bind(&ator.pessoa)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite("autorizar_conta.auth_contas", e))?;

    let Some(row) = row else {
        return Err(
            ErroC7::nao_autenticado(ERRO_NAO_AUTENTICADO, "Conta ausente em auth_contas.")
                .com_regra("C7-04.1.3"),
        );
    };

    let info = ContaDbInfo {
        email: sqlx::Row::try_get(&row, "email")
            .map_err(|e| mapear_erro_sqlite("autorizar_conta.email", e))?,
        papel: sqlx::Row::try_get(&row, "papel")
            .map_err(|e| mapear_erro_sqlite("autorizar_conta.papel", e))?,
        escopo_acesso: sqlx::Row::try_get(&row, "escopo_acesso")
            .map_err(|e| mapear_erro_sqlite("autorizar_conta.escopo_acesso", e))?,
        estado: sqlx::Row::try_get(&row, "estado")
            .map_err(|e| mapear_erro_sqlite("autorizar_conta.estado", e))?,
    };

    if info.estado != "ativa" {
        return Err(ErroC7::proibido(
            ERRO_CONTA_INATIVA,
            "Conta suspensa ou pendente em auth_contas.",
        )
        .com_regra("C7-04.1.3"));
    }

    if info.escopo_acesso != "completo" {
        return Err(ErroC7::proibido(
            ERRO_SOMENTE_APPS,
            "Conta com escopo so_apps em auth_contas.",
        )
        .com_regra("C7-04.1.7"));
    }

    if req.exigir_admin_n3 {
        if info.papel != "administrador" {
            return Err(ErroC7::proibido(
                ERRO_REQUER_ADMIN_N3,
                "Operação exige administrador ativo em auth_contas.",
            )
            .com_regra("C7-04.1.8"));
        }

        let Some(desafio) = desafio_n3 else {
            return Err(ErroC7::proibido(
                ERRO_REQUER_ADMIN_N3,
                "Desafio admin_nivel3 obrigatório ausente.",
            )
            .com_regra("C7-04.1.8"));
        };

        // Padrão C6-09.3 / C3-12.1: valida em `auth_desafios` (`tipo='admin_nivel3'`,
        // `estado='consumido'`, `pessoa`, `acao_codigo`, `acao_hash_sha256` canônico e não expirado)
        // e queima atomicamente (`estado='queimado'`) dentro da mesma transação `BEGIN IMMEDIATE`.
        let acao_hash: Option<String> = sqlx::query_scalar(
            "SELECT d.acao_hash_sha256 \
               FROM auth_desafios d \
               JOIN auth_contas c ON c.pessoa = d.pessoa \
              WHERE d.id = ?1 \
                AND d.tipo = 'admin_nivel3' \
                AND d.pessoa = ?2 \
                AND d.estado = 'consumido' \
                AND d.acao_codigo = ?3 \
                AND d.acao_hash_sha256 = ?4 \
                AND d.expira_em > ?5 \
                AND c.papel = 'administrador' \
                AND c.escopo_acesso = 'completo' \
                AND c.estado = 'ativa'",
        )
        .bind(desafio.id)
        .bind(&ator.pessoa)
        .bind(desafio.acao_codigo)
        .bind(desafio.hash_sha256)
        .bind(desafio.agora_s)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("autorizar_conta.auth_desafios", e))?
        .flatten();

        if acao_hash.as_deref().is_none_or(|h| !eh_hex_exato(h, 64)) {
            return Err(ErroC7::proibido(
                ERRO_REQUER_ADMIN_N3,
                "Desafio admin_nivel3 ausente, expirado, de outra ação, com hash divergente ou já queimado em auth_desafios.",
            )
            .com_regra("C7-04.1.8"));
        }

        let queimado = sqlx::query(
            "UPDATE auth_desafios \
                SET estado = 'queimado' \
              WHERE id = ?1 \
                AND tipo = 'admin_nivel3' \
                AND pessoa = ?2 \
                AND estado = 'consumido' \
                AND acao_codigo = ?3 \
                AND acao_hash_sha256 = ?4 \
                AND expira_em > ?5",
        )
        .bind(desafio.id)
        .bind(&ator.pessoa)
        .bind(desafio.acao_codigo)
        .bind(desafio.hash_sha256)
        .bind(desafio.agora_s)
        .execute(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("autorizar_conta.queimar_n3", e))?;

        if queimado.rows_affected() != 1 {
            return Err(ErroC7::proibido(
                ERRO_REQUER_ADMIN_N3,
                "Desafio admin_nivel3 já utilizado concorrentemente (replay bloqueado).",
            )
            .com_regra("C7-04.1.8"));
        }
    }

    Ok(info)
}

/// Revoga todas as credenciais SOCKS5 efêmeras ativas de `(pessoa, no_id)` dentro da transação
/// `BEGIN IMMEDIATE` corrente (garante que credenciais nunca sobrevivam ao fim do consentimento).
async fn revogar_credenciais_no_pessoa_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    pessoa: &str,
    no_id: &str,
    agora_s: i64,
) -> Result<u64, ErroC7> {
    let res = sqlx::query(
        "UPDATE no_proxy_credenciais \
            SET revogado_em = ?1 \
          WHERE pessoa = ?2 AND no_id = ?3 AND revogado_em IS NULL",
    )
    .bind(agora_s)
    .bind(pessoa)
    .bind(no_id)
    .execute(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite("revogar_credenciais_no_pessoa", e))?;
    Ok(res.rows_affected())
}

fn exigir_mesmo_dono(dono: &str, ator: &AtorC7) -> Result<(), ErroC7> {
    if dono != ator.pessoa {
        return Err(ErroC7::proibido(
            ERRO_NAVEGADOR_SOMENTE_DONO,
            "Recurso de navegador é estritamente privado ao titular (inclusive contra administradores alheios).",
        )
        .com_regra("C7-04.1.9"));
    }
    Ok(())
}

/// Confere isolamento `A7` ao vivo em `nos_usuarios_so` + `auth_contas` + `nos_autorizados_so`
/// (defesa em profundidade junto aos triggers `trg_*_a7_*`).
async fn validar_isolamento_a7_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    pessoa: &str,
    no_id: &str,
) -> Result<(), ErroC7> {
    let ok: Option<i64> = sqlx::query_scalar(
        "SELECT 1 \
           FROM nos_usuarios_so n \
           JOIN auth_contas c ON c.pessoa = ?1 \
          WHERE n.no_id = ?2 \
            AND n.revogado_em IS NULL \
            AND c.escopo_acesso = 'completo' \
            AND c.estado = 'ativa' \
            AND ( \
                ?1 = n.dono_pessoa \
                OR ( \
                    c.usuario_so IS NOT NULL \
                    AND c.usuario_so = n.usuario_so_fixado \
                    AND EXISTS ( \
                        SELECT 1 FROM nos_autorizados_so a \
                         WHERE a.no_id = ?2 AND a.pessoa = ?1 \
                    ) \
                ) \
            ) \
          LIMIT 1",
    )
    .bind(pessoa)
    .bind(no_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite("validar_isolamento_a7", e))?;

    if ok.is_none() {
        return Err(ErroC7::proibido(
            ERRO_NO_ISOLAMENTO_A7,
            "Acesso negado por isolamento A7: nó inexistente, revogado ou de outro usuário do SO.",
        )
        .com_regra("C7-18.1"));
    }
    Ok(())
}

/// Enfileira auditoria C7 na tabela dedicada `nucleo.db::servico_auditoria_outbox` dentro da
/// mesma transação `BEGIN IMMEDIATE` (NUNCA em `eventos_outbox`, respeitando `CM-2.4`).
///
/// Grava `servico_auditoria_outbox.em` em milissegundos Unix (`em_s * 1000`), alinhado 1:1 a
/// `servico/src/banco.rs` e `eventos.db::registro.em`, e preserva `e = em_s` no JSON do detalhe
/// para projeção automática via `trg_registro_projeta_nav_aud_ext` em `navegador_auditoria_ext`.
#[allow(clippy::too_many_arguments)]
async fn enfileirar_auditoria_c7_outbox_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    pessoa: &str,
    subsistema: SubsistemaAuditoriaC7,
    acao: &str,
    alvo_id: &str,
    host_alvo: &str,
    resultado: ResultadoAuditoriaC7,
    detalhe: &str,
    em_s: i64,
) -> Result<i64, ErroC7> {
    validar_sem_segredo_chrome(alvo_id, "alvo_id")?;
    validar_sem_segredo_chrome(detalhe, "detalhe")?;
    let host_limpo = sanitizar_host_auditoria(host_alvo)?;
    let pessoa_s = truncar_utf8_bytes(pessoa, 128);
    let via_s = format!("c7:{}", subsistema.as_str());
    let acao_s = truncar_utf8_bytes(acao, 80);
    let alvo_s = truncar_utf8_bytes(alvo_id, 128);
    // Reserva margem de envelope JSON (`r`, `h`, `d`, `e`) para garantir <= 400 bytes UTF-8.
    let detalhe_curto = truncar_utf8_bytes(detalhe, 210);
    let payload = PayloadAuditoriaOutboxC7 {
        r: resultado.as_str().to_owned(),
        h: host_limpo,
        d: detalhe_curto,
        e: Some(em_s),
    };
    let mut payload_json = serde_json::to_string(&payload).map_err(|e| {
        ErroC7::nova(
            500,
            ERRO_INTERNO_C7,
            format!("Falha ao serializar payload de auditoria C7: {e}"),
            false,
            Some("C7-23.3"),
        )
    })?;
    if payload_json.len() > MAX_BYTES_DETALHE_AUDITORIA {
        let payload_min = PayloadAuditoriaOutboxC7 {
            r: resultado.as_str().to_owned(),
            h: String::new(),
            d: truncar_utf8_bytes(detalhe, 170),
            e: Some(em_s),
        };
        payload_json = serde_json::to_string(&payload_min).map_err(|e| {
            ErroC7::nova(
                500,
                ERRO_INTERNO_C7,
                format!("Falha ao serializar payload reduzido de auditoria C7: {e}"),
                false,
                Some("C7-23.3"),
            )
        })?;
    }
    validar_sem_segredo_chrome(&payload_json, "detalhe")?;
    let em_ms = em_s.saturating_mul(1000);

    let row = sqlx::query(
        "INSERT INTO servico_auditoria_outbox (email, via, acao, alvo, detalhe, em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
         RETURNING id",
    )
    .bind(&pessoa_s)
    .bind(&via_s)
    .bind(&acao_s)
    .bind(&alvo_s)
    .bind(&payload_json)
    .bind(em_ms)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite("enfileirar_auditoria_c7_outbox", e))?;
    sqlx::Row::try_get(&row, "id")
        .map_err(|e| mapear_erro_sqlite("enfileirar_auditoria_c7_outbox.id", e))
}

/// Enfileira um dos `7` eventos canônicos do Caderno 7 (`EVENTOS_C7_CANONICOS`) em
/// `nucleo.db::eventos_outbox` dentro da mesma transação `BEGIN IMMEDIATE` da mutação (`CM-2.4`).
/// Nunca usado para auditoria.
///
/// Quando `sanitizar_se_preciso == true` (emissões internas em mutações, expirações, revogações e
/// cascatas), redige eventuais padrões de segredo no payload em vez de abortar a transação.
#[allow(clippy::too_many_arguments)]
async fn enfileirar_evento_c7_outbox_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    pessoa: &str,
    area_id: &str,
    no_id: &str,
    sessao_id: &str,
    nome_evento: &str,
    payload: &Value,
    hora: &str,
    criado_em: i64,
    sanitizar_se_preciso: bool,
) -> Result<i64, ErroC7> {
    if !EVENTOS_C7_CANONICOS.contains(&nome_evento) {
        return Err(ErroC7::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            format!("Evento fora da lista canônica C7: {nome_evento}."),
        )
        .com_regra("C7-26"));
    }
    let mut env_str = serde_json::to_string(payload).map_err(|e| {
        ErroC7::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            format!("Falha ao serializar envelope de evento C7: {e}"),
        )
        .com_regra("C7-26")
    })?;
    let pessoa_segura = if sanitizar_se_preciso {
        if contem_segredo_chrome_proibido(&env_str) {
            let limpo_val = sanitizar_valor_json_segredos(payload);
            env_str = serde_json::to_string(&limpo_val).unwrap_or_else(|_| "{}".to_owned());
            if contem_segredo_chrome_proibido(&env_str) {
                env_str = sanitizar_segredos_chrome_em_texto(&env_str, true);
            }
        }
        if contem_segredo_chrome_proibido(pessoa) {
            sanitizar_segredos_chrome_em_texto(pessoa, true)
        } else {
            pessoa.to_owned()
        }
    } else {
        validar_sem_segredo_chrome(&env_str, "envelope_json")?;
        validar_sem_segredo_chrome(pessoa, "pessoa")?;
        pessoa.to_owned()
    };

    let row = sqlx::query(
        "INSERT INTO eventos_outbox \
            (evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, criado_em) \
         VALUES (NULL, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
         RETURNING seq_global",
    )
    .bind(sessao_id)
    .bind(no_id)
    .bind(area_id)
    .bind(&pessoa_segura)
    .bind(nome_evento)
    .bind(hora)
    .bind(&env_str)
    .bind(criado_em)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite("enfileirar_evento_c7_outbox", e))?;
    sqlx::Row::try_get(&row, "seq_global")
        .map_err(|e| mapear_erro_sqlite("enfileirar_evento_c7_outbox.seq", e))
}

// ── Repositório SQLite completo do Caderno 7 (`RepositorioC7`) ──────────────────────────────

/// Repositório SQLite completo do Caderno 7 v1.5 (`nucleo.db` + `eventos.db`, zero `redb`).
#[derive(Debug, Clone)]
pub struct RepositorioC7 {
    pool_nucleo: SqlitePool,
    pool_eventos: SqlitePool,
}

impl RepositorioC7 {
    /// Construtor de produção: confere que `nucleo.db` e `eventos.db` estão exatamente na versão do
    /// esquema oficial da fundação (`VERSAO_ESQUEMA_NUCLEO` / `VERSAO_ESQUEMA_EVENTOS`) e falha
    /// fechado se não estiverem. Não roda DDL: todos os objetos do caderno vêm da migração oficial.
    pub async fn abrir_sobre_esquema_oficial(
        nucleo: SqlitePool,
        eventos: SqlitePool,
    ) -> Result<Self, ErroC7> {
        nucleo_fundacao::esquema::conferir_esquema_oficial(&nucleo, Some(&eventos))
            .await
            .map_err(|e| {
                ErroC7::conflito("esquema.versao_inesperada", e.to_string()).com_regra("C7-26")
            })?;
        Ok(Self::novo(nucleo, eventos))
    }

    pub const fn novo(pool_nucleo: SqlitePool, pool_eventos: SqlitePool) -> Self {
        Self {
            pool_nucleo,
            pool_eventos,
        }
    }

    pub const fn pool_nucleo(&self) -> &SqlitePool {
        &self.pool_nucleo
    }

    pub const fn pool_eventos(&self) -> &SqlitePool {
        &self.pool_eventos
    }

    // ── Outbox segregado (`CM-2.4`): `eventos_outbox` (eventos) vs `servico_auditoria_outbox` ──

    /// Enfileira exclusivamente um dos `7` eventos canônicos do Caderno 7 (`EVENTOS_C7_CANONICOS`)
    /// em `nucleo.db::eventos_outbox` (nunca usado para auditoria — propriedade do drenador `CM-2.4`).
    pub async fn enfileirar_evento_c7_outbox(
        &self,
        pessoa: &str,
        nome_evento: &str,
        payload: &Value,
        hora: &str,
        criado_em: i64,
    ) -> Result<i64, ErroC7> {
        tx_imediata!(&self.pool_nucleo, |conn| {
            enfileirar_evento_c7_outbox_conn(
                conn,
                pessoa,
                "",
                "",
                "",
                nome_evento,
                payload,
                hora,
                criado_em,
                false,
            )
            .await
        })
    }

    /// Drena de forma idempotente as pendências de `nucleo.db::servico_auditoria_outbox` para
    /// `eventos.db::registro` (deixando a projeção única em `navegador_auditoria_ext` a cargo do
    /// trigger `trg_registro_projeta_nav_aud_ext` para todos os drenadores compartilhados):
    ///
    /// - deduplica atomicamente via `eventos_consumo_meta.ultimo_auditoria_outbox_id` em
    ///   `BEGIN IMMEDIATE` sobre `eventos.db`;
    /// - aplica o filtro de segredo C7 exclusivamente nas linhas `via.starts_with("c7:")`,
    ///   redigindo o conteúdo em vez de abortar o lote inteiro (zero pílula de veneno); linhas
    ///   não-`c7:*` seguem intactas (com redação de emergência apenas se o trigger de `registro`
    ///   acusar `auditoria.segredo_chrome_proibido`, evitando travamento do dreno global);
    /// - jamais toca em `eventos_outbox` nem em `eventos_consumo` (`CM-2.4`);
    /// - remove de `servico_auditoria_outbox` somente após o `COMMIT` em `eventos.db`.
    pub async fn drenar_auditoria_outbox(&self, limite: u32) -> Result<u64, ErroC7> {
        let lim = i64::from(limite.clamp(1, 500));
        let pendentes = sqlx::query(
            "SELECT id, email, via, acao, alvo, detalhe, em \
               FROM servico_auditoria_outbox \
              WHERE copiado_em IS NULL \
              ORDER BY id ASC \
              LIMIT ?1",
        )
        .bind(lim)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.ler", e))?;

        if pendentes.is_empty() {
            return Ok(0);
        }

        let mut itens: Vec<(i64, String, String, String, String, String, i64)> =
            Vec::with_capacity(pendentes.len());
        let mut ultimo_id = 0i64;
        for row in pendentes {
            let id: i64 = sqlx::Row::try_get(&row, "id")
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.id", e))?;
            let email: String = sqlx::Row::try_get(&row, "email")
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.email", e))?;
            let via: String = sqlx::Row::try_get(&row, "via")
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.via", e))?;
            let acao: String = sqlx::Row::try_get(&row, "acao")
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.acao", e))?;
            let alvo: String = sqlx::Row::try_get(&row, "alvo")
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.alvo", e))?;
            let detalhe: String = sqlx::Row::try_get(&row, "detalhe")
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.detalhe", e))?;
            let em: i64 = sqlx::Row::try_get(&row, "em")
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.em", e))?;
            if id > ultimo_id {
                ultimo_id = id;
            }
            itens.push((id, email, via, acao, alvo, detalhe, em));
        }

        let copiadas = tx_imediata!(&self.pool_eventos, |conn_ev| {
            let ultimo_ja_copiado: i64 = sqlx::query_scalar(
                "SELECT COALESCE(ultimo_auditoria_outbox_id, 0) \
                   FROM eventos_consumo_meta WHERE id = 1",
            )
            .fetch_optional(&mut *conn_ev)
            .await
            .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.ler_marco", e))?
            .unwrap_or(0);

            let mut novo_marco = ultimo_ja_copiado;
            let mut qtd = 0u64;
            for (id, email, via, acao, alvo, detalhe, em) in &itens {
                if *id <= ultimo_ja_copiado {
                    continue;
                }

                let (alvo_seguro, detalhe_seguro) = if via.starts_with("c7:") {
                    let alvo_limpo = if contem_segredo_chrome_proibido(alvo) {
                        sanitizar_segredos_chrome_em_texto(alvo, true)
                    } else {
                        alvo.clone()
                    };
                    let det_limpo = if contem_segredo_chrome_proibido(detalhe) {
                        match serde_json::from_str::<PayloadAuditoriaOutboxC7>(detalhe) {
                            Ok(mut p) => {
                                if contem_segredo_chrome_proibido(&p.h) {
                                    p.h = String::new();
                                }
                                p.d = truncar_utf8_bytes(
                                    &sanitizar_segredos_chrome_em_texto(&p.d, true),
                                    210,
                                );
                                serde_json::to_string(&p)
                                    .unwrap_or_else(|_| "[redigido]".to_owned())
                            }
                            Err(_) => sanitizar_segredos_chrome_em_texto(detalhe, true),
                        }
                    } else {
                        detalhe.clone()
                    };
                    (alvo_limpo, det_limpo)
                } else {
                    (alvo.clone(), detalhe.clone())
                };

                let ins = sqlx::query(
                    "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .bind(email)
                .bind(via)
                .bind(acao)
                .bind(&alvo_seguro)
                .bind(&detalhe_seguro)
                .bind(*em)
                .execute(&mut *conn_ev)
                .await;

                if let Err(err_ins) = ins {
                    let msg = err_ins.to_string();
                    if msg.contains(ERRO_AUDITORIA_SEGREDO_CHROME) {
                        // Evita pílula de veneno global mesmo se linha externa trouxer token Chrome.
                        let alvo_red = sanitizar_segredos_chrome_em_texto(&alvo_seguro, false);
                        let det_red = sanitizar_segredos_chrome_em_texto(&detalhe_seguro, false);
                        sqlx::query(
                            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        )
                        .bind(email)
                        .bind(via)
                        .bind(acao)
                        .bind(&alvo_red)
                        .bind(&det_red)
                        .bind(*em)
                        .execute(&mut *conn_ev)
                        .await
                        .map_err(|e| {
                            mapear_erro_sqlite("drenar_auditoria_outbox.inserir_registro_red", e)
                        })?;
                    } else {
                        return Err(mapear_erro_sqlite(
                            "drenar_auditoria_outbox.inserir_registro",
                            err_ins,
                        ));
                    }
                }

                if *id > novo_marco {
                    novo_marco = *id;
                }
                qtd = qtd.saturating_add(1);
            }

            if novo_marco > ultimo_ja_copiado {
                sqlx::query(
                    "INSERT INTO eventos_consumo_meta \
                        (id, total_bytes, total_linhas, ultimo_evento_id, ultimo_auditoria_outbox_id) \
                     VALUES (1, 0, 0, 0, ?1) \
                     ON CONFLICT(id) DO UPDATE SET \
                        ultimo_auditoria_outbox_id = excluded.ultimo_auditoria_outbox_id \
                      WHERE excluded.ultimo_auditoria_outbox_id > eventos_consumo_meta.ultimo_auditoria_outbox_id",
                )
                .bind(novo_marco)
                .execute(&mut *conn_ev)
                .await
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.atualizar_marco", e))?;
            }

            Ok(qtd)
        })?;

        tx_imediata!(&self.pool_nucleo, |conn_n| {
            sqlx::query("DELETE FROM servico_auditoria_outbox WHERE id <= ?1")
                .bind(ultimo_id)
                .execute(&mut *conn_n)
                .await
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.limpar", e))?;
            Ok(())
        })?;

        Ok(copiadas)
    }

    // ── Bloco A: `navegador_perfis` e `navegador_contadores` (`C7-06`, `C7-11`) ─────────────

    pub async fn criar_perfil(
        &self,
        entrada: &EntradaCriarPerfil,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<LinhaPerfilNavegador, ErroC7> {
        let politica = validar_config_perfil(&ConfigPerfilNavegador {
            tipo: entrada.tipo,
            motor: entrada.motor,
            ocioso_min: entrada.ocioso_min,
            max_ligados: None,
            max_abas: entrada.max_abas,
            semente_fp_sha256: entrada.semente_fp_sha256.clone(),
        })?;

        if !(8..=64).contains(&entrada.id.len()) {
            return Err(ErroC7::entrada_invalida(
                ERRO_PERFIL_INVALIDO,
                "id do perfil deve ter entre 8 e 64 bytes.",
            )
            .com_regra("C7-26"));
        }
        let nome = entrada.nome.trim();
        if nome.is_empty() || nome.len() > 80 {
            return Err(ErroC7::entrada_invalida(
                ERRO_PERFIL_INVALIDO,
                "nome do perfil deve ter entre 1 e 80 bytes.",
            )
            .com_regra("C7-26"));
        }
        let dir_rel = entrada.dir_rel.trim();
        if dir_rel.is_empty()
            || dir_rel.len() > 240
            || dir_rel.starts_with('/')
            || dir_rel.contains("..")
            || dir_rel.contains('\\')
        {
            return Err(ErroC7::entrada_invalida(
                ERRO_PERFIL_INVALIDO,
                "dir_rel inválido (deve ser relativo, <= 240 bytes, sem '..' nem '\\').",
            )
            .com_regra("C7-06"));
        }
        if entrada.tipo == TipoPerfil::PersistenteSite && entrada.site_id.is_none() {
            return Err(ErroC7::entrada_invalida(
                ERRO_PERFIL_INVALIDO,
                "Perfil persistente_site exige site_id.",
            )
            .com_regra("C7-26"));
        }
        if entrada.tipo == TipoPerfil::PersistenteFuncionario && entrada.funcionario_id.is_none() {
            return Err(ErroC7::entrada_invalida(
                ERRO_PERFIL_INVALIDO,
                "Perfil persistente_funcionario exige funcionario_id.",
            )
            .com_regra("C7-26"));
        }

        let semente = entrada
            .semente_fp_sha256
            .as_deref()
            .unwrap_or("")
            .to_owned();
        let max_abas_i64 = i64::try_from(politica.max_abas).unwrap_or(8);
        let ocioso_i64 = i64::from(politica.ocioso_min);

        let linha = tx_imediata!(&self.pool_nucleo, |conn| {
            let _ =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ESCRITA_PESSOA, None)
                    .await?;
            if let Some(no_id) = entrada.no_id.as_deref() {
                validar_isolamento_a7_conn(conn, &ator.pessoa, no_id).await?;
            }

            sqlx::query(
                "INSERT INTO navegador_perfis \
                    (id, pessoa, area_id, tipo, motor, nome, funcionario_id, site_id, no_id, \
                     dir_rel, estado, max_abas, ocioso_min, abas_abertas_qtd, abas_salvas_json, \
                     semente_fp_sha256, ultimo_uso_em, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'desligado', ?11, ?12, 0, '[]', ?13, NULL, ?14, ?14)",
            )
            .bind(&entrada.id)
            .bind(&ator.pessoa)
            .bind(&entrada.area_id)
            .bind(entrada.tipo.as_str())
            .bind(entrada.motor.as_str())
            .bind(nome)
            .bind(entrada.funcionario_id)
            .bind(entrada.site_id)
            .bind(&entrada.no_id)
            .bind(dir_rel)
            .bind(max_abas_i64)
            .bind(ocioso_i64)
            .bind(&semente)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("criar_perfil.insert", e))?;

            let salvo: LinhaPerfilNavegador =
                sqlx::query_as("SELECT * FROM navegador_perfis WHERE id = ?1")
                    .bind(&entrada.id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("criar_perfil.select", e))?;

            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                SubsistemaAuditoriaC7::CdpAoVivo,
                "perfil_criar",
                &entrada.id,
                "",
                ResultadoAuditoriaC7::Ok,
                &format!(
                    "tipo={} motor={}",
                    entrada.tipo.as_str(),
                    entrada.motor.as_str()
                ),
                agora_s,
            )
            .await?;

            Ok(salvo)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(linha)
    }

    pub async fn obter_perfil(
        &self,
        perfil_id: &str,
        ator: &AtorC7,
    ) -> Result<LinhaPerfilNavegador, ErroC7> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("obter_perfil.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;

        let opt: Option<LinhaPerfilNavegador> =
            sqlx::query_as("SELECT * FROM navegador_perfis WHERE id = ?1")
                .bind(perfil_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("obter_perfil.select", e))?;

        let Some(perfil) = opt else {
            return Err(ErroC7::nao_encontrado(
                ERRO_NAO_ENCONTRADO,
                "Perfil de navegador não encontrado.",
            ));
        };
        exigir_mesmo_dono(&perfil.pessoa, ator)?;
        Ok(perfil)
    }

    /// Lista perfis da própria pessoa (usa `idx_nav_perfis_pessoa_estado`).
    pub async fn listar_perfis_pessoa(
        &self,
        pessoa: &str,
        estado: Option<EstadoPerfilNavegador>,
        ator: &AtorC7,
    ) -> Result<Vec<LinhaPerfilNavegador>, ErroC7> {
        exigir_mesmo_dono(pessoa, ator)?;
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("listar_perfis_pessoa.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;

        let rows: Vec<LinhaPerfilNavegador> = match estado {
            Some(est) => sqlx::query_as(
                "SELECT * FROM navegador_perfis WHERE pessoa = ?1 AND estado = ?2 ORDER BY criado_em DESC",
            )
            .bind(pessoa)
            .bind(est.as_str())
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_perfis_pessoa.estado", e))?,
            None => sqlx::query_as(
                "SELECT * FROM navegador_perfis WHERE pessoa = ?1 ORDER BY criado_em DESC",
            )
            .bind(pessoa)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_perfis_pessoa.todos", e))?,
        };
        Ok(rows)
    }

    /// Lista perfis de um nó pareado sob `A7` (usa índice parcial `idx_nav_perfis_no`).
    pub async fn listar_perfis_por_no(
        &self,
        no_id: &str,
        ator: &AtorC7,
    ) -> Result<Vec<LinhaPerfilNavegador>, ErroC7> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("listar_perfis_por_no.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;
        validar_isolamento_a7_conn(&mut conn, &ator.pessoa, no_id).await?;

        sqlx::query_as(
            "SELECT * FROM navegador_perfis \
              WHERE no_id = ?1 AND no_id IS NOT NULL AND pessoa = ?2 \
              ORDER BY criado_em DESC",
        )
        .bind(no_id)
        .bind(&ator.pessoa)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("listar_perfis_por_no.select", e))
    }

    /// Lista perfis vinculados a um `navegadores_site` do titular (usa índice parcial `idx_nav_perfis_site`).
    pub async fn listar_perfis_por_site(
        &self,
        site_id: i64,
        ator: &AtorC7,
    ) -> Result<Vec<LinhaPerfilNavegador>, ErroC7> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("listar_perfis_por_site.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;

        sqlx::query_as(
            "SELECT * FROM navegador_perfis \
              WHERE site_id = ?1 AND site_id IS NOT NULL AND pessoa = ?2 \
              ORDER BY criado_em DESC",
        )
        .bind(site_id)
        .bind(&ator.pessoa)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("listar_perfis_por_site.select", e))
    }

    pub async fn atualizar_estado_perfil(
        &self,
        perfil_id: &str,
        novo_estado: EstadoPerfilNavegador,
        abas_abertas_qtd: Option<u8>,
        urls_restauracao: Option<&[UrlRestauracaoEntrada]>,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<LinhaPerfilNavegador, ErroC7> {
        let atualizado = tx_imediata!(&self.pool_nucleo, |conn| {
            let _ =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ESCRITA_PESSOA, None)
                    .await?;
            let opt: Option<LinhaPerfilNavegador> =
                sqlx::query_as("SELECT * FROM navegador_perfis WHERE id = ?1")
                    .bind(perfil_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("atualizar_estado_perfil.select", e))?;
            let Some(atual) = opt else {
                return Err(ErroC7::nao_encontrado(
                    ERRO_NAO_ENCONTRADO,
                    "Perfil de navegador não encontrado.",
                ));
            };
            exigir_mesmo_dono(&atual.pessoa, ator)?;
            // Exige isolamento A7 ativo apenas para iniciar/ligar perfil em nó pareado;
            // permite transições de desligamento/erro mesmo após revogação do nó.
            if matches!(
                novo_estado,
                EstadoPerfilNavegador::Iniciando | EstadoPerfilNavegador::Ligado
            ) && let Some(no_id) = atual.no_id.as_deref()
            {
                validar_isolamento_a7_conn(conn, &ator.pessoa, no_id).await?;
            }

            let novas_abas = abas_abertas_qtd.unwrap_or(atual.abas_abertas_qtd);
            if novas_abas > atual.max_abas {
                return Err(ErroC7::muitas_requisicoes(
                    ERRO_LIMITE_ABAS,
                    format!(
                        "Quantidade de abas ({novas_abas}) excede max_abas ({}) do perfil.",
                        atual.max_abas
                    ),
                )
                .com_regra("C7-06"));
            }

            let abas_salvas_json = match urls_restauracao {
                Some(entradas) => {
                    let limpas = sanitizar_urls_restauracao(atual.tipo, entradas, agora_s);
                    serde_json::to_string(&limpas).map_err(|e| {
                        ErroC7::entrada_invalida(
                            ERRO_PERFIL_INVALIDO,
                            format!("Falha ao serializar abas salvas: {e}"),
                        )
                    })?
                }
                None => serde_json::to_string(&atual.abas_salvas).map_err(|e| {
                    ErroC7::entrada_invalida(
                        ERRO_PERFIL_INVALIDO,
                        format!("Falha ao serializar abas atuais: {e}"),
                    )
                })?,
            };

            let ultimo_uso = if novo_estado == EstadoPerfilNavegador::Ligado {
                Some(agora_s)
            } else {
                atual.ultimo_uso_em
            };

            sqlx::query(
                "UPDATE navegador_perfis \
                    SET estado = ?1, abas_abertas_qtd = ?2, abas_salvas_json = ?3, \
                        ultimo_uso_em = ?4, atualizado_em = ?5 \
                  WHERE id = ?6",
            )
            .bind(novo_estado.as_str())
            .bind(i64::from(novas_abas))
            .bind(&abas_salvas_json)
            .bind(ultimo_uso)
            .bind(agora_s)
            .bind(perfil_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("atualizar_estado_perfil.update", e))?;

            let linha: LinhaPerfilNavegador =
                sqlx::query_as("SELECT * FROM navegador_perfis WHERE id = ?1")
                    .bind(perfil_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("atualizar_estado_perfil.reload", e))?;

            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                SubsistemaAuditoriaC7::CdpAoVivo,
                "perfil_estado",
                perfil_id,
                "",
                ResultadoAuditoriaC7::Ok,
                &format!("estado={} abas={novas_abas}", novo_estado.as_str()),
                agora_s,
            )
            .await?;

            Ok(linha)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(atualizado)
    }

    pub async fn remover_perfil(
        &self,
        perfil_id: &str,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<(), ErroC7> {
        tx_imediata!(&self.pool_nucleo, |conn| {
            let _ =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ESCRITA_PESSOA, None)
                    .await?;
            let opt: Option<LinhaPerfilNavegador> =
                sqlx::query_as("SELECT * FROM navegador_perfis WHERE id = ?1")
                    .bind(perfil_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("remover_perfil.select", e))?;
            let Some(perfil) = opt else {
                return Err(ErroC7::nao_encontrado(
                    ERRO_NAO_ENCONTRADO,
                    "Perfil de navegador não encontrado.",
                ));
            };
            exigir_mesmo_dono(&perfil.pessoa, ator)?;

            sqlx::query("DELETE FROM navegador_perfis WHERE id = ?1")
                .bind(perfil_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("remover_perfil.delete", e))?;

            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                SubsistemaAuditoriaC7::CdpAoVivo,
                "perfil_remover",
                perfil_id,
                "",
                ResultadoAuditoriaC7::Ok,
                &format!("tipo={}", perfil.tipo.as_str()),
                agora_s,
            )
            .await?;

            Ok(())
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(())
    }

    /// Leitura `O(1)` dos contadores da tela a partir da tabela materializada `navegador_contadores`
    /// (zero `COUNT(*)` sobre tabelas transacionais, conforme `C7-26.3`).
    pub async fn obter_contadores_pessoa(
        &self,
        pessoa: &str,
        ator: &AtorC7,
    ) -> Result<LinhaContadoresNavegador, ErroC7> {
        exigir_mesmo_dono(pessoa, ator)?;
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("obter_contadores_pessoa.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;

        let opt: Option<LinhaContadoresNavegador> = sqlx::query_as(
            "SELECT pessoa, ajudas_abertas, consentimentos_pendentes, sessoes_cdp_ativas, atualizado_em \
               FROM navegador_contadores \
              WHERE pessoa = ?1",
        )
        .bind(pessoa)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("obter_contadores_pessoa.select", e))?;

        Ok(opt.unwrap_or(LinhaContadoresNavegador {
            pessoa: pessoa.to_owned(),
            ajudas_abertas: 0,
            consentimentos_pendentes: 0,
            sessoes_cdp_ativas: 0,
            atualizado_em: 0,
        }))
    }

    // ── Bloco B: `navegador_ajudas` (`pedir_ajuda_navegador`, `C7-09`, `C7-11`) ─────────────

    pub async fn criar_ajuda(
        &self,
        entrada: &EntradaCriarAjuda,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<LinhaAjudaNavegador, ErroC7> {
        exigir_mesmo_dono(&entrada.pessoa, ator)?;
        if !(8..=64).contains(&entrada.id.len()) {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "id de ajuda deve ter entre 8 e 64 bytes.",
            )
            .com_regra("C7-26"));
        }
        let motivo = entrada.motivo.trim();
        if motivo.is_empty() || motivo.len() > MAX_BYTES_MOTIVO_AJUDA {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                format!("motivo da ajuda deve ter entre 1 e {MAX_BYTES_MOTIVO_AJUDA} bytes UTF-8."),
            )
            .com_regra("C7-09.2"));
        }
        let host_alvo = sanitizar_host_auditoria(&entrada.host_alvo)?;
        // `ref_push` sempre gerado internamente via CSPRNG (>= 192 bits) — nunca aceita valor do chamador.
        let ref_push = hex_csprng(24)?;
        let ttl_s = entrada.ttl_s.unwrap_or(TTL_AJUDA_NAVEGADOR_PADRAO_S);
        if !(1..=TTL_AJUDA_NAVEGADOR_PADRAO_S).contains(&ttl_s) {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                format!(
                    "ttl_s da ajuda deve estar entre 1 e {TTL_AJUDA_NAVEGADOR_PADRAO_S} s (12 h)."
                ),
            )
            .com_regra("C7-09.2"));
        }
        let expira_em = agora_s.checked_add(ttl_s).ok_or_else(|| {
            ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Overflow ao calcular expira_em da ajuda.",
            )
        })?;
        let sinais_json = serde_json::to_string(&entrada.sinais_texto).map_err(|e| {
            ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                format!("Falha ao serializar sinais_texto: {e}"),
            )
        })?;

        let ajuda = tx_imediata!(&self.pool_nucleo, |conn| {
            // Tanto Pessoa quanto Servico (agente da conversa do titular) podem abrir pedido de ajuda,
            // mas conta `so_apps` ou inativa é sempre bloqueada e aparelho `leitura` não cria.
            let _ = carregar_e_autorizar_conta_conn(
                conn,
                ator,
                RequisitoAuthC7 {
                    exigir_pessoa: false,
                    exigir_escrita: ator.tipo_ator == TipoAtorC7::Pessoa,
                    exigir_dois_passos: false,
                    exigir_admin_n3: false,
                },
                None,
            )
            .await?;
            if let Some(no_id) = entrada.no_id.as_deref() {
                validar_isolamento_a7_conn(conn, &entrada.pessoa, no_id).await?;
            }

            sqlx::query(
                "INSERT INTO navegador_ajudas \
                    (id, pessoa, origem_tipo, perfil_id, chrome_sessao_id, no_id, conversa_id, \
                     motivo, host_alvo, ref_push, estado, recado_pessoa, sinais_texto_json, \
                     purga_liberada, criado_em, resolvido_em, expira_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'aberta', '', ?11, 0, ?12, NULL, ?13)",
            )
            .bind(&entrada.id)
            .bind(&entrada.pessoa)
            .bind(entrada.origem_tipo.as_str())
            .bind(&entrada.perfil_id)
            .bind(entrada.chrome_sessao_id)
            .bind(&entrada.no_id)
            .bind(entrada.conversa_id)
            .bind(motivo)
            .bind(&host_alvo)
            .bind(&ref_push)
            .bind(&sinais_json)
            .bind(agora_s)
            .bind(expira_em)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("criar_ajuda.insert", e))?;

            let salvo: LinhaAjudaNavegador =
                sqlx::query_as("SELECT * FROM navegador_ajudas WHERE id = ?1")
                    .bind(&entrada.id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("criar_ajuda.select", e))?;

            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &entrada.pessoa,
                SubsistemaAuditoriaC7::CdpAoVivo,
                "ajuda_criar",
                &entrada.id,
                &host_alvo,
                ResultadoAuditoriaC7::Ok,
                &format!("origem={}", entrada.origem_tipo.as_str()),
                agora_s,
            )
            .await?;

            let _ = enfileirar_evento_c7_outbox_conn(
                conn,
                &entrada.pessoa,
                "",
                entrada.no_id.as_deref().unwrap_or(""),
                "",
                "navegador.ajuda_criada",
                &json!({
                    "ajuda_id": &salvo.id,
                    "ref_push": &salvo.ref_push,
                    "origem_tipo": salvo.origem_tipo.as_str(),
                    "host_alvo": &salvo.host_alvo,
                    "estado": salvo.estado.as_str(),
                }),
                &formatar_iso8601_utc(agora_s),
                agora_s,
                true,
            )
            .await?;

            Ok(salvo)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(ajuda)
    }

    pub async fn obter_ajuda(
        &self,
        ajuda_id: &str,
        ator: &AtorC7,
    ) -> Result<LinhaAjudaNavegador, ErroC7> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("obter_ajuda.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;

        let opt: Option<LinhaAjudaNavegador> =
            sqlx::query_as("SELECT * FROM navegador_ajudas WHERE id = ?1")
                .bind(ajuda_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("obter_ajuda.select", e))?;
        let Some(ajuda) = opt else {
            return Err(ErroC7::nao_encontrado(
                ERRO_NAO_ENCONTRADO,
                "Pedido de ajuda de navegador não encontrado.",
            ));
        };
        exigir_mesmo_dono(&ajuda.pessoa, ator)?;
        Ok(ajuda)
    }

    /// Lista pedidos de ajuda do titular (usa `idx_nav_ajudas_pessoa_estado`).
    pub async fn listar_ajudas_pessoa(
        &self,
        pessoa: &str,
        estado: Option<EstadoAjudaNavegador>,
        limite: u32,
        ator: &AtorC7,
    ) -> Result<Vec<LinhaAjudaNavegador>, ErroC7> {
        exigir_mesmo_dono(pessoa, ator)?;
        let lim = i64::from(limite.clamp(1, 200));
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("listar_ajudas_pessoa.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;

        match estado {
            Some(est) => sqlx::query_as(
                "SELECT * FROM navegador_ajudas \
                  WHERE pessoa = ?1 AND estado = ?2 \
                  ORDER BY criado_em DESC \
                  LIMIT ?3",
            )
            .bind(pessoa)
            .bind(est.as_str())
            .bind(lim)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_ajudas_pessoa.estado", e)),
            None => sqlx::query_as(
                "SELECT * FROM navegador_ajudas \
                  WHERE pessoa = ?1 \
                  ORDER BY criado_em DESC \
                  LIMIT ?2",
            )
            .bind(pessoa)
            .bind(lim)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_ajudas_pessoa.todos", e)),
        }
    }

    pub async fn assumir_ajuda(
        &self,
        ajuda_id: &str,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<LinhaAjudaNavegador, ErroC7> {
        let ajuda = tx_imediata!(&self.pool_nucleo, |conn| {
            let _ =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ESCRITA_PESSOA, None)
                    .await?;
            let opt: Option<LinhaAjudaNavegador> =
                sqlx::query_as("SELECT * FROM navegador_ajudas WHERE id = ?1")
                    .bind(ajuda_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("assumir_ajuda.select", e))?;
            let Some(atual) = opt else {
                return Err(ErroC7::nao_encontrado(
                    ERRO_NAO_ENCONTRADO,
                    "Pedido de ajuda não encontrado.",
                ));
            };
            exigir_mesmo_dono(&atual.pessoa, ator)?;
            if atual.estado.eh_terminal() {
                return Err(ErroC7::conflito(
                    ERRO_AJUDA_JA_ENCERRADA,
                    "Pedido de ajuda já foi encerrado e não pode ser reaberto.",
                )
                .com_regra("C7-09.2"));
            }
            if atual.estado == EstadoAjudaNavegador::Aberta {
                let res = sqlx::query(
                    "UPDATE navegador_ajudas \
                        SET estado = 'assumida' \
                      WHERE id = ?1 AND estado = 'aberta'",
                )
                .bind(ajuda_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("assumir_ajuda.update", e))?;
                if res.rows_affected() == 0 {
                    return Err(ErroC7::conflito(
                        ERRO_AJUDA_JA_ENCERRADA,
                        "Pedido de ajuda mudou de estado concorrentemente.",
                    ));
                }
            }
            let atualizada: LinhaAjudaNavegador =
                sqlx::query_as("SELECT * FROM navegador_ajudas WHERE id = ?1")
                    .bind(ajuda_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("assumir_ajuda.reload", e))?;

            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                SubsistemaAuditoriaC7::CdpAoVivo,
                "ajuda_assumir",
                ajuda_id,
                &atualizada.host_alvo,
                ResultadoAuditoriaC7::Ok,
                "estado=assumida",
                agora_s,
            )
            .await?;

            Ok(atualizada)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(ajuda)
    }

    pub async fn resolver_ajuda(
        &self,
        ajuda_id: &str,
        resolucao: ResolucaoAjuda,
        recado: &str,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<LinhaAjudaNavegador, ErroC7> {
        let recado_limpo = recado.trim();
        if recado_limpo.len() > MAX_BYTES_MOTIVO_AJUDA {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                format!("recado_pessoa excede {MAX_BYTES_MOTIVO_AJUDA} bytes UTF-8."),
            )
            .com_regra("C7-09.2"));
        }
        let novo_estado = match resolucao {
            ResolucaoAjuda::Devolver => EstadoAjudaNavegador::Devolvida,
            ResolucaoAjuda::Recusar => EstadoAjudaNavegador::Recusada,
        };

        let ajuda = tx_imediata!(&self.pool_nucleo, |conn| {
            let _ =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ESCRITA_PESSOA, None)
                    .await?;
            let opt: Option<LinhaAjudaNavegador> =
                sqlx::query_as("SELECT * FROM navegador_ajudas WHERE id = ?1")
                    .bind(ajuda_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("resolver_ajuda.select", e))?;
            let Some(atual) = opt else {
                return Err(ErroC7::nao_encontrado(
                    ERRO_NAO_ENCONTRADO,
                    "Pedido de ajuda não encontrado.",
                ));
            };
            exigir_mesmo_dono(&atual.pessoa, ator)?;
            if atual.estado.eh_terminal() {
                return Err(ErroC7::conflito(
                    ERRO_AJUDA_JA_ENCERRADA,
                    "Pedido de ajuda já está em estado terminal irreversível.",
                )
                .com_regra("C7-09.2"));
            }

            let res = sqlx::query(
                "UPDATE navegador_ajudas \
                    SET estado = ?1, recado_pessoa = ?2, resolvido_em = ?3 \
                  WHERE id = ?4 AND estado IN ('aberta', 'assumida')",
            )
            .bind(novo_estado.as_str())
            .bind(recado_limpo)
            .bind(agora_s)
            .bind(ajuda_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("resolver_ajuda.update", e))?;
            if res.rows_affected() == 0 {
                return Err(ErroC7::conflito(
                    ERRO_AJUDA_JA_ENCERRADA,
                    "Pedido de ajuda já resolvido concorrentemente.",
                ));
            }

            let atualizada: LinhaAjudaNavegador =
                sqlx::query_as("SELECT * FROM navegador_ajudas WHERE id = ?1")
                    .bind(ajuda_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("resolver_ajuda.reload", e))?;

            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                SubsistemaAuditoriaC7::CdpAoVivo,
                "ajuda_resolver",
                ajuda_id,
                &atualizada.host_alvo,
                ResultadoAuditoriaC7::Ok,
                &format!("estado={}", novo_estado.as_str()),
                agora_s,
            )
            .await?;

            let _ = enfileirar_evento_c7_outbox_conn(
                conn,
                &atualizada.pessoa,
                "",
                atualizada.no_id.as_deref().unwrap_or(""),
                "",
                "navegador.ajuda_resolvida",
                &json!({
                    "ajuda_id": &atualizada.id,
                    "ref_push": &atualizada.ref_push,
                    "origem_tipo": atualizada.origem_tipo.as_str(),
                    "host_alvo": &atualizada.host_alvo,
                    "estado": atualizada.estado.as_str(),
                }),
                &formatar_iso8601_utc(agora_s),
                agora_s,
                true,
            )
            .await?;

            Ok(atualizada)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(ajuda)
    }

    /// Expira ajudas vencidas usando índice parcial `idx_nav_ajudas_expira` e emite
    /// `navegador.ajuda_resolvida` por linha na mesma transação `BEGIN IMMEDIATE`.
    pub async fn expirar_ajudas_vencidas(&self, agora_s: i64) -> Result<u64, ErroC7> {
        let hora_iso = formatar_iso8601_utc(agora_s);
        tx_imediata!(&self.pool_nucleo, |conn| {
            let rows = sqlx::query(
                "UPDATE navegador_ajudas \
                    SET estado = 'expirada', resolvido_em = ?1 \
                  WHERE estado IN ('aberta', 'assumida') AND expira_em <= ?1 \
                 RETURNING id, pessoa, origem_tipo, no_id, host_alvo, ref_push, estado",
            )
            .bind(agora_s)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("expirar_ajudas_vencidas", e))?;

            for r in &rows {
                let id: String = sqlx::Row::try_get(r, "id")
                    .map_err(|e| mapear_erro_sqlite("expirar_ajudas_vencidas.id", e))?;
                let pessoa: String = sqlx::Row::try_get(r, "pessoa")
                    .map_err(|e| mapear_erro_sqlite("expirar_ajudas_vencidas.pessoa", e))?;
                let origem_tipo: String = sqlx::Row::try_get(r, "origem_tipo")
                    .map_err(|e| mapear_erro_sqlite("expirar_ajudas_vencidas.origem_tipo", e))?;
                let no_id: Option<String> = sqlx::Row::try_get(r, "no_id")
                    .map_err(|e| mapear_erro_sqlite("expirar_ajudas_vencidas.no_id", e))?;
                let host_alvo: String = sqlx::Row::try_get(r, "host_alvo")
                    .map_err(|e| mapear_erro_sqlite("expirar_ajudas_vencidas.host_alvo", e))?;
                let ref_push: String = sqlx::Row::try_get(r, "ref_push")
                    .map_err(|e| mapear_erro_sqlite("expirar_ajudas_vencidas.ref_push", e))?;
                let estado: String = sqlx::Row::try_get(r, "estado")
                    .map_err(|e| mapear_erro_sqlite("expirar_ajudas_vencidas.estado", e))?;

                let _ = enfileirar_evento_c7_outbox_conn(
                    conn,
                    &pessoa,
                    "",
                    no_id.as_deref().unwrap_or(""),
                    "",
                    "navegador.ajuda_resolvida",
                    &json!({
                        "ajuda_id": id,
                        "ref_push": ref_push,
                        "origem_tipo": origem_tipo,
                        "host_alvo": host_alvo,
                        "estado": estado,
                    }),
                    &hora_iso,
                    agora_s,
                    true,
                )
                .await?;
            }

            Ok(u64::try_from(rows.len()).unwrap_or(0))
        })
    }

    /// Purga por retenção de ajudas terminais: libera `purga_liberada = 1` e executa `DELETE` na
    /// mesma transação `BEGIN IMMEDIATE` (`C7-02.3`).
    pub async fn purgar_ajudas_encerradas(
        &self,
        resolvidas_antes_de: i64,
        limite: u32,
    ) -> Result<u64, ErroC7> {
        let lim = i64::from(limite.clamp(1, 500));
        tx_imediata!(&self.pool_nucleo, |conn| {
            let ids: Vec<String> = sqlx::query_scalar(
                "SELECT id FROM navegador_ajudas \
                  WHERE estado IN ('devolvida', 'recusada', 'expirada') \
                    AND resolvido_em <= ?1 \
                  ORDER BY resolvido_em ASC \
                  LIMIT ?2",
            )
            .bind(resolvidas_antes_de)
            .bind(lim)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("purgar_ajudas_encerradas.listar", e))?;

            let mut removidas = 0u64;
            for id in ids {
                sqlx::query("UPDATE navegador_ajudas SET purga_liberada = 1 WHERE id = ?1")
                    .bind(&id)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("purgar_ajudas_encerradas.liberar", e))?;
                let r = sqlx::query("DELETE FROM navegador_ajudas WHERE id = ?1")
                    .bind(&id)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("purgar_ajudas_encerradas.delete", e))?;
                removidas = removidas.saturating_add(r.rows_affected());
            }
            Ok(removidas)
        })
    }

    // ── Bloco C: `navegador_sessoes_cdp` (`C7-08`, `C7-11`) ─────────────────────────────────

    pub async fn abrir_sessao_cdp(
        &self,
        entrada: &EntradaAbrirSessaoCdp,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<LinhaSessaoCdp, ErroC7> {
        if !(8..=64).contains(&entrada.id.len()) {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "id da sessão CDP deve ter entre 8 e 64 bytes.",
            )
            .com_regra("C7-26"));
        }
        if entrada.duracao_s == 0 || entrada.duracao_s > DURACAO_MAX_SESSAO_ASSISTIDA_S {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                format!("duracao_s deve estar entre 1 e {DURACAO_MAX_SESSAO_ASSISTIDA_S} s."),
            )
            .com_regra("C7-08.1"));
        }
        if !(VIEWPORT_LARGURA_MIN..=VIEWPORT_LARGURA_MAX).contains(&entrada.largura)
            || !(VIEWPORT_ALTURA_MIN..=VIEWPORT_ALTURA_MAX).contains(&entrada.altura)
            || !(100..=200).contains(&entrada.dpr_x100)
        {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Viewport ou DPR fora dos limites normativos C7-08.",
            )
            .com_regra("C7-08.1"));
        }
        let dur_i64 = i64::try_from(entrada.duracao_s).unwrap_or(28_800);
        let expira_em = agora_s.checked_add(dur_i64).ok_or_else(|| {
            ErroC7::entrada_invalida(ERRO_ENTRADA_INVALIDA, "Overflow ao calcular expira_em.")
        })?;

        let sessao = tx_imediata!(&self.pool_nucleo, |conn| {
            let req = if entrada.modo_controle == ModoControle::Assumido {
                RequisitoAuthC7::INTERATIVO_CDP_PESSOA
            } else {
                RequisitoAuthC7 {
                    exigir_pessoa: true,
                    exigir_escrita: false,
                    exigir_dois_passos: true,
                    exigir_admin_n3: false,
                }
            };
            let _ = carregar_e_autorizar_conta_conn(conn, ator, req, None).await?;

            // Confere titularidade do perfil (`S-23` / `PS-N3`) e revalida isolamento `A7` ao vivo
            // se o perfil for hospedado em um nó pareado.
            let perfil_row =
                sqlx::query("SELECT pessoa, no_id FROM navegador_perfis WHERE id = ?1")
                    .bind(&entrada.perfil_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("abrir_sessao_cdp.perfil", e))?;
            let Some(perfil_row) = perfil_row else {
                return Err(ErroC7::nao_encontrado(
                    ERRO_NAO_ENCONTRADO,
                    "Perfil de navegador não encontrado.",
                ));
            };
            let dono: String = sqlx::Row::try_get(&perfil_row, "pessoa")
                .map_err(|e| mapear_erro_sqlite("abrir_sessao_cdp.perfil.pessoa", e))?;
            let no_id_perfil: Option<String> = sqlx::Row::try_get(&perfil_row, "no_id")
                .map_err(|e| mapear_erro_sqlite("abrir_sessao_cdp.perfil.no_id", e))?;
            exigir_mesmo_dono(&dono, ator)?;
            if let Some(no_id) = no_id_perfil.as_deref() {
                validar_isolamento_a7_conn(conn, &ator.pessoa, no_id).await?;
            }

            sqlx::query(
                "INSERT INTO navegador_sessoes_cdp \
                    (id, perfil_id, dono_pessoa, area_id, modo_controle, superficie, estado, \
                     fps_alvo, largura, altura, dpr_x100, assinantes_qtd, ajuda_id, \
                     purga_liberada, iniciada_em, ultima_entrada_em, expira_em, encerrada_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'ativa', ?7, ?8, ?9, ?10, 1, ?11, 0, ?12, NULL, ?13, NULL)",
            )
            .bind(&entrada.id)
            .bind(&entrada.perfil_id)
            .bind(&ator.pessoa)
            .bind(&entrada.area_id)
            .bind(modo_controle_str(entrada.modo_controle))
            .bind(superficie_str(entrada.superficie))
            .bind(i64::from(FPS_ATIVO))
            .bind(i64::from(entrada.largura))
            .bind(i64::from(entrada.altura))
            .bind(i64::from(entrada.dpr_x100))
            .bind(&entrada.ajuda_id)
            .bind(agora_s)
            .bind(expira_em)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("abrir_sessao_cdp.insert", e))?;

            let linha: LinhaSessaoCdp =
                sqlx::query_as("SELECT * FROM navegador_sessoes_cdp WHERE id = ?1")
                    .bind(&entrada.id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("abrir_sessao_cdp.select", e))?;

            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                SubsistemaAuditoriaC7::CdpAoVivo,
                "sessao_cdp_abrir",
                &entrada.id,
                "",
                ResultadoAuditoriaC7::Ok,
                &format!(
                    "perfil={} modo={} superficie={}",
                    entrada.perfil_id,
                    modo_controle_str(entrada.modo_controle),
                    superficie_str(entrada.superficie)
                ),
                agora_s,
            )
            .await?;

            let _ = enfileirar_evento_c7_outbox_conn(
                conn,
                &ator.pessoa,
                linha.area_id.as_deref().unwrap_or(""),
                no_id_perfil.as_deref().unwrap_or(""),
                &linha.id,
                "navegador.sessao_estado",
                &json!({
                    "perfil_id": &linha.perfil_id,
                    "sessao_nav": &linha.id,
                    "estado": linha.estado.as_str(),
                    "modo_controle": modo_controle_str(linha.modo_controle),
                }),
                &formatar_iso8601_utc(agora_s),
                agora_s,
                true,
            )
            .await?;

            Ok(linha)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(sessao)
    }

    pub async fn obter_sessao_cdp(
        &self,
        sessao_id: &str,
        ator: &AtorC7,
    ) -> Result<LinhaSessaoCdp, ErroC7> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("obter_sessao_cdp.acquire", e))?;
        let _ = carregar_e_autorizar_conta_conn(
            &mut conn,
            ator,
            RequisitoAuthC7 {
                exigir_pessoa: true,
                exigir_escrita: false,
                exigir_dois_passos: false,
                exigir_admin_n3: false,
            },
            None,
        )
        .await?;

        let opt: Option<LinhaSessaoCdp> =
            sqlx::query_as("SELECT * FROM navegador_sessoes_cdp WHERE id = ?1")
                .bind(sessao_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("obter_sessao_cdp.select", e))?;
        let Some(sessao) = opt else {
            return Err(ErroC7::nao_encontrado(
                ERRO_NAO_ENCONTRADO,
                "Sessão CDP não encontrada.",
            ));
        };
        exigir_mesmo_dono(&sessao.dono_pessoa, ator)?;
        Ok(sessao)
    }

    /// Lista sessões CDP da pessoa (usa `idx_nav_sess_cdp_dono`).
    pub async fn listar_sessoes_cdp_pessoa(
        &self,
        pessoa: &str,
        estado: Option<EstadoSessaoCdp>,
        ator: &AtorC7,
    ) -> Result<Vec<LinhaSessaoCdp>, ErroC7> {
        exigir_mesmo_dono(pessoa, ator)?;
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("listar_sessoes_cdp_pessoa.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;

        match estado {
            Some(est) => sqlx::query_as(
                "SELECT * FROM navegador_sessoes_cdp \
                  WHERE dono_pessoa = ?1 AND estado = ?2 \
                  ORDER BY iniciada_em DESC",
            )
            .bind(pessoa)
            .bind(est.as_str())
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_sessoes_cdp_pessoa.estado", e)),
            None => sqlx::query_as(
                "SELECT * FROM navegador_sessoes_cdp \
                  WHERE dono_pessoa = ?1 \
                  ORDER BY iniciada_em DESC",
            )
            .bind(pessoa)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_sessoes_cdp_pessoa.todos", e)),
        }
    }

    /// Lista sessões CDP de um perfil do titular (usa `idx_nav_sess_cdp_perfil`).
    pub async fn listar_sessoes_cdp_perfil(
        &self,
        perfil_id: &str,
        estado: Option<EstadoSessaoCdp>,
        ator: &AtorC7,
    ) -> Result<Vec<LinhaSessaoCdp>, ErroC7> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("listar_sessoes_cdp_perfil.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;
        let dono_opt: Option<String> =
            sqlx::query_scalar("SELECT pessoa FROM navegador_perfis WHERE id = ?1")
                .bind(perfil_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("listar_sessoes_cdp_perfil.perfil", e))?;
        let Some(dono) = dono_opt else {
            return Err(ErroC7::nao_encontrado(
                ERRO_NAO_ENCONTRADO,
                "Perfil de navegador não encontrado.",
            ));
        };
        exigir_mesmo_dono(&dono, ator)?;

        match estado {
            Some(est) => sqlx::query_as(
                "SELECT * FROM navegador_sessoes_cdp \
                  WHERE perfil_id = ?1 AND estado = ?2 \
                  ORDER BY iniciada_em DESC",
            )
            .bind(perfil_id)
            .bind(est.as_str())
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_sessoes_cdp_perfil.estado", e)),
            None => sqlx::query_as(
                "SELECT * FROM navegador_sessoes_cdp \
                  WHERE perfil_id = ?1 \
                  ORDER BY iniciada_em DESC",
            )
            .bind(perfil_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_sessoes_cdp_perfil.todos", e)),
        }
    }

    pub async fn alterar_modo_controle_cdp(
        &self,
        sessao_id: &str,
        modo: ModoControle,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<LinhaSessaoCdp, ErroC7> {
        let sessao = tx_imediata!(&self.pool_nucleo, |conn| {
            let _ = carregar_e_autorizar_conta_conn(
                conn,
                ator,
                RequisitoAuthC7::INTERATIVO_CDP_PESSOA,
                None,
            )
            .await?;
            let opt: Option<LinhaSessaoCdp> =
                sqlx::query_as("SELECT * FROM navegador_sessoes_cdp WHERE id = ?1")
                    .bind(sessao_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("alterar_modo_controle_cdp.select", e))?;
            let Some(atual) = opt else {
                return Err(ErroC7::nao_encontrado(
                    ERRO_NAO_ENCONTRADO,
                    "Sessão CDP não encontrada.",
                ));
            };
            exigir_mesmo_dono(&atual.dono_pessoa, ator)?;
            if atual.estado == EstadoSessaoCdp::Encerrada {
                return Err(ErroC7::conflito(
                    ERRO_SESSAO_CDP_ENCERRADA,
                    "Sessão CDP já encerrada não aceita mudança de modo de controle.",
                )
                .com_regra("C7-08.2"));
            }
            let no_id_perfil: Option<String> =
                sqlx::query_scalar("SELECT no_id FROM navegador_perfis WHERE id = ?1")
                    .bind(&atual.perfil_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("alterar_modo_controle_cdp.perfil_no", e))?
                    .flatten();
            if let Some(no_id) = no_id_perfil.as_deref() {
                validar_isolamento_a7_conn(conn, &ator.pessoa, no_id).await?;
            }

            sqlx::query(
                "UPDATE navegador_sessoes_cdp \
                    SET modo_controle = ?1, ultima_entrada_em = ?2 \
                  WHERE id = ?3 AND estado != 'encerrada'",
            )
            .bind(modo_controle_str(modo))
            .bind(agora_s)
            .bind(sessao_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("alterar_modo_controle_cdp.update", e))?;

            let atualizada: LinhaSessaoCdp =
                sqlx::query_as("SELECT * FROM navegador_sessoes_cdp WHERE id = ?1")
                    .bind(sessao_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("alterar_modo_controle_cdp.reload", e))?;

            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                SubsistemaAuditoriaC7::CdpAoVivo,
                "sessao_cdp_modo",
                sessao_id,
                "",
                ResultadoAuditoriaC7::Ok,
                &format!("modo_controle={}", modo_controle_str(modo)),
                agora_s,
            )
            .await?;

            let _ = enfileirar_evento_c7_outbox_conn(
                conn,
                &ator.pessoa,
                atualizada.area_id.as_deref().unwrap_or(""),
                no_id_perfil.as_deref().unwrap_or(""),
                &atualizada.id,
                "navegador.sessao_estado",
                &json!({
                    "perfil_id": &atualizada.perfil_id,
                    "sessao_nav": &atualizada.id,
                    "estado": atualizada.estado.as_str(),
                    "modo_controle": modo_controle_str(atualizada.modo_controle),
                }),
                &formatar_iso8601_utc(agora_s),
                agora_s,
                true,
            )
            .await?;

            Ok(atualizada)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(sessao)
    }

    pub async fn encerrar_sessao_cdp(
        &self,
        sessao_id: &str,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<LinhaSessaoCdp, ErroC7> {
        let sessao = tx_imediata!(&self.pool_nucleo, |conn| {
            let _ =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ESCRITA_PESSOA, None)
                    .await?;
            let opt: Option<LinhaSessaoCdp> =
                sqlx::query_as("SELECT * FROM navegador_sessoes_cdp WHERE id = ?1")
                    .bind(sessao_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("encerrar_sessao_cdp.select", e))?;
            let Some(atual) = opt else {
                return Err(ErroC7::nao_encontrado(
                    ERRO_NAO_ENCONTRADO,
                    "Sessão CDP não encontrada.",
                ));
            };
            exigir_mesmo_dono(&atual.dono_pessoa, ator)?;
            if atual.estado == EstadoSessaoCdp::Encerrada {
                return Err(ErroC7::conflito(
                    ERRO_SESSAO_CDP_ENCERRADA,
                    "Sessão CDP já encerrada.",
                )
                .com_regra("C7-08.1"));
            }

            sqlx::query(
                "UPDATE navegador_sessoes_cdp \
                    SET estado = 'encerrada', fps_alvo = 0, assinantes_qtd = 0, encerrada_em = ?1 \
                  WHERE id = ?2 AND estado != 'encerrada'",
            )
            .bind(agora_s)
            .bind(sessao_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("encerrar_sessao_cdp.update", e))?;

            let encerrada: LinhaSessaoCdp =
                sqlx::query_as("SELECT * FROM navegador_sessoes_cdp WHERE id = ?1")
                    .bind(sessao_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("encerrar_sessao_cdp.reload", e))?;

            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                SubsistemaAuditoriaC7::CdpAoVivo,
                "sessao_cdp_encerrar",
                sessao_id,
                "",
                ResultadoAuditoriaC7::Ok,
                "estado=encerrada",
                agora_s,
            )
            .await?;

            let _ = enfileirar_evento_c7_outbox_conn(
                conn,
                &ator.pessoa,
                encerrada.area_id.as_deref().unwrap_or(""),
                "",
                &encerrada.id,
                "navegador.sessao_estado",
                &json!({
                    "perfil_id": &encerrada.perfil_id,
                    "sessao_nav": &encerrada.id,
                    "estado": encerrada.estado.as_str(),
                    "modo_controle": modo_controle_str(encerrada.modo_controle),
                }),
                &formatar_iso8601_utc(agora_s),
                agora_s,
                true,
            )
            .await?;

            Ok(encerrada)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(sessao)
    }

    /// Expira sessões CDP vencidas usando índice parcial `idx_nav_sess_cdp_expira` e emite
    /// `navegador.sessao_estado` por linha na mesma transação `BEGIN IMMEDIATE`.
    pub async fn expirar_sessoes_cdp_vencidas(&self, agora_s: i64) -> Result<u64, ErroC7> {
        let hora_iso = formatar_iso8601_utc(agora_s);
        tx_imediata!(&self.pool_nucleo, |conn| {
            let rows = sqlx::query(
                "UPDATE navegador_sessoes_cdp \
                    SET estado = 'encerrada', fps_alvo = 0, assinantes_qtd = 0, encerrada_em = ?1 \
                  WHERE estado != 'encerrada' AND expira_em <= ?1 \
                 RETURNING id, perfil_id, dono_pessoa, area_id, modo_controle, estado",
            )
            .bind(agora_s)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("expirar_sessoes_cdp_vencidas", e))?;

            for r in &rows {
                let id: String = sqlx::Row::try_get(r, "id")
                    .map_err(|e| mapear_erro_sqlite("expirar_sessoes_cdp_vencidas.id", e))?;
                let perfil_id: String = sqlx::Row::try_get(r, "perfil_id")
                    .map_err(|e| mapear_erro_sqlite("expirar_sessoes_cdp_vencidas.perfil_id", e))?;
                let dono_pessoa: String = sqlx::Row::try_get(r, "dono_pessoa").map_err(|e| {
                    mapear_erro_sqlite("expirar_sessoes_cdp_vencidas.dono_pessoa", e)
                })?;
                let area_id: Option<String> = sqlx::Row::try_get(r, "area_id")
                    .map_err(|e| mapear_erro_sqlite("expirar_sessoes_cdp_vencidas.area_id", e))?;
                let modo_controle: String =
                    sqlx::Row::try_get(r, "modo_controle").map_err(|e| {
                        mapear_erro_sqlite("expirar_sessoes_cdp_vencidas.modo_controle", e)
                    })?;
                let estado: String = sqlx::Row::try_get(r, "estado")
                    .map_err(|e| mapear_erro_sqlite("expirar_sessoes_cdp_vencidas.estado", e))?;

                let _ = enfileirar_evento_c7_outbox_conn(
                    conn,
                    &dono_pessoa,
                    area_id.as_deref().unwrap_or(""),
                    "",
                    &id,
                    "navegador.sessao_estado",
                    &json!({
                        "perfil_id": perfil_id,
                        "sessao_nav": id,
                        "estado": estado,
                        "modo_controle": modo_controle,
                    }),
                    &hora_iso,
                    agora_s,
                    true,
                )
                .await?;
            }

            Ok(u64::try_from(rows.len()).unwrap_or(0))
        })
    }

    /// Purga por retenção de sessões CDP encerradas (`purga_liberada = 1` + `DELETE` em `BEGIN IMMEDIATE`).
    pub async fn purgar_sessoes_cdp_encerradas(
        &self,
        encerradas_antes_de: i64,
        limite: u32,
    ) -> Result<u64, ErroC7> {
        let lim = i64::from(limite.clamp(1, 500));
        tx_imediata!(&self.pool_nucleo, |conn| {
            let ids: Vec<String> = sqlx::query_scalar(
                "SELECT id FROM navegador_sessoes_cdp \
                  WHERE estado = 'encerrada' AND encerrada_em <= ?1 \
                  ORDER BY encerrada_em ASC \
                  LIMIT ?2",
            )
            .bind(encerradas_antes_de)
            .bind(lim)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("purgar_sessoes_cdp_encerradas.listar", e))?;

            let mut removidas = 0u64;
            for id in ids {
                sqlx::query("UPDATE navegador_sessoes_cdp SET purga_liberada = 1 WHERE id = ?1")
                    .bind(&id)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("purgar_sessoes_cdp_encerradas.liberar", e))?;
                let r = sqlx::query("DELETE FROM navegador_sessoes_cdp WHERE id = ?1")
                    .bind(&id)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("purgar_sessoes_cdp_encerradas.delete", e))?;
                removidas = removidas.saturating_add(r.rows_affected());
            }
            Ok(removidas)
        })
    }

    // ── Bloco D: `proxy_warp_config`, `proxy_warp_ajudante_ops`, `proxy_sondas_hist` ────────

    /// Garante a existência do singleton `proxy_warp_config (id = 1)` via `ON CONFLICT(id) DO NOTHING`.
    pub async fn garantir_config_warp(&self, agora_s: i64) -> Result<LinhaProxyWarpConfig, ErroC7> {
        tx_imediata!(&self.pool_nucleo, |conn| {
            let def = ConfigWarp::default();
            let etag = calcular_etag_warp(
                def.habilitado,
                &def.bind_host,
                def.bind_porta,
                EstadoWarp::Desligado,
                &def.url_sonda,
                def.intervalo_sonda_s,
                "",
                "",
                0,
                None,
                None,
                None,
                agora_s,
            );
            sqlx::query(
                "INSERT INTO proxy_warp_config (id, etag, atualizado_em) \
                 VALUES (1, ?1, ?2) \
                 ON CONFLICT(id) DO NOTHING",
            )
            .bind(&etag)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("garantir_config_warp.insert", e))?;

            sqlx::query_as("SELECT * FROM proxy_warp_config WHERE id = 1")
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("garantir_config_warp.select", e))
        })
    }

    /// Leitura administrativa completa de `proxy_warp_config` (`so_apps` e não-admin barrados).
    pub async fn obter_config_warp_admin(
        &self,
        ator: &AtorC7,
    ) -> Result<LinhaProxyWarpConfig, ErroC7> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("obter_config_warp_admin.acquire", e))?;
        let info =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;
        if info.papel != "administrador" || ator.papel != PapelContaC7::Administrador {
            return Err(ErroC7::proibido(
                ERRO_REQUER_ADMIN_N3,
                "Leitura completa da configuração WARP é restrita a administradores.",
            )
            .com_regra("C7-15"));
        }
        let opt: Option<LinhaProxyWarpConfig> =
            sqlx::query_as("SELECT * FROM proxy_warp_config WHERE id = 1")
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("obter_config_warp_admin.select", e))?;
        opt.ok_or_else(|| {
            ErroC7::nao_encontrado(ERRO_NAO_ENCONTRADO, "Configuração WARP não inicializada.")
        })
    }

    /// Leitura sanitizada para membros (`C7-15`: oculta IPs e detalhes administrativos; `so_apps` → 403).
    pub async fn obter_resumo_warp_membro(
        &self,
        ator: &AtorC7,
    ) -> Result<ResumoEstadoWarpMembro, ErroC7> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("obter_resumo_warp_membro.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;

        let opt: Option<LinhaProxyWarpConfig> =
            sqlx::query_as("SELECT * FROM proxy_warp_config WHERE id = 1")
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("obter_resumo_warp_membro.select", e))?;
        match opt {
            Some(c) => Ok(ResumoEstadoWarpMembro {
                habilitado: c.habilitado,
                estado: c.estado,
                latencia_ms: c.latencia_ms,
                ultima_sonda_em: c.ultima_sonda_em,
            }),
            None => Ok(ResumoEstadoWarpMembro {
                habilitado: false,
                estado: EstadoWarp::Desligado,
                latencia_ms: None,
                ultima_sonda_em: None,
            }),
        }
    }

    /// Atualiza `proxy_warp_config` exigindo administrador + pessoa + aparelho admin + Nível 3,
    /// validando `bind_host` estritamente loopback (`127.0.0.1` | `::1`), com CAS otimista em
    /// `etag_base` (`ON CONFLICT(id) DO UPDATE`, zero `INSERT OR REPLACE`).
    pub async fn atualizar_config_warp(
        &self,
        entrada: &EntradaAtualizarConfigWarp,
        ator: &AtorC7,
        desafio_n3_hash: &str,
        agora_s: i64,
    ) -> Result<LinhaProxyWarpConfig, ErroC7> {
        validar_config_warp(&entrada.config)?;
        // Recalcula internamente o hash canônico da operação (padrão C6-09.3):
        // impede reuso de desafio N3 emitido para outra ação ou com parâmetros divergentes.
        let hash_canonico = hash_acao_n3_config_warp(&entrada.config);
        if desafio_n3_hash != hash_canonico {
            return Err(ErroC7::proibido(
                ERRO_REQUER_ADMIN_N3,
                "Hash Nível 3 divergente do hash canônico da configuração WARP.",
            )
            .com_regra("C7-15"));
        }

        let atualizada = tx_imediata!(&self.pool_nucleo, |conn| {
            let _ = carregar_e_autorizar_conta_conn(
                conn,
                ator,
                RequisitoAuthC7::ADMIN_NIVEL3,
                Some(DesafioNivel3C7 {
                    id: &entrada.desafio_n3_id,
                    acao_codigo: ACAO_N3_WARP_ATUALIZAR_CONFIG,
                    hash_sha256: &hash_canonico,
                    agora_s,
                }),
            )
            .await?;

            gravar_config_warp_conn(conn, entrada, &ator.pessoa, "", agora_s).await
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(atualizada)
    }

    /// Variante de [`Self::atualizar_config_warp`] com a prova de Nível 3 **já conferida e
    /// queimada pelo `servico`** (Z12a item 6): não recalcula hash próprio (o do C3 é sobre
    /// `{acao, alvo}`). A rota cria o desafio com `acao = ACAO_N3_WARP_ATUALIZAR_CONFIG`
    /// (`c7.warp.atualizar_config`) e um `alvo` que contenha a configuração pedida. Aqui:
    /// valida a configuração, confere e queima o desafio (ver [`autorizar_admin_com_prova_conn`]),
    /// grava com o mesmo CAS em `etag_base` e audita com `desafio_id` e `acao_hash`.
    /// `entrada.desafio_n3_id` é ignorado (vale `prova.desafio_id`).
    pub async fn atualizar_config_warp_com_prova(
        &self,
        entrada: &EntradaAtualizarConfigWarp,
        ator: &AtorC7,
        prova: &ProvaNivel3C7,
        agora_s: i64,
    ) -> Result<LinhaProxyWarpConfig, ErroC7> {
        validar_config_warp(&entrada.config)?;
        let atualizada = tx_imediata!(&self.pool_nucleo, |conn| {
            let prova =
                autorizar_admin_com_prova_conn(conn, ator, prova, ACAO_N3_WARP_ATUALIZAR_CONFIG)
                    .await?;
            let sufixo = sufixo_auditoria_prova(&prova);
            gravar_config_warp_conn(conn, entrada, &ator.pessoa, &sufixo, agora_s).await
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(atualizada)
    }

    /// Processa uma sonda real do vigia WARP (`C7-14.1`/`C7-14.2`):
    /// - avalia vazamento de IP via [`avaliar_sonda_warp`] e decide recuperação via
    ///   [`decidir_recuperacao_warp`];
    /// - atualiza `proxy_warp_config` + enfileira auditoria em `servico_auditoria_outbox` na
    ///   mesma transação `BEGIN IMMEDIATE` em `nucleo.db`;
    /// - grava best-effort em `eventos.db::proxy_sondas_hist` e drena auditoria **sem jamais
    ///   propagar `?` de `eventos.db` após `COMMIT` em `nucleo.db`**.
    pub async fn registrar_sonda_warp(
        &self,
        amostra: &AmostraSondaWarp,
        ips_proprios_host: &[IpAddr],
        reiniciou_neste_ciclo_falha: bool,
        erro_sanitizado: &str,
        agora_s: i64,
    ) -> Result<ResultadoSondaPersistida, ErroC7> {
        let sonda = avaliar_sonda_warp(amostra, ips_proprios_host);
        let ip_saida_str = amostra
            .ultimo_ip_saida
            .as_deref()
            .map(|s| truncar_utf8_bytes(s.trim(), 64))
            .unwrap_or_default();
        let ip_host_str = amostra
            .ip_direto_host
            .as_deref()
            .map(|s| truncar_utf8_bytes(s.trim(), 64))
            .unwrap_or_default();
        let erro_limpo = truncar_utf8_bytes(erro_sanitizado, 300);

        let (config, decisao_vigia) = tx_imediata!(&self.pool_nucleo, |conn| {
            sqlx::query(
                "INSERT INTO proxy_warp_config (id, atualizado_em) VALUES (1, ?1) \
                 ON CONFLICT(id) DO NOTHING",
            )
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("registrar_sonda_warp.seed", e))?;

            let atual: LinhaProxyWarpConfig =
                sqlx::query_as("SELECT * FROM proxy_warp_config WHERE id = 1")
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("registrar_sonda_warp.select", e))?;

            let vigia_ant = EstadoVigiaWarp {
                falhas_seguidas: atual.falhas_seguidas,
                reiniciou_neste_ciclo_falha,
                ultimo_reinicio_em: atual.ultimo_reinicio_em,
                ultimo_recadastro_em: atual.ultimo_recadastro_em,
                intervalo_sonda_base_s: atual.intervalo_sonda_s,
            };
            let decisao = decidir_recuperacao_warp(&vigia_ant, &sonda, agora_s);

            let novo_etag = calcular_etag_warp(
                atual.habilitado,
                &atual.bind_host,
                atual.bind_porta,
                decisao.estado,
                &atual.url_sonda,
                atual.intervalo_sonda_s,
                &ip_saida_str,
                &ip_host_str,
                decisao.falhas_seguidas,
                atual.ultimo_reinicio_em,
                atual.ultimo_recadastro_em,
                Some(agora_s),
                agora_s,
            );

            sqlx::query(
                "UPDATE proxy_warp_config \
                    SET estado = ?1, ultimo_ip_saida = ?2, ip_direto_host = ?3, \
                        latencia_ms = ?4, falhas_seguidas = ?5, ultima_sonda_em = ?6, \
                        etag = ?7, atualizado_em = ?6 \
                  WHERE id = 1",
            )
            .bind(estado_warp_str(decisao.estado))
            .bind(&ip_saida_str)
            .bind(&ip_host_str)
            .bind(amostra.latencia_ms.map(i64::from))
            .bind(i64::from(decisao.falhas_seguidas))
            .bind(agora_s)
            .bind(&novo_etag)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("registrar_sonda_warp.update", e))?;

            let atualizado: LinhaProxyWarpConfig =
                sqlx::query_as("SELECT * FROM proxy_warp_config WHERE id = 1")
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("registrar_sonda_warp.reload", e))?;

            let res_aud = if sonda.vazamento_detectado {
                ResultadoAuditoriaC7::Negado
            } else if decisao.estado == EstadoWarp::Saudavel {
                ResultadoAuditoriaC7::Ok
            } else {
                ResultadoAuditoriaC7::Erro
            };
            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                "sistema:vigia_warp",
                SubsistemaAuditoriaC7::ProxyWarp,
                "warp_sonda",
                "proxy_warp_config:1",
                "",
                res_aud,
                &format!(
                    "estado={} falhas={} vazamento={}",
                    estado_warp_str(decisao.estado),
                    decisao.falhas_seguidas,
                    sonda.vazamento_detectado
                ),
                agora_s,
            )
            .await?;

            let _ = enfileirar_evento_c7_outbox_conn(
                conn,
                "",
                "",
                "",
                "",
                "proxy.warp_estado",
                &json!({
                    "estado": estado_warp_str(decisao.estado),
                    "vazamento_detectado": sonda.vazamento_detectado,
                    "latencia_ms": atualizado.latencia_ms,
                }),
                &formatar_iso8601_utc(agora_s),
                agora_s,
                true,
            )
            .await?;

            Ok((atualizado, decisao))
        })?;

        // Best-effort em `eventos.db` após `COMMIT` em `nucleo.db`: nunca propaga `?`.
        let estado_hist = match decisao_vigia.estado {
            EstadoWarp::Saudavel => "saudavel",
            EstadoWarp::VazamentoIp => "vazamento_ip",
            EstadoWarp::Indisponivel => "indisponivel",
            EstadoWarp::Degradado | EstadoWarp::Desligado | EstadoWarp::Iniciando => "degradado",
        };
        let acao_hist = AcaoRecuperacaoSondaHist::de_decisao_vigia(decisao_vigia.acao);
        let _ = self
            .gravar_sonda_warp_hist(
                estado_hist,
                &ip_saida_str,
                &ip_host_str,
                sonda.vazamento_detectado,
                amostra.latencia_ms,
                acao_hist,
                &erro_limpo,
                agora_s,
            )
            .await;
        let _ = self.drenar_auditoria_outbox(64).await;

        Ok(ResultadoSondaPersistida {
            config,
            sonda,
            decisao_vigia,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn gravar_sonda_warp_hist(
        &self,
        estado: &str,
        ip_saida: &str,
        ip_direto_host: &str,
        vazamento_detectado: bool,
        latencia_ms: Option<u32>,
        acao_recuperacao: AcaoRecuperacaoSondaHist,
        erro_sanitizado: &str,
        em_s: i64,
    ) -> Result<i64, ErroC7> {
        let erro_limpo = truncar_utf8_bytes(erro_sanitizado, 300);
        tx_imediata!(&self.pool_eventos, |conn| {
            let row = sqlx::query(
                "INSERT INTO proxy_sondas_hist \
                    (estado, ip_saida, ip_direto_host, vazamento_detectado, latencia_ms, \
                     acao_recuperacao, erro_sanitizado, em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                 RETURNING id",
            )
            .bind(estado)
            .bind(truncar_utf8_bytes(ip_saida, 64))
            .bind(truncar_utf8_bytes(ip_direto_host, 64))
            .bind(i64::from(vazamento_detectado))
            .bind(latencia_ms.map(i64::from))
            .bind(acao_recuperacao.as_str())
            .bind(&erro_limpo)
            .bind(em_s)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("gravar_sonda_warp_hist.insert", e))?;
            sqlx::Row::try_get(&row, "id")
                .map_err(|e| mapear_erro_sqlite("gravar_sonda_warp_hist.id", e))
        })
    }

    /// Lista histórico de sondas WARP em `eventos.db` (usa `idx_proxy_sondas_em`).
    pub async fn listar_sondas_warp_hist(
        &self,
        limite: u32,
    ) -> Result<Vec<LinhaSondaWarpHist>, ErroC7> {
        let lim = i64::from(limite.clamp(1, 500));
        sqlx::query_as("SELECT * FROM proxy_sondas_hist ORDER BY em DESC LIMIT ?1")
            .bind(lim)
            .fetch_all(&self.pool_eventos)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_sondas_warp_hist", e))
    }

    /// Purga histórico de sondas WARP acima da retenção de `14 dias` (`idx_proxy_sondas_em`).
    pub async fn purgar_sondas_warp_hist(&self, antes_de: i64) -> Result<u64, ErroC7> {
        tx_imediata!(&self.pool_eventos, |conn| {
            let res = sqlx::query("DELETE FROM proxy_sondas_hist WHERE em < ?1")
                .bind(antes_de)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("purgar_sondas_warp_hist", e))?;
            Ok(res.rows_affected())
        })
    }

    /// Registra operação tipada do `ajudante` (`C7-13.2`, emenda `C3-29`/`C3-31`) em
    /// `proxy_warp_ajudante_ops`, atualizando os cooldowns soberanos em `proxy_warp_config`
    /// atomicamente em `BEGIN IMMEDIATE`.
    pub async fn registrar_operacao_ajudante_warp(
        &self,
        entrada: &EntradaOperacaoAjudanteC7,
        ator: Option<&AtorC7>,
        agora_s: i64,
    ) -> Result<LinhaOperacaoAjudanteWarp, ErroC7> {
        if !(16..=128).contains(&entrada.id_operacao.len()) {
            return Err(ErroC7::entrada_invalida(
                ERRO_PROXY_CONFIG_INVALIDA,
                "id_operacao deve ter entre 16 e 128 bytes.",
            )
            .com_regra("C7-13.2"));
        }

        let op_salva = tx_imediata!(&self.pool_nucleo, |conn| {
            let cfg = carregar_cfg_warp_semeada_conn(conn, agora_s).await?;

            let (solicitante_pessoa, hash_n3_verificado) = match entrada.origem_autorizacao {
                OrigemAutorizacao::Nivel3Direto => {
                    let Some(ator_ref) = ator else {
                        return Err(ErroC7::proibido(
                            ERRO_REQUER_ADMIN_N3,
                            "Origem nivel3_direto exige ator administrador autenticado.",
                        )
                        .com_regra("C7-13.2"));
                    };
                    let Some(n3_id) = entrada.desafio_n3_id.as_deref() else {
                        return Err(ErroC7::proibido(
                            ERRO_REQUER_ADMIN_N3,
                            "Origem nivel3_direto exige desafio_n3_id válido em auth_desafios.",
                        )
                        .com_regra("C7-13.2"));
                    };
                    // Recalcula o hash canônico internamente (padrão C6-09.3) e bloqueia divergência.
                    let hash_canonico = hash_acao_n3_operacao_ajudante(&entrada.operacao);
                    if let Some(h_informado) = entrada.desafio_n3_hash.as_deref()
                        && h_informado != hash_canonico
                    {
                        return Err(ErroC7::proibido(
                            ERRO_REQUER_ADMIN_N3,
                            "desafio_n3_hash diverge do hash canônico da operação do ajudante.",
                        )
                        .com_regra("C7-13.2"));
                    }
                    let _ = carregar_e_autorizar_conta_conn(
                        conn,
                        ator_ref,
                        RequisitoAuthC7::ADMIN_NIVEL3,
                        Some(DesafioNivel3C7 {
                            id: n3_id,
                            acao_codigo: ACAO_N3_WARP_AJUDANTE_OP,
                            hash_sha256: &hash_canonico,
                            agora_s,
                        }),
                    )
                    .await?;
                    (Some(ator_ref.pessoa.clone()), Some(hash_canonico))
                }
                OrigemAutorizacao::VigiaSaudeWarp => (None, None),
            };

            gravar_operacao_ajudante_conn(
                conn,
                entrada,
                &cfg,
                solicitante_pessoa,
                entrada.desafio_n3_id.as_deref(),
                hash_n3_verificado,
                agora_s,
            )
            .await
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(op_salva)
    }

    /// Variante de [`Self::registrar_operacao_ajudante_warp`] para a origem `nivel3_direto` com a
    /// prova **já conferida e queimada pelo `servico`** (Z12a item 6): não recalcula o hash
    /// próprio da operação. A rota cria o desafio com `acao = ACAO_N3_WARP_AJUDANTE_OP`
    /// (`c7.warp.ajudante_op`) e um `alvo` com a operação pedida. Aqui: exige
    /// `entrada.origem_autorizacao == nivel3_direto` (o vigia segue na função antiga, sem ator),
    /// confere e queima o desafio ([`autorizar_admin_com_prova_conn`]) e grava
    /// `desafio_n3_id = prova.desafio_id`, `desafio_n3_hash = prova.acao_hash` na operação.
    /// `entrada.desafio_n3_id` e `entrada.desafio_n3_hash` são ignorados.
    pub async fn registrar_operacao_ajudante_warp_com_prova(
        &self,
        entrada: &EntradaOperacaoAjudanteC7,
        ator: &AtorC7,
        prova: &ProvaNivel3C7,
        agora_s: i64,
    ) -> Result<LinhaOperacaoAjudanteWarp, ErroC7> {
        if !(16..=128).contains(&entrada.id_operacao.len()) {
            return Err(ErroC7::entrada_invalida(
                ERRO_PROXY_CONFIG_INVALIDA,
                "id_operacao deve ter entre 16 e 128 bytes.",
            )
            .com_regra("C7-13.2"));
        }
        if entrada.origem_autorizacao != OrigemAutorizacao::Nivel3Direto {
            return Err(ErroC7::entrada_invalida(
                ERRO_PROXY_CONFIG_INVALIDA,
                "Operação com prova de Nível 3 exige origem nivel3_direto.",
            )
            .com_regra("C7-13.2"));
        }

        let op_salva = tx_imediata!(&self.pool_nucleo, |conn| {
            let cfg = carregar_cfg_warp_semeada_conn(conn, agora_s).await?;
            let prova =
                autorizar_admin_com_prova_conn(conn, ator, prova, ACAO_N3_WARP_AJUDANTE_OP).await?;
            gravar_operacao_ajudante_conn(
                conn,
                entrada,
                &cfg,
                Some(ator.pessoa.clone()),
                Some(prova.desafio_id.as_str()),
                Some(prova.acao_hash.clone()),
                agora_s,
            )
            .await
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(op_salva)
    }

    pub async fn concluir_operacao_ajudante_warp(
        &self,
        id_operacao: &str,
        estado: EstadoOperacaoAjudante,
        resumo_sanitizado: &str,
        agora_s: i64,
    ) -> Result<LinhaOperacaoAjudanteWarp, ErroC7> {
        if estado == EstadoOperacaoAjudante::Pendente {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "concluir_operacao_ajudante_warp exige estado terminal (concluida, recusada ou falhou).",
            ));
        }
        let resumo_limpo = truncar_utf8_bytes(resumo_sanitizado, 400);
        tx_imediata!(&self.pool_nucleo, |conn| {
            let res = sqlx::query(
                "UPDATE proxy_warp_ajudante_ops \
                    SET estado = ?1, resumo_sanitizado = ?2, concluido_em = ?3 \
                  WHERE id_operacao = ?4 AND estado = 'pendente'",
            )
            .bind(estado.as_str())
            .bind(&resumo_limpo)
            .bind(agora_s)
            .bind(id_operacao)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("concluir_operacao_ajudante_warp.update", e))?;
            if res.rows_affected() == 0 {
                return Err(ErroC7::conflito(
                    ERRO_CONFLITO,
                    "Operação do ajudante inexistente ou já concluída.",
                ));
            }
            sqlx::query_as("SELECT * FROM proxy_warp_ajudante_ops WHERE id_operacao = ?1")
                .bind(id_operacao)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("concluir_operacao_ajudante_warp.reload", e))
        })
    }

    /// Lista operações recentes do ajudante WARP (admin-only; usa `idx_warp_aj_ops_criado`).
    pub async fn listar_operacoes_ajudante_warp(
        &self,
        limite: u32,
        ator: &AtorC7,
    ) -> Result<Vec<LinhaOperacaoAjudanteWarp>, ErroC7> {
        let lim = i64::from(limite.clamp(1, 200));
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("listar_operacoes_ajudante_warp.acquire", e))?;
        let info =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;
        if info.papel != "administrador" || ator.papel != PapelContaC7::Administrador {
            return Err(ErroC7::proibido(
                ERRO_REQUER_ADMIN_N3,
                "Histórico de operações do ajudante WARP é restrito a administradores.",
            )
            .com_regra("C7-15"));
        }
        sqlx::query_as("SELECT * FROM proxy_warp_ajudante_ops ORDER BY criado_em DESC LIMIT ?1")
            .bind(lim)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_operacoes_ajudante_warp.select", e))
    }
}

impl RepositorioC7 {
    // ── Bloco E: `navegador_rotas_saida` (`C7-14.3`, `C7-15`) ───────────────────────────────

    /// Cria ou atualiza uma regra pessoal em `navegador_rotas_saida` via `ON CONFLICT DO UPDATE`
    /// (zero `INSERT OR REPLACE`), validando domínio registrável `eTLD+1` e isolamento `A7`.
    pub async fn salvar_rota_saida(
        &self,
        entrada: &EntradaRotaSaida,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<LinhaRotaSaida, ErroC7> {
        let dom = normalizar_dominio_alvo_pc(&entrada.dominio)?;
        if entrada.preferencia == PreferenciaRotaSaida::Pc && entrada.no_id.is_none() {
            return Err(ErroC7::entrada_invalida(
                ERRO_PROXY_CONFIG_INVALIDA,
                "Preferência 'pc' em navegador_rotas_saida exige no_id.",
            )
            .com_regra("C7-14.3"));
        }

        let rota = tx_imediata!(&self.pool_nucleo, |conn| {
            let _ =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ESCRITA_PESSOA, None)
                    .await?;
            if let Some(no_id) = entrada.no_id.as_deref() {
                validar_isolamento_a7_conn(conn, &ator.pessoa, no_id).await?;
            }

            sqlx::query(
                "INSERT INTO navegador_rotas_saida \
                    (pessoa, dominio_registravel, preferencia, no_id, exigir_proxy, \
                     incluir_subdominios, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7) \
                 ON CONFLICT(pessoa, dominio_registravel) DO UPDATE SET \
                    preferencia         = excluded.preferencia, \
                    no_id               = excluded.no_id, \
                    exigir_proxy        = excluded.exigir_proxy, \
                    incluir_subdominios = excluded.incluir_subdominios, \
                    atualizado_em       = excluded.atualizado_em",
            )
            .bind(&ator.pessoa)
            .bind(&dom)
            .bind(preferencia_rota_str(entrada.preferencia))
            .bind(&entrada.no_id)
            .bind(i64::from(entrada.exigir_proxy))
            .bind(i64::from(entrada.incluir_subdominios))
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("salvar_rota_saida.upsert", e))?;

            let salva: LinhaRotaSaida = sqlx::query_as(
                "SELECT * FROM navegador_rotas_saida \
                  WHERE pessoa = ?1 AND dominio_registravel = ?2",
            )
            .bind(&ator.pessoa)
            .bind(&dom)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("salvar_rota_saida.select", e))?;

            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                SubsistemaAuditoriaC7::ProxyWarp,
                "rota_saida_salvar",
                &dom,
                &dom,
                ResultadoAuditoriaC7::Ok,
                &format!(
                    "preferencia={} exigir_proxy={}",
                    preferencia_rota_str(entrada.preferencia),
                    entrada.exigir_proxy
                ),
                agora_s,
            )
            .await?;

            Ok(salva)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(rota)
    }

    /// Lista rotas de saída da pessoa (usa `idx_nav_rotas_pessoa`).
    pub async fn listar_rotas_saida(
        &self,
        pessoa: &str,
        ator: &AtorC7,
    ) -> Result<Vec<LinhaRotaSaida>, ErroC7> {
        exigir_mesmo_dono(pessoa, ator)?;
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("listar_rotas_saida.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;

        sqlx::query_as(
            "SELECT * FROM navegador_rotas_saida WHERE pessoa = ?1 ORDER BY dominio_registravel ASC",
        )
        .bind(pessoa)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("listar_rotas_saida.select", e))
    }

    pub async fn remover_rota_saida(
        &self,
        dominio: &str,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<bool, ErroC7> {
        let dom = normalizar_dominio_alvo_pc(dominio)?;
        let removida = tx_imediata!(&self.pool_nucleo, |conn| {
            let _ =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ESCRITA_PESSOA, None)
                    .await?;
            let res = sqlx::query(
                "DELETE FROM navegador_rotas_saida WHERE pessoa = ?1 AND dominio_registravel = ?2",
            )
            .bind(&ator.pessoa)
            .bind(&dom)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("remover_rota_saida.delete", e))?;
            if res.rows_affected() > 0 {
                let _ = enfileirar_auditoria_c7_outbox_conn(
                    conn,
                    &ator.pessoa,
                    SubsistemaAuditoriaC7::ProxyWarp,
                    "rota_saida_remover",
                    &dom,
                    &dom,
                    ResultadoAuditoriaC7::Ok,
                    "removida=true",
                    agora_s,
                )
                .await?;
                Ok(true)
            } else {
                Ok(false)
            }
        })?;

        if removida {
            let _ = self.drenar_auditoria_outbox(64).await;
        }
        Ok(removida)
    }

    /// Resolve a saída efetiva para um host/URL combinando `navegador_rotas_saida`, estado real
    /// do WARP em `proxy_warp_config` e estado do PC pareado (`C7-14.3`).
    pub async fn resolver_rota_saida_pessoa(
        &self,
        host: &str,
        estado_pc: Option<&EstadoPcSaida>,
        ator: &AtorC7,
    ) -> Result<SaidaRotaEscolhida, ErroC7> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("resolver_rota_saida_pessoa.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;

        let linhas: Vec<LinhaRotaSaida> =
            sqlx::query_as("SELECT * FROM navegador_rotas_saida WHERE pessoa = ?1")
                .bind(&ator.pessoa)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("resolver_rota_saida_pessoa.rotas", e))?;

        let warp_estado: EstadoWarp =
            sqlx::query_scalar::<_, String>("SELECT estado FROM proxy_warp_config WHERE id = 1")
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("resolver_rota_saida_pessoa.warp", e))?
                .and_then(|s| conv_estado_warp(s).ok())
                .unwrap_or(EstadoWarp::Desligado);

        let rotas_dom: Vec<RotaSaidaPessoa> =
            linhas.iter().map(LinhaRotaSaida::para_dominio).collect();
        escolher_saida_rota(host, &rotas_dom, estado_pc, warp_estado)
    }

    // ── Bloco F: Proxy/Chrome do PC (`no_proxy_*`: PC-07, PC-08, PC-09, A7) ─────────────────

    pub async fn obter_preferencias_proxy_pc(
        &self,
        no_id: &str,
        ator: &AtorC7,
    ) -> Result<LinhaPreferenciasProxyPc, ErroC7> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("obter_preferencias_proxy_pc.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;
        validar_isolamento_a7_conn(&mut conn, &ator.pessoa, no_id).await?;

        let opt: Option<LinhaPreferenciasProxyPc> =
            sqlx::query_as("SELECT * FROM no_proxy_preferencias WHERE pessoa = ?1 AND no_id = ?2")
                .bind(&ator.pessoa)
                .bind(no_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("obter_preferencias_proxy_pc.select", e))?;

        Ok(opt.unwrap_or(LinhaPreferenciasProxyPc {
            pessoa: ator.pessoa.clone(),
            no_id: no_id.to_owned(),
            modo_navegador: ModoNavegadorPc::ListaSites,
            permitir_sem_perguntar: false,
            permitir_chrome_em_rotina: false,
            proxy_habilitado_no_pc: true,
            atualizado_em: 0,
        }))
    }

    pub async fn salvar_preferencias_proxy_pc(
        &self,
        no_id: &str,
        entrada: &EntradaPreferenciasProxyPc,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<LinhaPreferenciasProxyPc, ErroC7> {
        let prefs = tx_imediata!(&self.pool_nucleo, |conn| {
            let _ =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ESCRITA_PESSOA, None)
                    .await?;
            validar_isolamento_a7_conn(conn, &ator.pessoa, no_id).await?;

            let permitir_sem_perguntar_ant: Option<i64> = sqlx::query_scalar(
                "SELECT permitir_sem_perguntar FROM no_proxy_preferencias \
                  WHERE pessoa = ?1 AND no_id = ?2",
            )
            .bind(&ator.pessoa)
            .bind(no_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("salvar_preferencias_proxy_pc.anterior", e))?;

            sqlx::query(
                "INSERT INTO no_proxy_preferencias \
                    (pessoa, no_id, modo_navegador, permitir_sem_perguntar, \
                     permitir_chrome_em_rotina, proxy_habilitado_no_pc, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(pessoa, no_id) DO UPDATE SET \
                    modo_navegador            = excluded.modo_navegador, \
                    permitir_sem_perguntar    = excluded.permitir_sem_perguntar, \
                    permitir_chrome_em_rotina = excluded.permitir_chrome_em_rotina, \
                    proxy_habilitado_no_pc    = excluded.proxy_habilitado_no_pc, \
                    atualizado_em             = excluded.atualizado_em",
            )
            .bind(&ator.pessoa)
            .bind(no_id)
            .bind(entrada.modo_navegador.as_str())
            .bind(i64::from(entrada.permitir_sem_perguntar))
            .bind(i64::from(entrada.permitir_chrome_em_rotina))
            .bind(i64::from(entrada.proxy_habilitado_no_pc))
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("salvar_preferencias_proxy_pc.upsert", e))?;

            let salva: LinhaPreferenciasProxyPc = sqlx::query_as(
                "SELECT * FROM no_proxy_preferencias WHERE pessoa = ?1 AND no_id = ?2",
            )
            .bind(&ator.pessoa)
            .bind(no_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("salvar_preferencias_proxy_pc.reload", e))?;

            let desabilitou_sem_perguntar =
                permitir_sem_perguntar_ant == Some(1) && !entrada.permitir_sem_perguntar;
            if !entrada.proxy_habilitado_no_pc || desabilitou_sem_perguntar {
                let _ =
                    revogar_credenciais_no_pessoa_conn(conn, &ator.pessoa, no_id, agora_s).await?;
            }

            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                SubsistemaAuditoriaC7::ProxyPc,
                "proxy_pc_preferencias",
                no_id,
                "",
                ResultadoAuditoriaC7::Ok,
                &format!(
                    "sem_perguntar={} chrome_rotina={} habilitado={}",
                    entrada.permitir_sem_perguntar,
                    entrada.permitir_chrome_em_rotina,
                    entrada.proxy_habilitado_no_pc
                ),
                agora_s,
            )
            .await?;

            Ok(salva)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(prefs)
    }

    pub async fn criar_consentimento_proxy_pc(
        &self,
        entrada: &EntradaCriarConsentimentoPc,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<LinhaConsentimentoProxyPc, ErroC7> {
        if !(8..=64).contains(&entrada.id.len()) {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "id do consentimento deve ter entre 8 e 64 bytes.",
            )
            .com_regra("C7-26"));
        }
        let dom = normalizar_dominio_alvo_pc(&entrada.dominio)?;
        let tipo_ator_pc = match ator.tipo_ator {
            TipoAtorC7::Pessoa => TipoAtorPc::Pessoa,
            TipoAtorC7::Servico | TipoAtorC7::Extensao => TipoAtorPc::Servico,
        };
        let validada = validar_decisao_humana_pc(&EntradaDecisaoHumanaPc {
            tipo_ator: tipo_ator_pc,
            origem_pedido: OrigemSolicitacaoPc::ConversaHumana,
            origem_decisao: entrada.origem_decisao,
            decisao: entrada.decisao,
            conversa_id: entrada.conversa_id,
            ttl_desta_vez_s: entrada.ttl_desta_vez_s,
            agora: agora_s,
        })?;

        let cons = tx_imediata!(&self.pool_nucleo, |conn| {
            let _ =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ESCRITA_PESSOA, None)
                    .await?;
            validar_isolamento_a7_conn(conn, &ator.pessoa, &entrada.no_id).await?;

            if matches!(
                validada.decisao,
                DecisaoConsentimentoPc::Sempre | DecisaoConsentimentoPc::Negar
            ) {
                // Revoga consentimento permanente anterior ativo (sem usar DELETE nem INSERT OR REPLACE).
                sqlx::query(
                    "UPDATE no_proxy_consentimentos \
                        SET revogado_em = ?1, atualizado_em = ?1 \
                      WHERE pessoa = ?2 AND no_id = ?3 AND dominio_registravel = ?4 \
                        AND recurso = ?5 AND decisao IN ('sempre', 'negar') AND revogado_em IS NULL",
                )
                .bind(agora_s)
                .bind(&ator.pessoa)
                .bind(&entrada.no_id)
                .bind(&dom)
                .bind(recurso_pc_str(entrada.recurso))
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("criar_consentimento_proxy_pc.revogar_ant", e))?;
            }

            sqlx::query(
                "INSERT INTO no_proxy_consentimentos \
                    (id, pessoa, no_id, dominio_registravel, recurso, decisao, aprovado_por_ator, \
                     origem_decisao, conversa_id, expira_em, revogado_em, purga_liberada, \
                     criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pessoa', ?7, ?8, ?9, NULL, 0, ?10, ?10)",
            )
            .bind(&entrada.id)
            .bind(&ator.pessoa)
            .bind(&entrada.no_id)
            .bind(&dom)
            .bind(recurso_pc_str(entrada.recurso))
            .bind(decisao_pc_str(validada.decisao))
            .bind(origem_decisao_str(validada.origem_decisao))
            .bind(validada.conversa_id)
            .bind(validada.expira_em)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("criar_consentimento_proxy_pc.insert", e))?;

            let salvo: LinhaConsentimentoProxyPc =
                sqlx::query_as("SELECT * FROM no_proxy_consentimentos WHERE id = ?1")
                    .bind(&entrada.id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("criar_consentimento_proxy_pc.select", e))?;

            if validada.decisao == DecisaoConsentimentoPc::Negar {
                let _ =
                    revogar_credenciais_no_pessoa_conn(conn, &ator.pessoa, &entrada.no_id, agora_s)
                        .await?;
            }

            let sub = match entrada.recurso {
                RecursoPc::ProxyPc => SubsistemaAuditoriaC7::ProxyPc,
                RecursoPc::ChromePc => SubsistemaAuditoriaC7::ChromePc,
            };
            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                sub,
                "proxy_pc_consentimento_criar",
                &entrada.id,
                &dom,
                ResultadoAuditoriaC7::Ok,
                &format!(
                    "no={} recurso={} decisao={}",
                    entrada.no_id,
                    recurso_pc_str(entrada.recurso),
                    decisao_pc_str(validada.decisao)
                ),
                agora_s,
            )
            .await?;

            Ok(salvo)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(cons)
    }

    pub async fn listar_consentimentos_proxy_pc(
        &self,
        no_id: &str,
        incluir_revogados: bool,
        ator: &AtorC7,
    ) -> Result<Vec<LinhaConsentimentoProxyPc>, ErroC7> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("listar_consentimentos_proxy_pc.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;
        validar_isolamento_a7_conn(&mut conn, &ator.pessoa, no_id).await?;

        if incluir_revogados {
            sqlx::query_as(
                "SELECT * FROM no_proxy_consentimentos \
                  WHERE pessoa = ?1 AND no_id = ?2 \
                  ORDER BY criado_em DESC",
            )
            .bind(&ator.pessoa)
            .bind(no_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_consentimentos_proxy_pc.todos", e))
        } else {
            sqlx::query_as(
                "SELECT * FROM no_proxy_consentimentos \
                  WHERE pessoa = ?1 AND no_id = ?2 AND revogado_em IS NULL \
                  ORDER BY criado_em DESC",
            )
            .bind(&ator.pessoa)
            .bind(no_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_consentimentos_proxy_pc.ativos", e))
        }
    }

    pub async fn revogar_consentimento_proxy_pc(
        &self,
        consentimento_id: &str,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<LinhaConsentimentoProxyPc, ErroC7> {
        let revogado = tx_imediata!(&self.pool_nucleo, |conn| {
            let _ =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ESCRITA_PESSOA, None)
                    .await?;
            let opt: Option<LinhaConsentimentoProxyPc> =
                sqlx::query_as("SELECT * FROM no_proxy_consentimentos WHERE id = ?1")
                    .bind(consentimento_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("revogar_consentimento_proxy_pc.select", e))?;
            let Some(atual) = opt else {
                return Err(ErroC7::nao_encontrado(
                    ERRO_NAO_ENCONTRADO,
                    "Consentimento PC-08 não encontrado.",
                ));
            };
            exigir_mesmo_dono(&atual.pessoa, ator)?;
            validar_isolamento_a7_conn(conn, &ator.pessoa, &atual.no_id).await?;
            if atual.revogado_em.is_some() {
                return Err(ErroC7::conflito(
                    ERRO_CONSENTIMENTO_REVOGADO,
                    "Consentimento PC-08 já foi revogado.",
                )
                .com_regra("C7-16.3"));
            }

            sqlx::query(
                "UPDATE no_proxy_consentimentos \
                    SET revogado_em = ?1, atualizado_em = ?1 \
                  WHERE id = ?2 AND revogado_em IS NULL",
            )
            .bind(agora_s)
            .bind(consentimento_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("revogar_consentimento_proxy_pc.update", e))?;

            let _ = revogar_credenciais_no_pessoa_conn(conn, &atual.pessoa, &atual.no_id, agora_s)
                .await?;

            let atualizado: LinhaConsentimentoProxyPc =
                sqlx::query_as("SELECT * FROM no_proxy_consentimentos WHERE id = ?1")
                    .bind(consentimento_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("revogar_consentimento_proxy_pc.reload", e))?;

            let sub = match atual.recurso {
                RecursoPc::ProxyPc => SubsistemaAuditoriaC7::ProxyPc,
                RecursoPc::ChromePc => SubsistemaAuditoriaC7::ChromePc,
            };
            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                sub,
                "proxy_pc_consentimento_revogar",
                consentimento_id,
                &atual.dominio_registravel,
                ResultadoAuditoriaC7::Ok,
                "revogado=true",
                agora_s,
            )
            .await?;

            Ok(atualizado)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(revogado)
    }

    /// Avalia consentimento `PC-08` ao vivo no SQLite sob `A7` e, quando necessário
    /// (`AbrirPedidoHumano` em conversa ou `RecusadoCriarPedidoRotina` em rotina autônoma),
    /// grava atomicamente o pedido pendente em `no_proxy_pedidos` (incrementando
    /// `navegador_contadores.consentimentos_pendentes` via trigger) + auditoria em
    /// `servico_auditoria_outbox`.
    pub async fn avaliar_ou_abrir_pedido_proxy_pc(
        &self,
        entrada: &EntradaAvaliarProxyPc,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<ResultadoAvaliacaoPersistidaPc, ErroC7> {
        let ref_push = match entrada.ref_push.as_deref() {
            Some(r) if r.len() >= 32 => r.to_owned(),
            Some(_) => {
                return Err(ErroC7::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "ref_push deve ter ao menos 32 caracteres.",
                )
                .com_regra("C7-16.2"));
            }
            None => hex_csprng(24)?,
        };
        let motivo_limpo = truncar_utf8_bytes(entrada.motivo.trim(), 300);

        let resultado = tx_imediata!(&self.pool_nucleo, |conn| {
            let _ =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                    .await?;
            validar_isolamento_a7_conn(conn, &ator.pessoa, &entrada.no_id).await?;

            let prefs_row: Option<LinhaPreferenciasProxyPc> = sqlx::query_as(
                "SELECT * FROM no_proxy_preferencias WHERE pessoa = ?1 AND no_id = ?2",
            )
            .bind(&ator.pessoa)
            .bind(&entrada.no_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("avaliar_ou_abrir_pedido_proxy_pc.prefs", e))?;
            let prefs = prefs_row
                .as_ref()
                .map(LinhaPreferenciasProxyPc::para_dominio)
                .unwrap_or_default();

            let cons_rows: Vec<LinhaConsentimentoProxyPc> = sqlx::query_as(
                "SELECT * FROM no_proxy_consentimentos \
                  WHERE pessoa = ?1 AND no_id = ?2 AND recurso = ?3 AND revogado_em IS NULL",
            )
            .bind(&ator.pessoa)
            .bind(&entrada.no_id)
            .bind(recurso_pc_str(entrada.recurso))
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("avaliar_ou_abrir_pedido_proxy_pc.cons", e))?;
            let cons_dom: Vec<RegistroConsentimentoPc> = cons_rows
                .iter()
                .map(LinhaConsentimentoProxyPc::para_dominio)
                .collect();

            let avaliacao = avaliar_consentimento_pc(
                &entrada.alvo,
                entrada.origem,
                entrada.recurso,
                entrada.conversa_id,
                agora_s,
                &prefs,
                &cons_dom,
            )?;

            let sub = match entrada.recurso {
                RecursoPc::ProxyPc => SubsistemaAuditoriaC7::ProxyPc,
                RecursoPc::ChromePc => SubsistemaAuditoriaC7::ChromePc,
            };

            let pedido_criado = match &avaliacao {
                ResultadoConsentimentoPc::AbrirPedidoHumano {
                    dominio_registravel,
                    ..
                }
                | ResultadoConsentimentoPc::RecusadoCriarPedidoRotina {
                    dominio_registravel,
                    ..
                } => {
                    if !(8..=64).contains(&entrada.pedido_id.len()) {
                        return Err(ErroC7::entrada_invalida(
                            ERRO_ENTRADA_INVALIDA,
                            "pedido_id deve ter entre 8 e 64 bytes.",
                        )
                        .com_regra("C7-26"));
                    }
                    let ttl = match &avaliacao {
                        ResultadoConsentimentoPc::AbrirPedidoHumano { ttl_s, .. } => *ttl_s,
                        _ => TTL_PEDIDO_HUMANO_S,
                    };
                    let expira_em = agora_s.checked_add(ttl).ok_or_else(|| {
                        ErroC7::entrada_invalida(
                            ERRO_ENTRADA_INVALIDA,
                            "Overflow ao calcular expira_em de pedido PC-08.",
                        )
                    })?;

                    sqlx::query(
                        "INSERT INTO no_proxy_pedidos \
                            (id, pessoa, no_id, dominio_registravel, recurso, origem, conversa_id, \
                             rotina_execucao_id, motivo, ref_push, estado, consentimento_id, \
                             purga_liberada, criado_em, decidido_em, expira_em) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'pendente', NULL, 0, ?11, NULL, ?12)",
                    )
                    .bind(&entrada.pedido_id)
                    .bind(&ator.pessoa)
                    .bind(&entrada.no_id)
                    .bind(dominio_registravel)
                    .bind(recurso_pc_str(entrada.recurso))
                    .bind(origem_pedido_pc_str(entrada.origem))
                    .bind(entrada.conversa_id)
                    .bind(&entrada.rotina_execucao_id)
                    .bind(&motivo_limpo)
                    .bind(&ref_push)
                    .bind(agora_s)
                    .bind(expira_em)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("avaliar_ou_abrir_pedido_proxy_pc.insert", e))?;

                    let ped: LinhaPedidoProxyPc =
                        sqlx::query_as("SELECT * FROM no_proxy_pedidos WHERE id = ?1")
                            .bind(&entrada.pedido_id)
                            .fetch_one(&mut *conn)
                            .await
                            .map_err(|e| {
                                mapear_erro_sqlite("avaliar_ou_abrir_pedido_proxy_pc.select_ped", e)
                            })?;

                    let res_aud = if matches!(
                        avaliacao,
                        ResultadoConsentimentoPc::RecusadoCriarPedidoRotina { .. }
                    ) {
                        ResultadoAuditoriaC7::Negado
                    } else {
                        ResultadoAuditoriaC7::Ok
                    };
                    let _ = enfileirar_auditoria_c7_outbox_conn(
                        conn,
                        &ator.pessoa,
                        sub,
                        "proxy_pc_pedido_criar",
                        &entrada.pedido_id,
                        dominio_registravel,
                        res_aud,
                        &format!(
                            "origem={} recurso={}",
                            origem_pedido_pc_str(entrada.origem),
                            recurso_pc_str(entrada.recurso)
                        ),
                        agora_s,
                    )
                    .await?;

                    let _ = enfileirar_evento_c7_outbox_conn(
                        conn,
                        &ator.pessoa,
                        "",
                        &entrada.no_id,
                        "",
                        "proxy.pedido_criado",
                        &json!({
                            "pedido_id": &ped.id,
                            "no_id": &ped.no_id,
                            "dominio_registravel": &ped.dominio_registravel,
                            "recurso": recurso_pc_str(ped.recurso),
                            "origem": origem_pedido_pc_str(ped.origem),
                            "estado": ped.estado.as_str(),
                        }),
                        &formatar_iso8601_utc(agora_s),
                        agora_s,
                        true,
                    )
                    .await?;

                    Some(ped)
                }
                ResultadoConsentimentoPc::AutorizadoSemPerguntarAuditar {
                    dominio_registravel,
                } => {
                    let _ = enfileirar_auditoria_c7_outbox_conn(
                        conn,
                        &ator.pessoa,
                        sub,
                        "proxy_pc_uso_sem_perguntar",
                        &entrada.no_id,
                        dominio_registravel,
                        ResultadoAuditoriaC7::Ok,
                        &format!("recurso={}", recurso_pc_str(entrada.recurso)),
                        agora_s,
                    )
                    .await?;
                    None
                }
                ResultadoConsentimentoPc::Autorizado { .. } => None,
            };

            Ok(ResultadoAvaliacaoPersistidaPc {
                avaliacao,
                pedido_criado,
            })
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(resultado)
    }

    /// Lista pedidos PC-08 da pessoa (usa `idx_no_proxy_ped_pessoa_estado`).
    pub async fn listar_pedidos_proxy_pc(
        &self,
        pessoa: &str,
        estado: Option<EstadoPedidoProxyPc>,
        limite: u32,
        ator: &AtorC7,
    ) -> Result<Vec<LinhaPedidoProxyPc>, ErroC7> {
        exigir_mesmo_dono(pessoa, ator)?;
        let lim = i64::from(limite.clamp(1, 200));
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("listar_pedidos_proxy_pc.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;

        match estado {
            Some(est) => sqlx::query_as(
                "SELECT * FROM no_proxy_pedidos \
                  WHERE pessoa = ?1 AND estado = ?2 \
                  ORDER BY criado_em DESC \
                  LIMIT ?3",
            )
            .bind(pessoa)
            .bind(est.as_str())
            .bind(lim)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_pedidos_proxy_pc.estado", e)),
            None => sqlx::query_as(
                "SELECT * FROM no_proxy_pedidos \
                  WHERE pessoa = ?1 \
                  ORDER BY criado_em DESC \
                  LIMIT ?2",
            )
            .bind(pessoa)
            .bind(lim)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_pedidos_proxy_pc.todos", e)),
        }
    }

    /// Registra decisão humana sobre um pedido `no_proxy_pedidos` (`C7-16.3`, `C7-17`):
    /// - exige estritamente `tipo_ator == Pessoa` (`403 proxy.decisao_somente_pessoa` para
    ///   serviço/rotina), titularidade, aparelho `>= operacao` e `A7` ativo (inclusive se o nó
    ///   foi revogado após a criação do pedido);
    /// - recusa `desta_vez` em pedidos originados de rotina (`400 proxy.decisao_invalida`);
    /// - recusa decisão repetida sobre pedido já decidido (`409 proxy.pedido_ja_decidido`).
    pub async fn decidir_pedido_proxy_pc(
        &self,
        entrada: &EntradaDecidirPedidoPc,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<ResultadoDecisaoPedidoPc, ErroC7> {
        if ator.tipo_ator != TipoAtorC7::Pessoa {
            return Err(ErroC7::proibido(
                ERRO_PROXY_DECISAO_SOMENTE_PESSOA,
                "Somente uma pessoa autenticada pode decidir pedido PC-08.",
            )
            .com_regra("C7-16.3"));
        }
        if !(8..=64).contains(&entrada.consentimento_id.len()) {
            return Err(ErroC7::entrada_invalida(
                ERRO_PROXY_DECISAO_INVALIDA,
                "consentimento_id deve ter entre 8 e 64 bytes.",
            )
            .com_regra("C7-26"));
        }

        let res = tx_imediata!(&self.pool_nucleo, |conn| {
            let _ =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ESCRITA_PESSOA, None)
                    .await?;

            let opt: Option<LinhaPedidoProxyPc> =
                sqlx::query_as("SELECT * FROM no_proxy_pedidos WHERE id = ?1")
                    .bind(&entrada.pedido_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("decidir_pedido_proxy_pc.select", e))?;
            let Some(pedido) = opt else {
                return Err(ErroC7::nao_encontrado(
                    ERRO_NAO_ENCONTRADO,
                    "Pedido PC-08 não encontrado.",
                ));
            };
            exigir_mesmo_dono(&pedido.pessoa, ator)?;
            if pedido.estado != EstadoPedidoProxyPc::Pendente {
                return Err(ErroC7::conflito(
                    ERRO_PEDIDO_JA_DECIDIDO,
                    "Pedido PC-08 já foi decidido ou expirado.",
                )
                .com_regra("C7-16.3"));
            }
            // Pendente já vencido não vale, mesmo antes de `expirar_pedidos_proxy_vencidos`.
            if pedido.expira_em <= agora_s {
                return Err(ErroC7::conflito(
                    ERRO_PEDIDO_JA_DECIDIDO,
                    "Pedido PC-08 já foi decidido ou expirado.",
                )
                .com_regra("C7-16.3"));
            }

            validar_isolamento_a7_conn(conn, &ator.pessoa, &pedido.no_id).await?;

            let validada = validar_decisao_humana_pc(&EntradaDecisaoHumanaPc {
                tipo_ator: TipoAtorPc::Pessoa,
                origem_pedido: pedido.origem,
                origem_decisao: entrada.origem_decisao,
                decisao: entrada.decisao,
                conversa_id: pedido.conversa_id,
                ttl_desta_vez_s: entrada.ttl_desta_vez_s,
                agora: agora_s,
            })?;

            if matches!(
                validada.decisao,
                DecisaoConsentimentoPc::Sempre | DecisaoConsentimentoPc::Negar
            ) {
                sqlx::query(
                    "UPDATE no_proxy_consentimentos \
                        SET revogado_em = ?1, atualizado_em = ?1 \
                      WHERE pessoa = ?2 AND no_id = ?3 AND dominio_registravel = ?4 \
                        AND recurso = ?5 AND decisao IN ('sempre', 'negar') AND revogado_em IS NULL",
                )
                .bind(agora_s)
                .bind(&ator.pessoa)
                .bind(&pedido.no_id)
                .bind(&pedido.dominio_registravel)
                .bind(recurso_pc_str(pedido.recurso))
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("decidir_pedido_proxy_pc.revogar_ant", e))?;
            }

            sqlx::query(
                "INSERT INTO no_proxy_consentimentos \
                    (id, pessoa, no_id, dominio_registravel, recurso, decisao, aprovado_por_ator, \
                     origem_decisao, conversa_id, expira_em, revogado_em, purga_liberada, \
                     criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pessoa', ?7, ?8, ?9, NULL, 0, ?10, ?10)",
            )
            .bind(&entrada.consentimento_id)
            .bind(&ator.pessoa)
            .bind(&pedido.no_id)
            .bind(&pedido.dominio_registravel)
            .bind(recurso_pc_str(pedido.recurso))
            .bind(decisao_pc_str(validada.decisao))
            .bind(origem_decisao_str(validada.origem_decisao))
            .bind(validada.conversa_id)
            .bind(validada.expira_em)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("decidir_pedido_proxy_pc.insert_cons", e))?;

            let novo_estado = match validada.decisao {
                DecisaoConsentimentoPc::DestaVez => EstadoPedidoProxyPc::AprovadoDestaVez,
                DecisaoConsentimentoPc::Sempre => EstadoPedidoProxyPc::AprovadoSempre,
                DecisaoConsentimentoPc::Negar => EstadoPedidoProxyPc::Negado,
            };
            let upd = sqlx::query(
                "UPDATE no_proxy_pedidos \
                    SET estado = ?1, consentimento_id = ?2, decidido_em = ?3 \
                  WHERE id = ?4 AND estado = 'pendente' AND expira_em > ?3",
            )
            .bind(novo_estado.as_str())
            .bind(&entrada.consentimento_id)
            .bind(agora_s)
            .bind(&entrada.pedido_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("decidir_pedido_proxy_pc.update_ped", e))?;
            if upd.rows_affected() == 0 {
                return Err(ErroC7::conflito(
                    ERRO_PEDIDO_JA_DECIDIDO,
                    "Pedido PC-08 decidido concorrentemente ou vencido.",
                ));
            }

            if validada.decisao == DecisaoConsentimentoPc::Negar {
                let _ =
                    revogar_credenciais_no_pessoa_conn(conn, &ator.pessoa, &pedido.no_id, agora_s)
                        .await?;
            }

            let pedido_atualizado: LinhaPedidoProxyPc =
                sqlx::query_as("SELECT * FROM no_proxy_pedidos WHERE id = ?1")
                    .bind(&entrada.pedido_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("decidir_pedido_proxy_pc.reload_ped", e))?;
            let consentimento: LinhaConsentimentoProxyPc =
                sqlx::query_as("SELECT * FROM no_proxy_consentimentos WHERE id = ?1")
                    .bind(&entrada.consentimento_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("decidir_pedido_proxy_pc.reload_cons", e))?;

            let sub = match pedido.recurso {
                RecursoPc::ProxyPc => SubsistemaAuditoriaC7::ProxyPc,
                RecursoPc::ChromePc => SubsistemaAuditoriaC7::ChromePc,
            };
            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                sub,
                "proxy_pc_pedido_decidir",
                &entrada.pedido_id,
                &pedido.dominio_registravel,
                ResultadoAuditoriaC7::Ok,
                &format!(
                    "estado={} consentimento={}",
                    novo_estado.as_str(),
                    entrada.consentimento_id
                ),
                agora_s,
            )
            .await?;

            let _ = enfileirar_evento_c7_outbox_conn(
                conn,
                &ator.pessoa,
                "",
                &pedido_atualizado.no_id,
                "",
                "proxy.pedido_decidido",
                &json!({
                    "pedido_id": &pedido_atualizado.id,
                    "no_id": &pedido_atualizado.no_id,
                    "dominio_registravel": &pedido_atualizado.dominio_registravel,
                    "recurso": recurso_pc_str(pedido_atualizado.recurso),
                    "origem": origem_pedido_pc_str(pedido_atualizado.origem),
                    "estado": pedido_atualizado.estado.as_str(),
                }),
                &formatar_iso8601_utc(agora_s),
                agora_s,
                true,
            )
            .await?;

            Ok(ResultadoDecisaoPedidoPc {
                pedido: pedido_atualizado,
                consentimento,
            })
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(res)
    }

    /// Expira pedidos pendentes vencidos usando índice parcial `idx_no_proxy_ped_expira` e emite
    /// `proxy.pedido_decidido` por linha na mesma transação `BEGIN IMMEDIATE`.
    pub async fn expirar_pedidos_proxy_vencidos(&self, agora_s: i64) -> Result<u64, ErroC7> {
        let hora_iso = formatar_iso8601_utc(agora_s);
        tx_imediata!(&self.pool_nucleo, |conn| {
            let rows = sqlx::query(
                "UPDATE no_proxy_pedidos \
                    SET estado = 'expirado', decidido_em = ?1 \
                  WHERE estado = 'pendente' AND expira_em <= ?1 \
                 RETURNING id, pessoa, no_id, dominio_registravel, recurso, origem, estado",
            )
            .bind(agora_s)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("expirar_pedidos_proxy_vencidos", e))?;

            for r in &rows {
                let id: String = sqlx::Row::try_get(r, "id")
                    .map_err(|e| mapear_erro_sqlite("expirar_pedidos_proxy_vencidos.id", e))?;
                let pessoa: String = sqlx::Row::try_get(r, "pessoa")
                    .map_err(|e| mapear_erro_sqlite("expirar_pedidos_proxy_vencidos.pessoa", e))?;
                let no_id: String = sqlx::Row::try_get(r, "no_id")
                    .map_err(|e| mapear_erro_sqlite("expirar_pedidos_proxy_vencidos.no_id", e))?;
                let dom: String = sqlx::Row::try_get(r, "dominio_registravel")
                    .map_err(|e| mapear_erro_sqlite("expirar_pedidos_proxy_vencidos.dom", e))?;
                let recurso: String = sqlx::Row::try_get(r, "recurso")
                    .map_err(|e| mapear_erro_sqlite("expirar_pedidos_proxy_vencidos.recurso", e))?;
                let origem: String = sqlx::Row::try_get(r, "origem")
                    .map_err(|e| mapear_erro_sqlite("expirar_pedidos_proxy_vencidos.origem", e))?;
                let estado: String = sqlx::Row::try_get(r, "estado")
                    .map_err(|e| mapear_erro_sqlite("expirar_pedidos_proxy_vencidos.estado", e))?;

                let _ = enfileirar_evento_c7_outbox_conn(
                    conn,
                    &pessoa,
                    "",
                    &no_id,
                    "",
                    "proxy.pedido_decidido",
                    &json!({
                        "pedido_id": id,
                        "no_id": no_id,
                        "dominio_registravel": dom,
                        "recurso": recurso,
                        "origem": origem,
                        "estado": estado,
                    }),
                    &hora_iso,
                    agora_s,
                    true,
                )
                .await?;
            }

            Ok(u64::try_from(rows.len()).unwrap_or(0))
        })
    }

    /// Revoga consentimentos temporários expirados usando índice parcial `idx_no_proxy_cons_expira`
    /// e, na mesma transação `BEGIN IMMEDIATE`, revoga todas as credenciais SOCKS5 efêmeras ativas
    /// de cada `(pessoa, no_id)` afetado para que nenhuma credencial sobreviva ao fim do consentimento.
    pub async fn revogar_consentimentos_temporarios_vencidos(
        &self,
        agora_s: i64,
    ) -> Result<u64, ErroC7> {
        tx_imediata!(&self.pool_nucleo, |conn| {
            let afetados_rows = sqlx::query(
                "SELECT DISTINCT pessoa, no_id \
                   FROM no_proxy_consentimentos \
                  WHERE expira_em IS NOT NULL AND revogado_em IS NULL AND expira_em <= ?1",
            )
            .bind(agora_s)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| {
                mapear_erro_sqlite("revogar_consentimentos_temporarios_vencidos.pares", e)
            })?;

            let mut pares: Vec<(String, String)> = Vec::with_capacity(afetados_rows.len());
            for row in afetados_rows {
                let pessoa: String = sqlx::Row::try_get(&row, "pessoa").map_err(|e| {
                    mapear_erro_sqlite("revogar_consentimentos_temporarios_vencidos.pessoa", e)
                })?;
                let no_id: String = sqlx::Row::try_get(&row, "no_id").map_err(|e| {
                    mapear_erro_sqlite("revogar_consentimentos_temporarios_vencidos.no_id", e)
                })?;
                pares.push((pessoa, no_id));
            }

            let res = sqlx::query(
                "UPDATE no_proxy_consentimentos \
                    SET revogado_em = ?1, atualizado_em = ?1 \
                  WHERE expira_em IS NOT NULL AND revogado_em IS NULL AND expira_em <= ?1",
            )
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("revogar_consentimentos_temporarios_vencidos", e))?;

            for (pessoa, no_id) in &pares {
                let _ = revogar_credenciais_no_pessoa_conn(conn, pessoa, no_id, agora_s).await?;
            }

            Ok(res.rows_affected())
        })
    }

    /// Purga por retenção de consentimentos revogados (`purga_liberada = 1` + `DELETE`).
    pub async fn purgar_consentimentos_revogados(
        &self,
        revogados_antes_de: i64,
        limite: u32,
    ) -> Result<u64, ErroC7> {
        let lim = i64::from(limite.clamp(1, 500));
        tx_imediata!(&self.pool_nucleo, |conn| {
            let ids: Vec<String> = sqlx::query_scalar(
                "SELECT id FROM no_proxy_consentimentos \
                  WHERE revogado_em IS NOT NULL AND revogado_em <= ?1 \
                  ORDER BY revogado_em ASC \
                  LIMIT ?2",
            )
            .bind(revogados_antes_de)
            .bind(lim)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("purgar_consentimentos_revogados.listar", e))?;

            let mut removidos = 0u64;
            for id in ids {
                sqlx::query("UPDATE no_proxy_consentimentos SET purga_liberada = 1 WHERE id = ?1")
                    .bind(&id)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| {
                        mapear_erro_sqlite("purgar_consentimentos_revogados.liberar", e)
                    })?;
                let r = sqlx::query("DELETE FROM no_proxy_consentimentos WHERE id = ?1")
                    .bind(&id)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("purgar_consentimentos_revogados.delete", e))?;
                removidos = removidos.saturating_add(r.rows_affected());
            }
            Ok(removidos)
        })
    }

    /// Purga por retenção de pedidos decididos (`purga_liberada = 1` + `DELETE`).
    pub async fn purgar_pedidos_decididos(
        &self,
        decididos_antes_de: i64,
        limite: u32,
    ) -> Result<u64, ErroC7> {
        let lim = i64::from(limite.clamp(1, 500));
        tx_imediata!(&self.pool_nucleo, |conn| {
            let ids: Vec<String> = sqlx::query_scalar(
                "SELECT id FROM no_proxy_pedidos \
                  WHERE estado != 'pendente' AND decidido_em <= ?1 \
                  ORDER BY decidido_em ASC \
                  LIMIT ?2",
            )
            .bind(decididos_antes_de)
            .bind(lim)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("purgar_pedidos_decididos.listar", e))?;

            let mut removidos = 0u64;
            for id in ids {
                sqlx::query("UPDATE no_proxy_pedidos SET purga_liberada = 1 WHERE id = ?1")
                    .bind(&id)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("purgar_pedidos_decididos.liberar", e))?;
                let r = sqlx::query("DELETE FROM no_proxy_pedidos WHERE id = ?1")
                    .bind(&id)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("purgar_pedidos_decididos.delete", e))?;
                removidos = removidos.saturating_add(r.rows_affected());
            }
            Ok(removidos)
        })
    }

    /// Emite credencial SOCKS5 efêmera CSPRNG (`>= 128 bits`, TTL `<= 12 h`) persistindo apenas
    /// `segredo_hash = SHA-256` em `no_proxy_credenciais`, exigindo `A7` e consentimento `PC-08`
    /// válido para 100% dos domínios solicitados (`C7-18.2`, `C7-29.5`).
    pub async fn emitir_credencial_proxy_pc(
        &self,
        entrada: &EntradaEmitirCredencialPc,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<CredencialProxyEmitida, ErroC7> {
        if !(8..=64).contains(&entrada.id.len()) {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "id da credencial proxy deve ter entre 8 e 64 bytes.",
            )
            .com_regra("C7-18.2"));
        }
        if entrada.dominios_solicitados.is_empty() {
            return Err(ErroC7::entrada_invalida(
                ERRO_PROXY_DOMINIO_INVALIDO,
                "Credencial SOCKS5 efêmera exige ao menos 1 domínio aprovado.",
            )
            .com_regra("C7-18.2"));
        }
        if !(1..=TTL_CREDENCIAL_PROXY_PC_MAX_S).contains(&entrada.ttl_s) {
            return Err(ErroC7::entrada_invalida(
                ERRO_PROXY_CONFIG_INVALIDA,
                format!(
                    "TTL da credencial SOCKS5 deve estar entre 1 e {TTL_CREDENCIAL_PROXY_PC_MAX_S} s (12 h)."
                ),
            )
            .com_regra("C7-18.2"));
        }
        let expira_em_teto = agora_s.checked_add(entrada.ttl_s).ok_or_else(|| {
            ErroC7::entrada_invalida(ERRO_ENTRADA_INVALIDA, "Overflow ao calcular expira_em.")
        })?;

        let usuario_efemero = format!("pc_{}", hex_csprng(12)?);
        let segredo = Zeroizing::new(hex_csprng(24)?);
        let segredo_hash = sha256_hex_bytes(segredo.as_bytes());

        let registro = tx_imediata!(&self.pool_nucleo, |conn| {
            let _ =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                    .await?;
            validar_isolamento_a7_conn(conn, &ator.pessoa, &entrada.no_id).await?;

            let prefs_row: Option<LinhaPreferenciasProxyPc> = sqlx::query_as(
                "SELECT * FROM no_proxy_preferencias WHERE pessoa = ?1 AND no_id = ?2",
            )
            .bind(&ator.pessoa)
            .bind(&entrada.no_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("emitir_credencial_proxy_pc.prefs", e))?;
            let prefs = prefs_row
                .as_ref()
                .map(LinhaPreferenciasProxyPc::para_dominio)
                .unwrap_or_default();

            let cons_rows: Vec<LinhaConsentimentoProxyPc> = sqlx::query_as(
                "SELECT * FROM no_proxy_consentimentos \
                  WHERE pessoa = ?1 AND no_id = ?2 AND recurso = 'proxy_pc' AND revogado_em IS NULL",
            )
            .bind(&ator.pessoa)
            .bind(&entrada.no_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("emitir_credencial_proxy_pc.cons", e))?;
            let cons_dom: Vec<RegistroConsentimentoPc> = cons_rows
                .iter()
                .map(LinhaConsentimentoProxyPc::para_dominio)
                .collect();

            let mut expira_em = expira_em_teto;
            let mut dominios_autorizados = Vec::with_capacity(entrada.dominios_solicitados.len());
            for alvo in &entrada.dominios_solicitados {
                let eval = avaliar_consentimento_pc(
                    alvo,
                    entrada.origem,
                    RecursoPc::ProxyPc,
                    entrada.conversa_id,
                    agora_s,
                    &prefs,
                    &cons_dom,
                )?;
                match eval {
                    ResultadoConsentimentoPc::Autorizado {
                        dominio_registravel,
                        decisao_aplicada,
                    } => {
                        // Se autorizado por `desta_vez`, limita `expira_em` ao menor prazo entre
                        // `agora + ttl` e a expiração dos consentimentos `desta_vez` usados nesta conversa.
                        if decisao_aplicada == DecisaoConsentimentoPc::DestaVez {
                            let max_exp_dom = cons_rows
                                .iter()
                                .filter(|c| {
                                    c.decisao == DecisaoConsentimentoPc::DestaVez
                                        && c.recurso == RecursoPc::ProxyPc
                                        && c.revogado_em.is_none()
                                        && c.conversa_id.is_some()
                                        && c.conversa_id == entrada.conversa_id
                                        && c.criado_em <= agora_s
                                        && normalizar_dominio_alvo_pc(&c.dominio_registravel)
                                            .is_ok_and(|d| d == dominio_registravel)
                                })
                                .filter_map(|c| {
                                    let exp = c.expira_em?;
                                    let ttl = exp.checked_sub(c.criado_em)?;
                                    if ttl > 0
                                        && ttl <= TTL_DESTA_VEZ_MAX_S
                                        && exp > agora_s
                                        && exp.saturating_sub(agora_s) <= TTL_DESTA_VEZ_MAX_S
                                    {
                                        Some(exp)
                                    } else {
                                        None
                                    }
                                })
                                .max();
                            let Some(exp_cons) = max_exp_dom else {
                                return Err(ErroC7::proibido(
                                    ERRO_PROXY_DECISAO_SOMENTE_PESSOA,
                                    format!(
                                        "Consentimento temporário (desta_vez) indisponível ou expirado para \"{dominio_registravel}\"."
                                    ),
                                )
                                .com_regra("C7-16.2"));
                            };
                            if exp_cons < expira_em {
                                expira_em = exp_cons;
                            }
                        }
                        if !dominios_autorizados.contains(&dominio_registravel) {
                            dominios_autorizados.push(dominio_registravel);
                        }
                    }
                    ResultadoConsentimentoPc::AutorizadoSemPerguntarAuditar {
                        dominio_registravel,
                    } => {
                        if !dominios_autorizados.contains(&dominio_registravel) {
                            dominios_autorizados.push(dominio_registravel);
                        }
                    }
                    ResultadoConsentimentoPc::AbrirPedidoHumano {
                        dominio_registravel,
                        ..
                    } => {
                        return Err(ErroC7::proibido(
                            ERRO_PROXY_DECISAO_SOMENTE_PESSOA,
                            format!(
                                "Domínio \"{dominio_registravel}\" ainda aguarda aprovação humana PC-08."
                            ),
                        )
                        .com_regra("C7-16.2"));
                    }
                    ResultadoConsentimentoPc::RecusadoCriarPedidoRotina {
                        codigo,
                        status,
                        motivo,
                        ..
                    } => {
                        return Err(ErroC7::nova(status, codigo, motivo, false, Some("C7-17.2")));
                    }
                }
            }

            let dominios_json = serde_json::to_string(&dominios_autorizados).map_err(|e| {
                ErroC7::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    format!("Falha ao serializar dominios_json: {e}"),
                )
            })?;

            sqlx::query(
                "INSERT INTO no_proxy_credenciais \
                    (id, pessoa, no_id, usuario_efemero, segredo_hash, dominios_json, \
                     criado_em, expira_em, revogado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL)",
            )
            .bind(&entrada.id)
            .bind(&ator.pessoa)
            .bind(&entrada.no_id)
            .bind(&usuario_efemero)
            .bind(&segredo_hash)
            .bind(&dominios_json)
            .bind(agora_s)
            .bind(expira_em)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("emitir_credencial_proxy_pc.insert", e))?;

            let salva: LinhaCredencialProxyPc =
                sqlx::query_as("SELECT * FROM no_proxy_credenciais WHERE id = ?1")
                    .bind(&entrada.id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("emitir_credencial_proxy_pc.select", e))?;

            let primeiro_dom = dominios_autorizados
                .first()
                .map(String::as_str)
                .unwrap_or("");
            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                SubsistemaAuditoriaC7::ProxyPc,
                "proxy_pc_credencial_emitir",
                &entrada.id,
                primeiro_dom,
                ResultadoAuditoriaC7::Ok,
                &format!(
                    "no={} qtd_dominios={}",
                    entrada.no_id,
                    dominios_autorizados.len()
                ),
                agora_s,
            )
            .await?;

            Ok(salva)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(CredencialProxyEmitida { registro, segredo })
    }

    /// Valida credencial SOCKS5 efêmera em tempo constante (`subtle::ConstantTimeEq`), conferindo
    /// também vigência (`expira_em > agora_s`, `revogado_em IS NULL`), conta ativa com escopo
    /// `completo` (nunca `so_apps` ou suspensa), nó não revogado sob isolamento `A7` e
    /// `proxy_habilitado_no_pc = true`.
    pub async fn validar_credencial_proxy_pc(
        &self,
        usuario_efemero: &str,
        segredo: &str,
        agora_s: i64,
    ) -> Result<LinhaCredencialProxyPc, ErroC7> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("validar_credencial_proxy_pc.acquire", e))?;

        let opt: Option<LinhaCredencialProxyPc> =
            sqlx::query_as("SELECT * FROM no_proxy_credenciais WHERE usuario_efemero = ?1")
                .bind(usuario_efemero)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("validar_credencial_proxy_pc.select", e))?;

        let Some(cred) = opt else {
            return Err(ErroC7::nao_autenticado(
                ERRO_NAO_AUTENTICADO,
                "Credencial SOCKS5 efêmera inválida.",
            )
            .com_regra("C7-18.2"));
        };

        let hash_candidato = sha256_hex_bytes(segredo.as_bytes());
        let igual = bool::from(
            hash_candidato
                .as_bytes()
                .ct_eq(cred.segredo_hash.as_bytes()),
        );
        if !igual || cred.revogado_em.is_some() || cred.expira_em <= agora_s {
            return Err(ErroC7::nao_autenticado(
                ERRO_NAO_AUTENTICADO,
                "Credencial SOCKS5 efêmera inválida, revogada ou expirada.",
            )
            .com_regra("C7-18.2"));
        }

        // Confere conta ativa e escopo `completo` ao vivo em `auth_contas`.
        let conta_row =
            sqlx::query("SELECT estado, escopo_acesso FROM auth_contas WHERE pessoa = ?1")
                .bind(&cred.pessoa)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("validar_credencial_proxy_pc.conta", e))?;
        let Some(conta_row) = conta_row else {
            return Err(ErroC7::nao_autenticado(
                ERRO_NAO_AUTENTICADO,
                "Conta da credencial SOCKS5 não encontrada.",
            )
            .com_regra("C7-18.2"));
        };
        let estado: String = sqlx::Row::try_get(&conta_row, "estado")
            .map_err(|e| mapear_erro_sqlite("validar_credencial_proxy_pc.conta_estado", e))?;
        let escopo: String = sqlx::Row::try_get(&conta_row, "escopo_acesso")
            .map_err(|e| mapear_erro_sqlite("validar_credencial_proxy_pc.conta_escopo", e))?;
        if estado != "ativa" {
            return Err(ErroC7::proibido(
                ERRO_CONTA_INATIVA,
                "Conta suspensa ou inativa não pode usar credencial SOCKS5.",
            )
            .com_regra("C7-04.1.3"));
        }
        if escopo != "completo" {
            return Err(ErroC7::proibido(
                ERRO_SOMENTE_APPS,
                "Conta com escopo so_apps não pode usar credencial SOCKS5.",
            )
            .com_regra("C7-04.1.7"));
        }

        // Confere nó não revogado e isolamento `A7` ao vivo em `nos_usuarios_so`/`nos_autorizados_so`.
        validar_isolamento_a7_conn(&mut conn, &cred.pessoa, &cred.no_id).await?;

        // Confere que o proxy do PC continua habilitado nas preferências do titular.
        let habilitado_opt: Option<i64> = sqlx::query_scalar(
            "SELECT proxy_habilitado_no_pc FROM no_proxy_preferencias \
              WHERE pessoa = ?1 AND no_id = ?2",
        )
        .bind(&cred.pessoa)
        .bind(&cred.no_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("validar_credencial_proxy_pc.prefs", e))?;
        if habilitado_opt == Some(0) {
            return Err(ErroC7::proibido(
                ERRO_PROXY_DESABILITADO_NO_PC,
                "Proxy do computador pareado está desabilitado para esta conta/nó.",
            )
            .com_regra("C7-18.2"));
        }

        Ok(cred)
    }

    /// Valida credencial SOCKS5 efêmera vinculada a um alvo/conversa específicos, reavaliando
    /// ao vivo que `alvo` consta na allowlist da credencial e que o consentimento `PC-08` continua
    /// válido para `(origem, conversa_id, agora_s)` (impede reuso de `desta_vez` em outra conversa).
    pub async fn validar_credencial_proxy_pc_para_alvo(
        &self,
        usuario_efemero: &str,
        segredo: &str,
        alvo: &str,
        origem: OrigemSolicitacaoPc,
        conversa_id: Option<i64>,
        agora_s: i64,
    ) -> Result<LinhaCredencialProxyPc, ErroC7> {
        let cred = self
            .validar_credencial_proxy_pc(usuario_efemero, segredo, agora_s)
            .await?;
        let dom = normalizar_dominio_alvo_pc(alvo)?;
        if !cred.dominios.contains(&dom) {
            return Err(ErroC7::proibido(
                ERRO_PROXY_DOMINIO_INVALIDO,
                format!("Domínio \"{dom}\" não faz parte do escopo desta credencial SOCKS5."),
            )
            .com_regra("C7-18.2"));
        }

        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("validar_credencial_alvo.acquire", e))?;
        let prefs_row: Option<LinhaPreferenciasProxyPc> =
            sqlx::query_as("SELECT * FROM no_proxy_preferencias WHERE pessoa = ?1 AND no_id = ?2")
                .bind(&cred.pessoa)
                .bind(&cred.no_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("validar_credencial_alvo.prefs", e))?;
        let prefs = prefs_row
            .as_ref()
            .map(LinhaPreferenciasProxyPc::para_dominio)
            .unwrap_or_default();

        let cons_rows: Vec<LinhaConsentimentoProxyPc> = sqlx::query_as(
            "SELECT * FROM no_proxy_consentimentos \
              WHERE pessoa = ?1 AND no_id = ?2 AND recurso = 'proxy_pc' AND revogado_em IS NULL",
        )
        .bind(&cred.pessoa)
        .bind(&cred.no_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("validar_credencial_alvo.cons", e))?;
        let cons_dom: Vec<RegistroConsentimentoPc> = cons_rows
            .iter()
            .map(LinhaConsentimentoProxyPc::para_dominio)
            .collect();

        match avaliar_consentimento_pc(
            &dom,
            origem,
            RecursoPc::ProxyPc,
            conversa_id,
            agora_s,
            &prefs,
            &cons_dom,
        )? {
            ResultadoConsentimentoPc::Autorizado { .. }
            | ResultadoConsentimentoPc::AutorizadoSemPerguntarAuditar { .. } => Ok(cred),
            ResultadoConsentimentoPc::AbrirPedidoHumano { .. } => Err(ErroC7::proibido(
                ERRO_PROXY_DECISAO_SOMENTE_PESSOA,
                format!(
                    "Consentimento PC-08 não cobre \"{dom}\" para a conversa/escopo informado."
                ),
            )
            .com_regra("C7-16.2")),
            ResultadoConsentimentoPc::RecusadoCriarPedidoRotina {
                codigo,
                status,
                motivo,
                ..
            } => Err(ErroC7::nova(status, codigo, motivo, false, Some("C7-17.2"))),
        }
    }

    pub async fn revogar_credenciais_proxy_pc(
        &self,
        no_id: Option<&str>,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<u64, ErroC7> {
        let qtd = tx_imediata!(&self.pool_nucleo, |conn| {
            let _ =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ESCRITA_PESSOA, None)
                    .await?;
            if let Some(nid) = no_id {
                validar_isolamento_a7_conn(conn, &ator.pessoa, nid).await?;
            }
            let res = match no_id {
                Some(nid) => sqlx::query(
                    "UPDATE no_proxy_credenciais \
                        SET revogado_em = ?1 \
                      WHERE pessoa = ?2 AND no_id = ?3 AND revogado_em IS NULL",
                )
                .bind(agora_s)
                .bind(&ator.pessoa)
                .bind(nid)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("revogar_credenciais_proxy_pc.no", e))?,
                None => sqlx::query(
                    "UPDATE no_proxy_credenciais \
                        SET revogado_em = ?1 \
                      WHERE pessoa = ?2 AND revogado_em IS NULL",
                )
                .bind(agora_s)
                .bind(&ator.pessoa)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("revogar_credenciais_proxy_pc.todas", e))?,
            };
            let afetadas = res.rows_affected();
            if afetadas > 0 {
                let _ = enfileirar_auditoria_c7_outbox_conn(
                    conn,
                    &ator.pessoa,
                    SubsistemaAuditoriaC7::ProxyPc,
                    "proxy_pc_credenciais_revogar",
                    no_id.unwrap_or("todas"),
                    "",
                    ResultadoAuditoriaC7::Ok,
                    &format!("revogadas={afetadas}"),
                    agora_s,
                )
                .await?;
            }
            Ok(afetadas)
        })?;

        if qtd > 0 {
            let _ = self.drenar_auditoria_outbox(64).await;
        }
        Ok(qtd)
    }

    /// Purga credenciais expiradas usando `idx_no_proxy_cred_expira`.
    pub async fn purgar_credenciais_proxy_expiradas(&self, agora_s: i64) -> Result<u64, ErroC7> {
        tx_imediata!(&self.pool_nucleo, |conn| {
            let res = sqlx::query("DELETE FROM no_proxy_credenciais WHERE expira_em <= ?1")
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("purgar_credenciais_proxy_expiradas", e))?;
            Ok(res.rows_affected())
        })
    }

    // ── Bloco G: `chrome_sessoes_ext_v3`, revogação irreversível e cascata `so_apps` ────────

    /// Vincula ou atualiza a extensão aditiva `chrome_sessoes_ext_v3` via `ON CONFLICT DO UPDATE`,
    /// validando titularidade de e-mail (`B2`), bloqueio `so_apps`, sessão não revogada (`409`)
    /// e domínios de `allowlist_transfer` (`C7-20.2`, `C7-21.3`).
    pub async fn vincular_ou_atualizar_chrome_ext_v3(
        &self,
        entrada: &EntradaChromeExtV3,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<LinhaChromeSessaoExtV3, ErroC7> {
        let mut allowlist_norm = Vec::with_capacity(entrada.allowlist_transfer.len());
        for dom_raw in &entrada.allowlist_transfer {
            let dom = dominio_raiz(dom_raw.trim()).ok_or_else(|| {
                ErroC7::entrada_invalida(
                    ERRO_PROXY_DOMINIO_INVALIDO,
                    format!("Domínio inválido em allowlist_transfer: \"{dom_raw}\"."),
                )
                .com_regra("C7-20.2")
            })?;
            if !allowlist_norm.contains(&dom) {
                allowlist_norm.push(dom);
            }
        }
        let allowlist_json = serde_json::to_string(&allowlist_norm).map_err(|e| {
            ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                format!("Falha ao serializar allowlist_transfer: {e}"),
            )
        })?;

        let linha = tx_imediata!(&self.pool_nucleo, |conn| {
            let conta =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ESCRITA_PESSOA, None)
                    .await?;

            let sess_row = sqlx::query("SELECT email, estado FROM chrome_sessoes WHERE id = ?1")
                .bind(entrada.sessao_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("vincular_chrome_ext_v3.sessao", e))?;
            let Some(sess) = sess_row else {
                return Err(ErroC7::nao_encontrado(
                    ERRO_NAO_ENCONTRADO,
                    "Sessão da extensão Chrome não encontrada.",
                ));
            };
            let sess_email: String = sqlx::Row::try_get(&sess, "email")
                .map_err(|e| mapear_erro_sqlite("vincular_chrome_ext_v3.email", e))?;
            let sess_estado: String = sqlx::Row::try_get(&sess, "estado")
                .map_err(|e| mapear_erro_sqlite("vincular_chrome_ext_v3.estado", e))?;

            if !sess_email.eq_ignore_ascii_case(&conta.email) {
                return Err(ErroC7::proibido(
                    ERRO_EXTENSAO_OUTRO_TITULAR,
                    "Sessão da extensão Chrome pertence a outro titular.",
                )
                .com_regra("C7-21.3"));
            }
            if sess_estado == "revogado" {
                return Err(ErroC7::conflito(
                    ERRO_EXTENSAO_SESSAO_REVOGADA,
                    "Sessão da extensão Chrome revogada não pode ser atualizada nem reativada.",
                )
                .com_regra("C7-21.3"));
            }

            sqlx::query(
                "INSERT INTO chrome_sessoes_ext_v3 \
                    (sessao_id, pessoa, allowlist_transfer_json, perguntar_dominio_novo, \
                     tab_group_cor, revogada_em, motivo_revogacao, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, 'purple', NULL, '', ?5) \
                 ON CONFLICT(sessao_id) DO UPDATE SET \
                    allowlist_transfer_json = excluded.allowlist_transfer_json, \
                    perguntar_dominio_novo  = excluded.perguntar_dominio_novo, \
                    atualizado_em           = excluded.atualizado_em",
            )
            .bind(entrada.sessao_id)
            .bind(&ator.pessoa)
            .bind(&allowlist_json)
            .bind(i64::from(entrada.perguntar_dominio_novo))
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("vincular_chrome_ext_v3.upsert", e))?;

            let salva: LinhaChromeSessaoExtV3 =
                sqlx::query_as("SELECT * FROM chrome_sessoes_ext_v3 WHERE sessao_id = ?1")
                    .bind(entrada.sessao_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("vincular_chrome_ext_v3.reload", e))?;

            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                SubsistemaAuditoriaC7::ExtensaoV3,
                "extensao_v3_config",
                &format!("chrome_sessao:{}", entrada.sessao_id),
                "",
                ResultadoAuditoriaC7::Ok,
                &format!(
                    "allowlist_qtd={} perguntar_dominio_novo={}",
                    allowlist_norm.len(),
                    entrada.perguntar_dominio_novo
                ),
                agora_s,
            )
            .await?;

            Ok(salva)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(linha)
    }

    pub async fn obter_chrome_ext_v3(
        &self,
        sessao_id: i64,
        ator: &AtorC7,
    ) -> Result<LinhaChromeSessaoExtV3, ErroC7> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("obter_chrome_ext_v3.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;

        let opt: Option<LinhaChromeSessaoExtV3> =
            sqlx::query_as("SELECT * FROM chrome_sessoes_ext_v3 WHERE sessao_id = ?1")
                .bind(sessao_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("obter_chrome_ext_v3.select", e))?;
        let Some(ext) = opt else {
            return Err(ErroC7::nao_encontrado(
                ERRO_NAO_ENCONTRADO,
                "Metadados v0.3 da sessão Chrome não encontrados.",
            ));
        };
        exigir_mesmo_dono(&ext.pessoa, ator)?;
        Ok(ext)
    }

    /// Lista extensões v0.3 da pessoa (usa `idx_chrome_ext_v3_pessoa`).
    pub async fn listar_chrome_ext_v3_pessoa(
        &self,
        pessoa: &str,
        ator: &AtorC7,
    ) -> Result<Vec<LinhaChromeSessaoExtV3>, ErroC7> {
        exigir_mesmo_dono(pessoa, ator)?;
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("listar_chrome_ext_v3_pessoa.acquire", e))?;
        let _ =
            carregar_e_autorizar_conta_conn(&mut conn, ator, RequisitoAuthC7::LEITURA_CONTA, None)
                .await?;

        sqlx::query_as(
            "SELECT * FROM chrome_sessoes_ext_v3 WHERE pessoa = ?1 ORDER BY atualizado_em DESC",
        )
        .bind(pessoa)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("listar_chrome_ext_v3_pessoa.select", e))
    }

    /// Altera estado (`ativo` | `pausado`) em `chrome_sessoes`, recusando com `409` qualquer
    /// tentativa de reativar sessão já revogada (`C7-21.3`).
    pub async fn alterar_estado_chrome_sessao(
        &self,
        sessao_id: i64,
        novo_estado: EstadoChromeSessao,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<(), ErroC7> {
        if novo_estado == EstadoChromeSessao::Revogado {
            let _ = self
                .revogar_sessao_chrome_irreversivel(
                    sessao_id,
                    "revogada_pelo_titular",
                    ator,
                    agora_s,
                )
                .await?;
            return Ok(());
        }

        tx_imediata!(&self.pool_nucleo, |conn| {
            let conta =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ESCRITA_PESSOA, None)
                    .await?;
            let row = sqlx::query("SELECT email, estado FROM chrome_sessoes WHERE id = ?1")
                .bind(sessao_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("alterar_estado_chrome_sessao.select", e))?;
            let Some(row) = row else {
                return Err(ErroC7::nao_encontrado(
                    ERRO_NAO_ENCONTRADO,
                    "Sessão da extensão Chrome não encontrada.",
                ));
            };
            let email: String = sqlx::Row::try_get(&row, "email")
                .map_err(|e| mapear_erro_sqlite("alterar_estado_chrome_sessao.email", e))?;
            let estado: String = sqlx::Row::try_get(&row, "estado")
                .map_err(|e| mapear_erro_sqlite("alterar_estado_chrome_sessao.estado", e))?;
            if !email.eq_ignore_ascii_case(&conta.email) {
                return Err(ErroC7::proibido(
                    ERRO_EXTENSAO_OUTRO_TITULAR,
                    "Sessão da extensão Chrome pertence a outro titular.",
                )
                .com_regra("C7-21.3"));
            }
            if estado == "revogado" {
                return Err(ErroC7::conflito(
                    ERRO_EXTENSAO_SESSAO_REVOGADA,
                    "Sessão revogada é irreversível e não pode voltar a ativo ou pausado.",
                )
                .com_regra("C7-21.3"));
            }

            sqlx::query(
                "UPDATE chrome_sessoes SET estado = ?1, atualizado_em = ?2 WHERE id = ?3 AND estado != 'revogado'",
            )
            .bind(novo_estado.as_str())
            .bind(agora_s.saturating_mul(1000))
            .bind(sessao_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("alterar_estado_chrome_sessao.update", e))?;

            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                SubsistemaAuditoriaC7::ExtensaoV3,
                "extensao_sessao_estado",
                &format!("chrome_sessao:{sessao_id}"),
                "",
                ResultadoAuditoriaC7::Ok,
                &format!("estado={}", novo_estado.as_str()),
                agora_s,
            )
            .await?;

            // Não incluir `slug` (texto livre escolhido pela pessoa, ex.: `notebook-chr-casa-2024`)
            // no envelope de evento para nunca colidir com filtros de segredo Chrome.
            let _ = enfileirar_evento_c7_outbox_conn(
                conn,
                &ator.pessoa,
                "",
                "",
                &format!("chrome_sessao:{sessao_id}"),
                "extensao.sessao_estado",
                &json!({
                    "sessao_id": sessao_id,
                    "estado": novo_estado.as_str(),
                    "abas_total": 0,
                }),
                &formatar_iso8601_utc(agora_s),
                agora_s,
                true,
            )
            .await?;

            Ok(())
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(())
    }

    /// Executa revogação irreversível em `chrome_sessoes` + `chrome_sessoes_ext_v3` + cancela
    /// comandos pendentes em `chrome_comandos` (`C7-21.3`).
    pub async fn revogar_sessao_chrome_irreversivel(
        &self,
        sessao_id: i64,
        motivo: &str,
        ator: &AtorC7,
        agora_s: i64,
    ) -> Result<ResultadoRevogacaoChrome, ErroC7> {
        // Nunca aborta uma revogação por texto livre no motivo: redige eventuais padrões proibidos.
        let motivo_red = sanitizar_segredos_chrome_em_texto(motivo.trim(), true);
        let motivo_limpo = truncar_utf8_bytes(&motivo_red, 240);
        let entropia = hex_csprng(24)?;
        let novo_token_hash =
            sha256_hex_bytes(format!("revogado:{sessao_id}:{agora_s}:{entropia}").as_bytes());
        let sufixo_colisao = hex_csprng(3)?;

        let res = tx_imediata!(&self.pool_nucleo, |conn| {
            let conta =
                carregar_e_autorizar_conta_conn(conn, ator, RequisitoAuthC7::ESCRITA_PESSOA, None)
                    .await?;
            let row = sqlx::query("SELECT email, slug, estado FROM chrome_sessoes WHERE id = ?1")
                .bind(sessao_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("revogar_sessao_chrome.select", e))?;
            let Some(row) = row else {
                return Err(ErroC7::nao_encontrado(
                    ERRO_NAO_ENCONTRADO,
                    "Sessão da extensão Chrome não encontrada.",
                ));
            };
            let email: String = sqlx::Row::try_get(&row, "email")
                .map_err(|e| mapear_erro_sqlite("revogar_sessao_chrome.email", e))?;
            let slug: String = sqlx::Row::try_get(&row, "slug")
                .map_err(|e| mapear_erro_sqlite("revogar_sessao_chrome.slug", e))?;
            let estado: String = sqlx::Row::try_get(&row, "estado")
                .map_err(|e| mapear_erro_sqlite("revogar_sessao_chrome.estado", e))?;

            if !email.eq_ignore_ascii_case(&conta.email) {
                return Err(ErroC7::proibido(
                    ERRO_EXTENSAO_OUTRO_TITULAR,
                    "Sessão da extensão Chrome pertence a outro titular.",
                )
                .com_regra("C7-21.3"));
            }
            if estado == "revogado" {
                return Err(ErroC7::conflito(
                    ERRO_EXTENSAO_SESSAO_REVOGADA,
                    "Sessão da extensão Chrome já foi revogada irreversivelmente.",
                )
                .com_regra("C7-21.3"));
            }

            let slug_base = arquivar_slug_revogado(&slug, sessao_id);
            let colide: Option<i64> = sqlx::query_scalar(
                "SELECT id FROM chrome_sessoes WHERE email = ?1 AND slug = ?2 AND id != ?3 LIMIT 1",
            )
            .bind(&email)
            .bind(&slug_base)
            .bind(sessao_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("revogar_sessao_chrome.check_slug", e))?;
            let slug_arq = if colide.is_some() {
                format!("r-{sessao_id}-{sufixo_colisao}")
            } else {
                slug_base
            };

            let agora_ms = agora_s.saturating_mul(1000);
            let upd = sqlx::query(
                "UPDATE chrome_sessoes \
                    SET estado = 'revogado', slug = ?1, token_hash = ?2, atualizado_em = ?3 \
                  WHERE id = ?4 AND estado != 'revogado'",
            )
            .bind(&slug_arq)
            .bind(&novo_token_hash)
            .bind(agora_ms)
            .bind(sessao_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("revogar_sessao_chrome.update", e))?;
            if upd.rows_affected() == 0 {
                return Err(ErroC7::conflito(
                    ERRO_EXTENSAO_SESSAO_REVOGADA,
                    "Sessão da extensão Chrome revogada concorrentemente.",
                ));
            }

            sqlx::query(
                "INSERT INTO chrome_sessoes_ext_v3 \
                    (sessao_id, pessoa, allowlist_transfer_json, perguntar_dominio_novo, \
                     tab_group_cor, revogada_em, motivo_revogacao, atualizado_em) \
                 VALUES (?1, ?2, '[]', 1, 'purple', ?3, ?4, ?3) \
                 ON CONFLICT(sessao_id) DO UPDATE SET \
                    revogada_em      = excluded.revogada_em, \
                    motivo_revogacao = excluded.motivo_revogacao, \
                    atualizado_em    = excluded.atualizado_em",
            )
            .bind(sessao_id)
            .bind(&ator.pessoa)
            .bind(agora_s)
            .bind(&motivo_limpo)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("revogar_sessao_chrome.ext_v3", e))?;

            let cmds = sqlx::query(
                "UPDATE chrome_comandos \
                    SET estado = 'erro', erro = 'extensao.sessao_revogada', fim_em = ?1 \
                  WHERE sessao_id = ?2 AND estado = 'pendente'",
            )
            .bind(agora_ms)
            .bind(sessao_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("revogar_sessao_chrome.comandos", e))?;

            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                &ator.pessoa,
                SubsistemaAuditoriaC7::ExtensaoV3,
                "extensao_sessao_revogar",
                &format!("chrome_sessao:{sessao_id}"),
                "",
                ResultadoAuditoriaC7::Ok,
                &format!("comandos_cancelados={}", cmds.rows_affected()),
                agora_s,
            )
            .await?;

            let _ = enfileirar_evento_c7_outbox_conn(
                conn,
                &ator.pessoa,
                "",
                "",
                &format!("chrome_sessao:{sessao_id}"),
                "extensao.sessao_estado",
                &json!({
                    "sessao_id": sessao_id,
                    "estado": "revogado",
                    "abas_total": 0,
                }),
                &formatar_iso8601_utc(agora_s),
                agora_s,
                true,
            )
            .await?;

            Ok(ResultadoRevogacaoChrome {
                sessao_id,
                slug_arquivado: slug_arq,
                comandos_cancelados: cmds.rows_affected(),
                revogada_em: agora_s,
            })
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(res)
    }

    /// Executa a cascata de encerramento de recursos C7 para uma conta (`C7-05.1`):
    /// - [`ModoCascata::Leve`] (sair, revogação de aparelho, troca de senha, reset de 2FA ou
    ///   saída de área `PS-C1` quando `area_id.is_some()`): encerra apenas sessões CDP ativas,
    ///   destrói perfis efêmeros e revoga credenciais SOCKS5 efêmeras, preservando perfis
    ///   persistentes, `chrome_sessoes`, consentimentos permanentes, rotas e preferências;
    /// - [`ModoCascata::Suspensao`]: além do modo `Leve` na conta inteira, revoga irreversivelmente
    ///   todas as sessões `chrome_sessoes` (Onda 7 e v0.3), cancela ajudas/pedidos pendentes e
    ///   revoga consentimentos ativos;
    /// - [`ModoCascata::SoApps`]: além de `Suspensao`, remove todos os perfis, rotas de saída e
    ///   preferências de proxy, liberando o trigger `trg_auth_contas_rebaixar_so_apps_c7`.
    pub async fn executar_cascata_encerramento_conta(
        &self,
        pessoa: &str,
        motivo: &str,
        modo: ModoCascata,
        area_id: Option<&str>,
        agora_s: i64,
    ) -> Result<ResumoLimpezaContaC7, ErroC7> {
        let motivo_red = sanitizar_segredos_chrome_em_texto(motivo.trim(), true);
        let motivo_limpo = truncar_utf8_bytes(&motivo_red, 240);
        let entropia_base = hex_csprng(16)?;
        let agora_ms = agora_s.saturating_mul(1000);
        let hora_iso = formatar_iso8601_utc(agora_s);
        let escopo_area = if modo == ModoCascata::Leve {
            area_id.map(str::trim).filter(|s| !s.is_empty())
        } else {
            None
        };

        let resumo = tx_imediata!(&self.pool_nucleo, |conn| {
            let email_opt: Option<String> =
                sqlx::query_scalar("SELECT email FROM auth_contas WHERE pessoa = ?1")
                    .bind(pessoa)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("cascata_conta.email", e))?;
            let Some(email) = email_opt else {
                return Err(ErroC7::nao_encontrado(
                    ERRO_NAO_ENCONTRADO,
                    "Conta não encontrada em auth_contas.",
                ));
            };

            let cdp_rows = match escopo_area {
                Some(aid) => sqlx::query(
                    "UPDATE navegador_sessoes_cdp \
                        SET estado = 'encerrada', fps_alvo = 0, assinantes_qtd = 0, encerrada_em = ?1 \
                      WHERE dono_pessoa = ?2 AND area_id = ?3 AND estado != 'encerrada' \
                     RETURNING id, perfil_id, area_id, modo_controle, estado",
                )
                .bind(agora_s)
                .bind(pessoa)
                .bind(aid)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("cascata_conta.cdp_area", e))?,
                None => sqlx::query(
                    "UPDATE navegador_sessoes_cdp \
                        SET estado = 'encerrada', fps_alvo = 0, assinantes_qtd = 0, encerrada_em = ?1 \
                      WHERE dono_pessoa = ?2 AND estado != 'encerrada' \
                     RETURNING id, perfil_id, area_id, modo_controle, estado",
                )
                .bind(agora_s)
                .bind(pessoa)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("cascata_conta.cdp", e))?,
            };
            for r in &cdp_rows {
                let id: String = sqlx::Row::try_get(r, "id")
                    .map_err(|e| mapear_erro_sqlite("cascata_conta.cdp.id", e))?;
                let perfil_id: String = sqlx::Row::try_get(r, "perfil_id")
                    .map_err(|e| mapear_erro_sqlite("cascata_conta.cdp.perfil_id", e))?;
                let area_r: Option<String> = sqlx::Row::try_get(r, "area_id")
                    .map_err(|e| mapear_erro_sqlite("cascata_conta.cdp.area_id", e))?;
                let modo_c: String = sqlx::Row::try_get(r, "modo_controle")
                    .map_err(|e| mapear_erro_sqlite("cascata_conta.cdp.modo_controle", e))?;
                let estado_r: String = sqlx::Row::try_get(r, "estado")
                    .map_err(|e| mapear_erro_sqlite("cascata_conta.cdp.estado", e))?;
                let _ = enfileirar_evento_c7_outbox_conn(
                    conn,
                    pessoa,
                    area_r.as_deref().unwrap_or(""),
                    "",
                    &id,
                    "navegador.sessao_estado",
                    &json!({
                        "perfil_id": perfil_id,
                        "sessao_nav": id,
                        "estado": estado_r,
                        "modo_controle": modo_c,
                    }),
                    &hora_iso,
                    agora_s,
                    true,
                )
                .await?;
            }
            let sessoes_cdp_encerradas = u64::try_from(cdp_rows.len()).unwrap_or(0);

            let perfis_res = match (modo, escopo_area) {
                (ModoCascata::SoApps, _) => {
                    sqlx::query("DELETE FROM navegador_perfis WHERE pessoa = ?1")
                        .bind(pessoa)
                        .execute(&mut *conn)
                        .await
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.perfis_todos", e))?
                }
                (ModoCascata::Leve, Some(aid)) => sqlx::query(
                    "DELETE FROM navegador_perfis \
                      WHERE pessoa = ?1 AND area_id = ?2 AND tipo = 'efemero'",
                )
                .bind(pessoa)
                .bind(aid)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("cascata_conta.perfis_efemeros_area", e))?,
                (ModoCascata::Leve, None) | (ModoCascata::Suspensao, _) => sqlx::query(
                    "DELETE FROM navegador_perfis WHERE pessoa = ?1 AND tipo = 'efemero'",
                )
                .bind(pessoa)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("cascata_conta.perfis_efemeros", e))?,
            };

            let creds_res = sqlx::query(
                "UPDATE no_proxy_credenciais \
                    SET revogado_em = ?1 \
                  WHERE pessoa = ?2 AND revogado_em IS NULL",
            )
            .bind(agora_s)
            .bind(pessoa)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("cascata_conta.credenciais", e))?;

            let (
                ajudas_canceladas,
                pedidos_proxy_cancelados,
                consentimentos_revogados,
                chrome_revogadas,
            ) = if matches!(modo, ModoCascata::Suspensao | ModoCascata::SoApps) {
                let ajudas_rows = sqlx::query(
                    "UPDATE navegador_ajudas \
                        SET estado = 'recusada', resolvido_em = ?1 \
                      WHERE pessoa = ?2 AND estado IN ('aberta', 'assumida') \
                     RETURNING id, origem_tipo, no_id, host_alvo, ref_push, estado",
                )
                .bind(agora_s)
                .bind(pessoa)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("cascata_conta.ajudas", e))?;
                for r in &ajudas_rows {
                    let id: String = sqlx::Row::try_get(r, "id")
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.ajudas.id", e))?;
                    let origem_tipo: String = sqlx::Row::try_get(r, "origem_tipo")
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.ajudas.origem_tipo", e))?;
                    let no_id: Option<String> = sqlx::Row::try_get(r, "no_id")
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.ajudas.no_id", e))?;
                    let host_alvo: String = sqlx::Row::try_get(r, "host_alvo")
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.ajudas.host_alvo", e))?;
                    let ref_push: String = sqlx::Row::try_get(r, "ref_push")
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.ajudas.ref_push", e))?;
                    let estado_r: String = sqlx::Row::try_get(r, "estado")
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.ajudas.estado", e))?;
                    let _ = enfileirar_evento_c7_outbox_conn(
                        conn,
                        pessoa,
                        "",
                        no_id.as_deref().unwrap_or(""),
                        "",
                        "navegador.ajuda_resolvida",
                        &json!({
                            "ajuda_id": id,
                            "ref_push": ref_push,
                            "origem_tipo": origem_tipo,
                            "host_alvo": host_alvo,
                            "estado": estado_r,
                        }),
                        &hora_iso,
                        agora_s,
                        true,
                    )
                    .await?;
                }

                let pedidos_rows = sqlx::query(
                    "UPDATE no_proxy_pedidos \
                        SET estado = 'negado', decidido_em = ?1 \
                      WHERE pessoa = ?2 AND estado = 'pendente' \
                     RETURNING id, no_id, dominio_registravel, recurso, origem, estado",
                )
                .bind(agora_s)
                .bind(pessoa)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("cascata_conta.pedidos", e))?;
                for r in &pedidos_rows {
                    let id: String = sqlx::Row::try_get(r, "id")
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.pedidos.id", e))?;
                    let no_id: String = sqlx::Row::try_get(r, "no_id")
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.pedidos.no_id", e))?;
                    let dom: String = sqlx::Row::try_get(r, "dominio_registravel")
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.pedidos.dom", e))?;
                    let recurso: String = sqlx::Row::try_get(r, "recurso")
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.pedidos.recurso", e))?;
                    let origem: String = sqlx::Row::try_get(r, "origem")
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.pedidos.origem", e))?;
                    let estado_r: String = sqlx::Row::try_get(r, "estado")
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.pedidos.estado", e))?;
                    let _ = enfileirar_evento_c7_outbox_conn(
                        conn,
                        pessoa,
                        "",
                        &no_id,
                        "",
                        "proxy.pedido_decidido",
                        &json!({
                            "pedido_id": id,
                            "no_id": no_id,
                            "dominio_registravel": dom,
                            "recurso": recurso,
                            "origem": origem,
                            "estado": estado_r,
                        }),
                        &hora_iso,
                        agora_s,
                        true,
                    )
                    .await?;
                }

                let cons_res = sqlx::query(
                    "UPDATE no_proxy_consentimentos \
                            SET revogado_em = ?1, atualizado_em = ?1 \
                          WHERE pessoa = ?2 AND revogado_em IS NULL",
                )
                .bind(agora_s)
                .bind(pessoa)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("cascata_conta.consentimentos", e))?;

                // Revoga todas as sessões Chrome ativas/pausadas (Onda 7 e v0.3).
                let sessoes_chrome = sqlx::query(
                    "SELECT DISTINCT s.id, s.email, s.slug \
                           FROM chrome_sessoes s \
                           LEFT JOIN chrome_sessoes_ext_v3 e ON e.sessao_id = s.id \
                          WHERE s.estado != 'revogado' \
                            AND (e.pessoa = ?1 OR lower(s.email) = lower(?2))",
                )
                .bind(pessoa)
                .bind(&email)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("cascata_conta.listar_chrome", e))?;

                let mut revogadas = 0u64;
                for (idx, r) in sessoes_chrome.iter().enumerate() {
                    let sid: i64 = sqlx::Row::try_get(r, "id")
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.chrome_id", e))?;
                    let s_email: String = sqlx::Row::try_get(r, "email")
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.chrome_email", e))?;
                    let s_slug: String = sqlx::Row::try_get(r, "slug")
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.chrome_slug", e))?;

                    let slug_base = arquivar_slug_revogado(&s_slug, sid);
                    let colide: Option<i64> = sqlx::query_scalar(
                            "SELECT id FROM chrome_sessoes WHERE email = ?1 AND slug = ?2 AND id != ?3 LIMIT 1",
                        )
                        .bind(&s_email)
                        .bind(&slug_base)
                        .bind(sid)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.chrome_slug_colide", e))?;
                    let slug_arq = if colide.is_some() {
                        format!("r-{sid}-{idx:02x}")
                    } else {
                        slug_base
                    };

                    let novo_hash = sha256_hex_bytes(
                        format!("cascata:{sid}:{agora_s}:{idx}:{entropia_base}").as_bytes(),
                    );
                    let u = sqlx::query(
                            "UPDATE chrome_sessoes \
                                SET estado = 'revogado', slug = ?1, token_hash = ?2, atualizado_em = ?3 \
                              WHERE id = ?4 AND estado != 'revogado'",
                        )
                        .bind(&slug_arq)
                        .bind(&novo_hash)
                        .bind(agora_ms)
                        .bind(sid)
                        .execute(&mut *conn)
                        .await
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.revogar_chrome", e))?;
                    revogadas = revogadas.saturating_add(u.rows_affected());

                    sqlx::query(
                        "UPDATE chrome_sessoes_ext_v3 \
                                SET revogada_em = ?1, motivo_revogacao = ?2, atualizado_em = ?1 \
                              WHERE sessao_id = ?3",
                    )
                    .bind(agora_s)
                    .bind(&motivo_limpo)
                    .bind(sid)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("cascata_conta.ext_v3_rev", e))?;

                    sqlx::query(
                            "UPDATE chrome_comandos \
                                SET estado = 'erro', erro = 'extensao.sessao_revogada', fim_em = ?1 \
                              WHERE sessao_id = ?2 AND estado = 'pendente'",
                        )
                        .bind(agora_ms)
                        .bind(sid)
                        .execute(&mut *conn)
                        .await
                        .map_err(|e| mapear_erro_sqlite("cascata_conta.chrome_cmds", e))?;

                    let _ = enfileirar_evento_c7_outbox_conn(
                        conn,
                        pessoa,
                        "",
                        "",
                        &format!("chrome_sessao:{sid}"),
                        "extensao.sessao_estado",
                        &json!({
                            "sessao_id": sid,
                            "estado": "revogado",
                            "abas_total": 0,
                        }),
                        &hora_iso,
                        agora_s,
                        true,
                    )
                    .await?;
                }

                (
                    u64::try_from(ajudas_rows.len()).unwrap_or(0),
                    u64::try_from(pedidos_rows.len()).unwrap_or(0),
                    cons_res.rows_affected(),
                    revogadas,
                )
            } else {
                (0, 0, 0, 0)
            };

            let (rotas_removidas, preferencias_removidas) = if modo == ModoCascata::SoApps {
                let r = sqlx::query("DELETE FROM navegador_rotas_saida WHERE pessoa = ?1")
                    .bind(pessoa)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("cascata_conta.rotas", e))?
                    .rows_affected();
                let p = sqlx::query("DELETE FROM no_proxy_preferencias WHERE pessoa = ?1")
                    .bind(pessoa)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("cascata_conta.prefs", e))?
                    .rows_affected();
                (r, p)
            } else {
                (0, 0)
            };

            let out = ResumoLimpezaContaC7 {
                sessoes_cdp_encerradas,
                perfis_removidos: perfis_res.rows_affected(),
                ajudas_canceladas,
                pedidos_proxy_cancelados,
                consentimentos_revogados,
                credenciais_revogadas: creds_res.rows_affected(),
                rotas_removidas,
                preferencias_removidas,
                chrome_sessoes_revogadas: chrome_revogadas,
            };

            let acao_aud = match modo {
                ModoCascata::Leve => "conta_cascata_leve_c7",
                ModoCascata::Suspensao => "conta_cascata_suspensao_c7",
                ModoCascata::SoApps => "conta_limpar_so_apps_c7",
            };
            let _ = enfileirar_auditoria_c7_outbox_conn(
                conn,
                pessoa,
                SubsistemaAuditoriaC7::ExtensaoV3,
                acao_aud,
                pessoa,
                "",
                ResultadoAuditoriaC7::Ok,
                &format!(
                    "cdp={} perfis={} ajudas={} pedidos={} chrome={}",
                    out.sessoes_cdp_encerradas,
                    out.perfis_removidos,
                    out.ajudas_canceladas,
                    out.pedidos_proxy_cancelados,
                    out.chrome_sessoes_revogadas
                ),
                agora_s,
            )
            .await?;

            Ok(out)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;
        Ok(resumo)
    }

    // ── Bloco H: `obscura_execucoes_log`, `navegador_auditoria_ext` e `registro` ────────────

    /// Registra uma execução leve do motor headless `Obscura` em `eventos.db::obscura_execucoes_log`.
    pub async fn registrar_execucao_obscura(
        &self,
        entrada: &EntradaLogObscura,
    ) -> Result<i64, ErroC7> {
        let host = sanitizar_host_auditoria(&entrada.host_alvo)?;
        let acao = entrada.acao.trim();
        if acao.is_empty() || acao.len() > 64 {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "acao em obscura_execucoes_log deve ter entre 1 e 64 bytes.",
            )
            .com_regra("C7-26"));
        }
        let sessao_id = truncar_utf8_bytes(entrada.sessao_id.trim(), 128);
        let dur_i64 = i64::try_from(entrada.duracao_ms).unwrap_or(i64::MAX);
        let rss_i64 = i64::try_from(entrada.rss_pico_kib).unwrap_or(i64::MAX);

        tx_imediata!(&self.pool_eventos, |conn| {
            let row = sqlx::query(
                "INSERT INTO obscura_execucoes_log \
                    (pessoa, sessao_id, host_alvo, acao, duracao_ms, rss_pico_kib, bloqueado_ssrf, em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                 RETURNING id",
            )
            .bind(&entrada.pessoa)
            .bind(&sessao_id)
            .bind(&host)
            .bind(acao)
            .bind(dur_i64)
            .bind(rss_i64)
            .bind(i64::from(entrada.bloqueado_ssrf))
            .bind(entrada.em)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("registrar_execucao_obscura.insert", e))?;
            sqlx::Row::try_get(&row, "id")
                .map_err(|e| mapear_erro_sqlite("registrar_execucao_obscura.id", e))
        })
    }

    /// Lista execuções do `Obscura` para o titular (usa `idx_obscura_log_pessoa_em`).
    pub async fn listar_execucoes_obscura(
        &self,
        pessoa: &str,
        limite: u32,
        ator: &AtorC7,
    ) -> Result<Vec<LinhaObscuraExecucaoLog>, ErroC7> {
        exigir_mesmo_dono(pessoa, ator)?;
        let lim = i64::from(limite.clamp(1, 500));
        let mut conn_n = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("listar_execucoes_obscura.acquire_n", e))?;
        let _ = carregar_e_autorizar_conta_conn(
            &mut conn_n,
            ator,
            RequisitoAuthC7::LEITURA_CONTA,
            None,
        )
        .await?;
        drop(conn_n);

        sqlx::query_as(
            "SELECT * FROM obscura_execucoes_log WHERE pessoa = ?1 ORDER BY em DESC LIMIT ?2",
        )
        .bind(pessoa)
        .bind(lim)
        .fetch_all(&self.pool_eventos)
        .await
        .map_err(|e| mapear_erro_sqlite("listar_execucoes_obscura.select", e))
    }

    /// Grava diretamente em `eventos.db::navegador_auditoria_ext` validando bloqueio de segredos
    /// Chrome (`orqchrome:`, `CHR-XXXX-XXXX`, `ORQ-XXXX-XXXX` Crockford Base32, `localStorage`) e
    /// preservando integralmente nomes `orq-*` em minúsculas (`C7-23.3`).
    pub async fn registrar_auditoria_navegador(
        &self,
        entrada: &EntradaAuditoriaNavegador,
    ) -> Result<i64, ErroC7> {
        let acao = entrada.acao.trim();
        if acao.is_empty() || acao.len() > 80 {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "acao em navegador_auditoria_ext deve ter entre 1 e 80 bytes.",
            )
            .com_regra("C7-26"));
        }
        if entrada.alvo_id.len() > 128 {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "alvo_id excede 128 bytes.",
            )
            .com_regra("C7-26"));
        }
        if entrada.detalhe.len() > MAX_BYTES_DETALHE_AUDITORIA {
            return Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                format!("detalhe excede {MAX_BYTES_DETALHE_AUDITORIA} bytes UTF-8."),
            )
            .com_regra("C7-26"));
        }
        validar_sem_segredo_chrome(&entrada.alvo_id, "alvo_id")?;
        validar_sem_segredo_chrome(&entrada.detalhe, "detalhe")?;
        let host_alvo = sanitizar_host_auditoria(&entrada.host_alvo)?;

        tx_imediata!(&self.pool_eventos, |conn| {
            let row = sqlx::query(
                "INSERT INTO navegador_auditoria_ext \
                    (pessoa, subsistema, acao, alvo_id, host_alvo, resultado, detalhe, em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                 RETURNING id",
            )
            .bind(&entrada.pessoa)
            .bind(entrada.subsistema.as_str())
            .bind(acao)
            .bind(&entrada.alvo_id)
            .bind(&host_alvo)
            .bind(entrada.resultado.as_str())
            .bind(&entrada.detalhe)
            .bind(entrada.em)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("registrar_auditoria_navegador.insert", e))?;
            sqlx::Row::try_get(&row, "id")
                .map_err(|e| mapear_erro_sqlite("registrar_auditoria_navegador.id", e))
        })
    }

    /// Lista auditoria de navegador do titular (usa `idx_nav_aud_pessoa_em`).
    pub async fn listar_auditoria_navegador_pessoa(
        &self,
        pessoa: &str,
        limite: u32,
        ator: &AtorC7,
    ) -> Result<Vec<LinhaAuditoriaNavegador>, ErroC7> {
        exigir_mesmo_dono(pessoa, ator)?;
        let lim = i64::from(limite.clamp(1, 500));
        let mut conn_n =
            self.pool_nucleo.acquire().await.map_err(|e| {
                mapear_erro_sqlite("listar_auditoria_navegador_pessoa.acquire_n", e)
            })?;
        let _ = carregar_e_autorizar_conta_conn(
            &mut conn_n,
            ator,
            RequisitoAuthC7::LEITURA_CONTA,
            None,
        )
        .await?;
        drop(conn_n);

        sqlx::query_as(
            "SELECT * FROM navegador_auditoria_ext WHERE pessoa = ?1 ORDER BY em DESC LIMIT ?2",
        )
        .bind(pessoa)
        .bind(lim)
        .fetch_all(&self.pool_eventos)
        .await
        .map_err(|e| mapear_erro_sqlite("listar_auditoria_navegador_pessoa.select", e))
    }

    /// Lista auditoria de navegador por subsistema (admin-only; usa `idx_nav_aud_sub_em`).
    pub async fn listar_auditoria_navegador_subsistema(
        &self,
        subsistema: SubsistemaAuditoriaC7,
        limite: u32,
        ator: &AtorC7,
    ) -> Result<Vec<LinhaAuditoriaNavegador>, ErroC7> {
        let lim = i64::from(limite.clamp(1, 500));
        let mut conn_n = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("listar_auditoria_navegador_sub.acquire_n", e))?;
        let info = carregar_e_autorizar_conta_conn(
            &mut conn_n,
            ator,
            RequisitoAuthC7::LEITURA_CONTA,
            None,
        )
        .await?;
        if info.papel != "administrador" || ator.papel != PapelContaC7::Administrador {
            return Err(ErroC7::proibido(
                ERRO_REQUER_ADMIN_N3,
                "Consulta global de auditoria por subsistema é restrita a administradores.",
            )
            .com_regra("C7-27"));
        }
        drop(conn_n);

        sqlx::query_as(
            "SELECT * FROM navegador_auditoria_ext WHERE subsistema = ?1 ORDER BY em DESC LIMIT ?2",
        )
        .bind(subsistema.as_str())
        .bind(lim)
        .fetch_all(&self.pool_eventos)
        .await
        .map_err(|e| mapear_erro_sqlite("listar_auditoria_navegador_sub.select", e))
    }

    /// Lista entradas recentes de `eventos.db::registro` (trilha drenada do outbox).
    pub async fn listar_registro_auditoria(
        &self,
        limite: u32,
    ) -> Result<Vec<LinhaRegistroAuditoria>, ErroC7> {
        let lim = i64::from(limite.clamp(1, 500));
        sqlx::query_as("SELECT * FROM registro ORDER BY id DESC LIMIT ?1")
            .bind(lim)
            .fetch_all(&self.pool_eventos)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_registro_auditoria", e))
    }
}
