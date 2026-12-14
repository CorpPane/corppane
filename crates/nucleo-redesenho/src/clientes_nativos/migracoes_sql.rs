//! Migrações SQLite `052` (`nucleo.db`) e `005` (`eventos.db`) para Clientes Nativos (`CADERNO-9`).
//!
//! Operam de forma estritamente aditiva e idempotente sobre o esquema base `046`–`049` de
//! `nucleo.db` e `001`–`003` de `eventos.db`, sempre sob:
//! - `PRAGMA foreign_keys = ON;`
//! - `PRAGMA recursive_triggers = ON;`
//!
//! Mapeamento canônico entre conceitos do `CADERNO-9` e o banco único `049` + `052` / `003` + `005`:
//! - **Aparelhos**: `sessoes_dispositivo` (`049`) + triggers de bloqueio de conta suspensa/`so_apps` (`052`).
//! - **Pareamentos**: `aparelhos_pareamento_desafios` (`049`) + `aparelhos_pareamento_meta` (`052`) + trigger de estado terminal (`052`).
//! - **Tokens de aparelho**: `aparelhos_tokens_acesso`, `aparelhos_tokens_refresh`, `aparelhos_tokens_avisos` (`049`) + `aparelhos_refresh_graca` e trigger de revogação irreversível (`052`).
//! - **DPoP anti-replay**: `dpop_jti_usados` (`052`).
//! - **Desafios Nível 3**: `auth_desafios` (`049`) + `desafios_nivel3_itens` + triggers bloqueando conta suspensa/`so_apps`/não-admin e reuso (`052`).
//! - **Delta & Guarda A4**: `eventos_consumo` (`003`) + `a4_entregas_cursor` com trigger monotônico (`052`).
//! - **Uploads & Mídia Range 206**: `uploads_sessoes` (`049`) + `uploads_sessoes_meta`, `midias_objetos` e trigger de offset monotônico (`052`).
//! - **Push neutro **: `push_inscricoes`, `push_preferencias`, `estados_leitura` (`049`) + `avisos_refs_push`, `push_inscricoes_estado`, `push_foco_ativo`, `push_dedup_chaves` (`052`) + `push_entregas` (`003`) e trilha imutável `eventos_seguranca_aparelhos` + triggers append-only (`005`).

use nucleo_fundacao::banco::{Banco, MigracaoSql, abrir_banco_com_migracoes};
use nucleo_fundacao::esquema::{
    SQL_EVENTOS_001, SQL_EVENTOS_002, SQL_EVENTOS_003, SQL_NUCLEO_046, SQL_NUCLEO_047,
    SQL_NUCLEO_048, SQL_NUCLEO_049,
};
use sqlx::SqlitePool;

use super::ErroClienteNativo;

/// Versão alvo da migração de Clientes Nativos em `nucleo.db`.
pub const VERSAO_MIGRACAO_NUCLEO_CLIENTES_NATIVOS: u32 = 52;

/// Versão alvo da migração de eventos/trilha imutável em `eventos.db`.
pub const VERSAO_MIGRACAO_EVENTOS_CLIENTES_NATIVOS: u32 = 5;

/// Migração `052` (`nucleo.db`): tabelas complementares, índices e triggers de invariantes do `CADERNO-9`.
///
/// Projetada para aplicação 100% idempotente (2× ou mais) sobre `046`–`049` com
/// `PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;`.
pub const SQL_MIGRACAO_052_NUCLEO: &str = r#"
-- Migração 052 (nucleo.db): Clientes Nativos (Desktop + Mobile — CADERNO-9 / M1-DOM-1)
-- Executar sempre com PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;

-- 1. Anti-replay de provas DPoP por aparelho (CM-11)
CREATE TABLE IF NOT EXISTS dpop_jti_usados (
    aparelho_id         TEXT NOT NULL REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE CASCADE,
    jti_hash            TEXT NOT NULL CHECK (length(jti_hash) = 64),
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    PRIMARY KEY (aparelho_id, jti_hash),
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 300)
);
CREATE INDEX IF NOT EXISTS idx_dpop_jti_expira ON dpop_jti_usados(expira_em);

-- 2. Metadados do protocolo Commit-then-Reveal de pareamento (CM-10)
CREATE TABLE IF NOT EXISTS aparelhos_pareamento_meta (
    desafio_id                  TEXT PRIMARY KEY REFERENCES aparelhos_pareamento_desafios(desafio_id) ON DELETE CASCADE,
    nonce_servidor_hex          TEXT NOT NULL CHECK (length(nonce_servidor_hex) = 64),
    chave_servidor_pub          TEXT NOT NULL DEFAULT '',
    credencial_hash_usada       TEXT NOT NULL DEFAULT '',
    comprometido_em             INTEGER,
    revelado_em                 INTEGER,
    confirmado_em               INTEGER,
    aparelho_criado_id          TEXT REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE SET NULL,
    desafio_n3_confirmacao_id   TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    exige_nivel3                INTEGER NOT NULL DEFAULT 0 CHECK (exige_nivel3 IN (0, 1)),
    origem_http                 TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ap_par_meta_n3
    ON aparelhos_pareamento_meta(desafio_n3_confirmacao_id)
    WHERE desafio_n3_confirmacao_id IS NOT NULL;

-- 3. Metadados de janela de graça de 30 s na rotação de refresh token (CM-12.3)
-- Nunca armazena token em claro; apenas hashes SHA-256 e prazo de graça.
CREATE TABLE IF NOT EXISTS aparelhos_refresh_graca (
    token_hash_anterior  TEXT PRIMARY KEY REFERENCES aparelhos_tokens_refresh(token_hash) ON DELETE CASCADE,
    sucessor_hash        TEXT NOT NULL REFERENCES aparelhos_tokens_refresh(token_hash) ON DELETE CASCADE,
    access_sucessor_hash TEXT CHECK (access_sucessor_hash IS NULL OR length(access_sucessor_hash) = 64),
    avisos_rotacionado   INTEGER NOT NULL DEFAULT 0 CHECK (avisos_rotacionado IN (0, 1)),
    aparelho_id          TEXT NOT NULL REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE CASCADE,
    familia_id           TEXT NOT NULL CHECK (length(familia_id) BETWEEN 16 AND 128),
    graca_ate            INTEGER NOT NULL,
    reaproveitado_em     INTEGER,
    CHECK (token_hash_anterior != sucessor_hash)
);
CREATE INDEX IF NOT EXISTS idx_ap_refresh_graca_ate ON aparelhos_refresh_graca(graca_ate);
CREATE INDEX IF NOT EXISTS idx_ap_refresh_graca_ap  ON aparelhos_refresh_graca(aparelho_id);

-- 4. Itens canônicos (rota + método + SHA-256 do payload) de desafios Nível 3 / lote A5 (CM-27)
CREATE TABLE IF NOT EXISTS desafios_nivel3_itens (
    desafio_id          TEXT NOT NULL REFERENCES auth_desafios(id) ON DELETE CASCADE,
    ordem               INTEGER NOT NULL CHECK (ordem >= 0),
    metodo_http         TEXT NOT NULL CHECK (metodo_http IN ('POST', 'PUT', 'PATCH', 'DELETE')),
    rota_canonica       TEXT NOT NULL CHECK (
                            substr(rota_canonica, 1, 1) = '/'
                            AND substr(rota_canonica, 1, 2) != '//'
                            AND instr(rota_canonica, '..') = 0
                            AND instr(rota_canonica, '\') = 0
                        ),
    payload_sha256      TEXT NOT NULL CHECK (length(payload_sha256) = 64),
    resumo_item_json    TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (desafio_id, ordem)
);

-- 5. Controle monotônico do maior seq_global entregue e confirmado por credencial (Guarda A4 / CM-28.3)
CREATE TABLE IF NOT EXISTS a4_entregas_cursor (
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    credencial_ref          TEXT NOT NULL CHECK (length(credencial_ref) BETWEEN 1 AND 128),
    ultimo_seq_entregue     INTEGER NOT NULL DEFAULT 0 CHECK (ultimo_seq_entregue >= 0),
    ultimo_visto_confirmado INTEGER NOT NULL DEFAULT 0 CHECK (ultimo_visto_confirmado >= 0),
    atualizado_em           INTEGER NOT NULL,
    PRIMARY KEY (pessoa, credencial_ref),
    CHECK (ultimo_visto_confirmado <= ultimo_seq_entregue)
);

-- 6. Referências opacas de avisos para busca sob demanda GET /api/v1/avisos/{ref} (#897 / CM-24.3)
CREATE TABLE IF NOT EXISTS avisos_refs_push (
    ref_opaca           TEXT PRIMARY KEY CHECK (length(ref_opaca) BETWEEN 32 AND 128),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    categoria           TEXT NOT NULL CHECK (categoria IN ('duvida', 'permissao', 'aviso', 'entrega', 'leitura')),
    recurso_tipo        TEXT NOT NULL CHECK (recurso_tipo IN ('sessao', 'conversa', 'duvida', 'aviso', 'entrega', 'permissao')),
    recurso_id          TEXT NOT NULL CHECK (length(recurso_id) BETWEEN 1 AND 128),
    seq_evento          INTEGER NOT NULL DEFAULT 0 CHECK (seq_evento >= 0),
    titulo_curto        TEXT NOT NULL CHECK (length(titulo_curto) BETWEEN 1 AND 120),
    resumo_seguro       TEXT NOT NULL DEFAULT '' CHECK (length(resumo_seguro) <= 280),
    rota_relativa       TEXT NOT NULL CHECK (
                            substr(rota_relativa, 1, 1) = '/'
                            AND substr(rota_relativa, 1, 2) != '//'
                            AND instr(rota_relativa, '..') = 0
                            AND instr(rota_relativa, '\') = 0
                        ),
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    CHECK (expira_em > criado_em)
);
CREATE INDEX IF NOT EXISTS idx_avisos_refs_pessoa ON avisos_refs_push(pessoa, criado_em);
CREATE INDEX IF NOT EXISTS idx_avisos_refs_expira ON avisos_refs_push(expira_em);

-- 7. Estado de backoff e quarentena (410 Gone) por inscrição de push (CM-25)
CREATE TABLE IF NOT EXISTS push_inscricoes_estado (
    inscricao_id        TEXT PRIMARY KEY REFERENCES push_inscricoes(id) ON DELETE CASCADE,
    falhas_consecutivas INTEGER NOT NULL DEFAULT 0 CHECK (falhas_consecutivas >= 0),
    proxima_tentativa_em INTEGER NOT NULL DEFAULT 0 CHECK (proxima_tentativa_em >= 0),
    quarentena_em       INTEGER,
    motivo_quarentena   TEXT NOT NULL DEFAULT '',
    atualizado_em       INTEGER NOT NULL
);

-- 8. Janela de foco ativo em primeiro plano para supressão de push (15 s / CM-25.2)
CREATE TABLE IF NOT EXISTS push_foco_ativo (
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    aparelho_id         TEXT NOT NULL REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE CASCADE,
    recurso_tipo        TEXT NOT NULL CHECK (recurso_tipo IN ('sessao', 'conversa', 'duvida', 'aviso', 'entrega', 'permissao')),
    recurso_id          TEXT NOT NULL CHECK (length(recurso_id) BETWEEN 1 AND 128),
    visto_foco_em       INTEGER NOT NULL,
    PRIMARY KEY (pessoa, aparelho_id)
);
CREATE INDEX IF NOT EXISTS idx_push_foco_recurso ON push_foco_ativo(pessoa, recurso_tipo, recurso_id, visto_foco_em);

-- 9. Deduplicação de envios de push por inscrição e chave de evento
CREATE TABLE IF NOT EXISTS push_dedup_chaves (
    inscricao_id        TEXT NOT NULL REFERENCES push_inscricoes(id) ON DELETE CASCADE,
    chave_dedup         TEXT NOT NULL CHECK (length(chave_dedup) BETWEEN 1 AND 128),
    expira_em           INTEGER NOT NULL,
    PRIMARY KEY (inscricao_id, chave_dedup)
);
CREATE INDEX IF NOT EXISTS idx_push_dedup_expira ON push_dedup_chaves(expira_em);

-- 10. Metadados de verificação SHA-256 de uploads retomáveis (CM-32)
CREATE TABLE IF NOT EXISTS uploads_sessoes_meta (
    upload_id           TEXT PRIMARY KEY REFERENCES uploads_sessoes(upload_id) ON DELETE CASCADE,
    sha256_calculado    TEXT CHECK (sha256_calculado IS NULL OR length(sha256_calculado) = 64),
    ultimo_chunk_em     INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL
);

-- 11. Objetos de mídia com ID opaco >= 128 bits e ETag forte para HTTP Range 206 (CM-34.5)
CREATE TABLE IF NOT EXISTS midias_objetos (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 32 AND 128),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    origem_tipo         TEXT NOT NULL CHECK (origem_tipo IN ('anexo', 'drive', 'arquivo_area', 'ditado')),
    area_id             TEXT REFERENCES areas(id) ON DELETE CASCADE,
    mime                TEXT NOT NULL CHECK (length(mime) BETWEEN 3 AND 128),
    tamanho_bytes       INTEGER NOT NULL CHECK (tamanho_bytes >= 1),
    sha256              TEXT NOT NULL CHECK (length(sha256) = 64),
    etag_forte          TEXT NOT NULL CHECK (
                            length(etag_forte) >= 3
                            AND substr(etag_forte, 1, 1) = '"'
                            AND substr(etag_forte, length(etag_forte), 1) = '"'
                            AND substr(etag_forte, 1, 2) != 'W/'
                        ),
    criado_em           INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_midias_objetos_pessoa ON midias_objetos(pessoa, criado_em);

-- =============================================================================
-- Triggers de invariantes de segurança e monotonicidade (defesa em profundidade)
-- =============================================================================

CREATE TRIGGER IF NOT EXISTS trg_sdev_bloqueia_conta_suspensa_ins
BEFORE INSERT ON sessoes_dispositivo
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'aparelho.conta_nao_ativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_sdev_admin_exige_completo_ins
BEFORE INSERT ON sessoes_dispositivo
WHEN NEW.escopo = 'admin'
 AND NOT EXISTS (
     SELECT 1 FROM auth_contas
      WHERE pessoa = NEW.pessoa
        AND papel = 'administrador'
        AND escopo_acesso = 'completo'
        AND estado = 'ativa'
 )
BEGIN
    SELECT RAISE(ABORT, 'aparelho.escopo_admin_proibido');
END;

CREATE TRIGGER IF NOT EXISTS trg_sdev_bloqueia_conta_suspensa_upd
BEFORE UPDATE OF pessoa ON sessoes_dispositivo
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'aparelho.conta_nao_ativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_sdev_admin_exige_completo_upd
BEFORE UPDATE OF escopo, pessoa ON sessoes_dispositivo
WHEN NEW.escopo = 'admin'
 AND NOT EXISTS (
     SELECT 1 FROM auth_contas
      WHERE pessoa = NEW.pessoa
        AND papel = 'administrador'
        AND escopo_acesso = 'completo'
        AND estado = 'ativa'
 )
BEGIN
    SELECT RAISE(ABORT, 'aparelho.escopo_admin_proibido');
END;

CREATE TRIGGER IF NOT EXISTS trg_pareamento_estado_terminal_upd
BEFORE UPDATE ON aparelhos_pareamento_desafios
WHEN OLD.estado IN ('confirmado', 'recusado', 'queimado')
BEGIN
    SELECT RAISE(ABORT, 'pareamento.estado_terminal');
END;

CREATE TRIGGER IF NOT EXISTS trg_refresh_revogacao_irreversivel_upd
BEFORE UPDATE OF revogado_em ON aparelhos_tokens_refresh
WHEN OLD.revogado_em IS NOT NULL AND NEW.revogado_em IS NULL
BEGIN
    SELECT RAISE(ABORT, 'refresh.revogacao_irreversivel');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_desafios_n3_elegibilidade_ins
BEFORE INSERT ON auth_desafios
WHEN NEW.tipo = 'admin_nivel3'
 AND NOT EXISTS (
     SELECT 1 FROM auth_contas
      WHERE pessoa = NEW.pessoa
        AND estado = 'ativa'
        AND escopo_acesso = 'completo'
        AND papel = 'administrador'
 )
BEGIN
    SELECT RAISE(ABORT, 'nivel3.conta_nao_elegivel');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_desafios_n3_elegibilidade_upd
BEFORE UPDATE ON auth_desafios
WHEN NEW.tipo = 'admin_nivel3'
 AND NEW.estado = 'consumido'
 AND NOT EXISTS (
     SELECT 1 FROM auth_contas
      WHERE pessoa = NEW.pessoa
        AND estado = 'ativa'
        AND escopo_acesso = 'completo'
        AND papel = 'administrador'
 )
BEGIN
    SELECT RAISE(ABORT, 'nivel3.conta_nao_elegivel');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_desafios_estado_terminal_upd
BEFORE UPDATE ON auth_desafios
WHEN OLD.estado IN ('consumido', 'queimado', 'expirado')
BEGIN
    SELECT RAISE(ABORT, 'desafio.estado_terminal');
END;

CREATE TRIGGER IF NOT EXISTS trg_a4_cursor_monotonico_upd
BEFORE UPDATE ON a4_entregas_cursor
WHEN NEW.ultimo_seq_entregue < OLD.ultimo_seq_entregue
  OR NEW.ultimo_visto_confirmado < OLD.ultimo_visto_confirmado
  OR NEW.ultimo_visto_confirmado > NEW.ultimo_seq_entregue
BEGIN
    SELECT RAISE(ABORT, 'a4.cursor_regressivo_ou_adiantado');
END;

CREATE TRIGGER IF NOT EXISTS trg_estados_leitura_monotonico_upd
BEFORE UPDATE OF lido_ate_seq ON estados_leitura
WHEN NEW.lido_ate_seq < OLD.lido_ate_seq
BEGIN
    SELECT RAISE(ABORT, 'leitura.seq_regressivo');
END;

CREATE TRIGGER IF NOT EXISTS trg_uploads_offset_monotonico_upd
BEFORE UPDATE OF offset_bytes ON uploads_sessoes
WHEN NEW.offset_bytes < OLD.offset_bytes OR OLD.estado != 'aberta'
BEGIN
    SELECT RAISE(ABORT, 'upload.offset_regressivo_ou_fechado');
END;
"#;

/// Migração `005` (`eventos.db`): trilha imutável de segurança de aparelhos e triggers append-only.
///
/// Projetada para aplicação 100% idempotente (2× ou mais) sobre `001`–`003` com
/// `PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;`.
pub const SQL_MIGRACAO_005_EVENTOS: &str = r#"
-- Migração 005 (eventos.db): trilha append-only imutável de Clientes Nativos (CADERNO-9 / M1-DOM-1)
-- Executar sempre com PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;

CREATE TABLE IF NOT EXISTS eventos_seguranca_aparelhos (
    seq                     INTEGER PRIMARY KEY AUTOINCREMENT,
    evento_tipo             TEXT NOT NULL CHECK (evento_tipo IN (
                                'pareamento_criado',
                                'pareamento_comprometido',
                                'pareamento_revelado',
                                'pareamento_confirmado',
                                'pareamento_recusado',
                                'pareamento_queimado',
                                'pareamento_mitm_queimado',
                                'pareamento_sas_queimado',
                                'refresh_rotacionado',
                                'refresh_graca_memoria',
                                'refresh_graca_fallback_reinicio',
                                'refresh_reuso_revogado',
                                'aparelho_revogado',
                                'todos_aparelhos_revogados',
                                'dpop_replay_bloqueado',
                                'dpop_chave_divergente',
                                'nivel3_criado',
                                'nivel3_confirmado',
                                'nivel3_rejeitado',
                                'a4_rejeitado'
                            )),
    pessoa                  TEXT NOT NULL CHECK (length(pessoa) BETWEEN 1 AND 128),
    aparelho_id             TEXT NOT NULL DEFAULT '',
    familia_id              TEXT NOT NULL DEFAULT '',
    referencia_id           TEXT NOT NULL DEFAULT '',
    codigo_resultado        TEXT NOT NULL DEFAULT '',
    detalhe_sanitizado_json TEXT NOT NULL DEFAULT '{}',
    criado_em               INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ev_seg_ap_pessoa   ON eventos_seguranca_aparelhos(pessoa, seq);
CREATE INDEX IF NOT EXISTS idx_ev_seg_ap_aparelho ON eventos_seguranca_aparelhos(aparelho_id, seq) WHERE aparelho_id != '';
CREATE INDEX IF NOT EXISTS idx_ev_seg_ap_criado   ON eventos_seguranca_aparelhos(criado_em);
CREATE INDEX IF NOT EXISTS idx_ev_consumo_pessoa_seq ON eventos_consumo(pessoa, seq_global);

-- Imutabilidade estrita (append-only) na trilha de segurança de aparelhos
CREATE TRIGGER IF NOT EXISTS trg_ev_seg_aparelhos_imutavel_upd
BEFORE UPDATE ON eventos_seguranca_aparelhos
BEGIN
    SELECT RAISE(ABORT, 'eventos_seguranca_aparelhos.somente_acrescimo');
END;

CREATE TRIGGER IF NOT EXISTS trg_ev_seg_aparelhos_imutavel_del
BEFORE DELETE ON eventos_seguranca_aparelhos
BEGIN
    SELECT RAISE(ABORT, 'eventos_seguranca_aparelhos.somente_acrescimo');
END;

-- Imutabilidade estrita (append-only) na trilha de entregas de push
CREATE TRIGGER IF NOT EXISTS trg_push_entregas_imutavel_upd
BEFORE UPDATE ON push_entregas
BEGIN
    SELECT RAISE(ABORT, 'push_entregas.somente_acrescimo');
END;

CREATE TRIGGER IF NOT EXISTS trg_push_entregas_imutavel_del
BEFORE DELETE ON push_entregas
BEGIN
    SELECT RAISE(ABORT, 'push_entregas.somente_acrescimo');
END;

-- Eventos de consumo não podem ser reescritos (apenas acrescentados ou podados por retenção)
CREATE TRIGGER IF NOT EXISTS trg_ev_consumo_imutavel_upd
BEFORE UPDATE ON eventos_consumo
BEGIN
    SELECT RAISE(ABORT, 'eventos_consumo.somente_acrescimo');
END;
"#;

/// Lista ordenada `046`–`049` + `052` para `nucleo.db`.
pub const MIGRACOES_NUCLEO_COM_052: &[MigracaoSql<'static>] = &[
    MigracaoSql {
        versao: 46,
        nome: "046-esquema-nucleo.sql",
        sql: SQL_NUCLEO_046,
    },
    MigracaoSql {
        versao: 47,
        nome: "047-gatilhos-webhooks.sql",
        sql: SQL_NUCLEO_047,
    },
    MigracaoSql {
        versao: 48,
        nome: "048-areas-reais.sql",
        sql: SQL_NUCLEO_048,
    },
    MigracaoSql {
        versao: 49,
        nome: "049-banco-unico.sql",
        sql: SQL_NUCLEO_049,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_NUCLEO_CLIENTES_NATIVOS,
        nome: "052-clientes-nativos.sql",
        sql: SQL_MIGRACAO_052_NUCLEO,
    },
];

/// Lista ordenada `001`–`003` + `005` para `eventos.db`.
pub const MIGRACOES_EVENTOS_COM_005: &[MigracaoSql<'static>] = &[
    MigracaoSql {
        versao: 1,
        nome: "001-esquema-eventos.sql",
        sql: SQL_EVENTOS_001,
    },
    MigracaoSql {
        versao: 2,
        nome: "002-webhook-entregas.sql",
        sql: SQL_EVENTOS_002,
    },
    MigracaoSql {
        versao: 3,
        nome: "003-eventos-consumo.sql",
        sql: SQL_EVENTOS_003,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_EVENTOS_CLIENTES_NATIVOS,
        nome: "005-clientes-nativos-eventos.sql",
        sql: SQL_MIGRACAO_005_EVENTOS,
    },
];

/// Abre `nucleo.db` aplicando `046`–`049` + `052` com `WAL`, `foreign_keys = ON` e `recursive_triggers = ON`.
pub async fn abrir_nucleo_com_052(
    arquivo: &str,
    max_conexoes: u32,
) -> Result<Banco, ErroClienteNativo> {
    abrir_banco_com_migracoes(arquivo, max_conexoes, MIGRACOES_NUCLEO_COM_052)
        .await
        .map_err(ErroClienteNativo::from)
}

/// Abre `eventos.db` aplicando `001`–`003` + `005` com `WAL`, `foreign_keys = ON` e `recursive_triggers = ON`.
pub async fn abrir_eventos_com_005(
    arquivo: &str,
    max_conexoes: u32,
) -> Result<Banco, ErroClienteNativo> {
    abrir_banco_com_migracoes(arquivo, max_conexoes, MIGRACOES_EVENTOS_COM_005)
        .await
        .map_err(ErroClienteNativo::from)
}

/// Reaplica explicitamente a migração `052` dentro de transação `BEGIN IMMEDIATE`, garantindo
/// idempotência com `PRAGMA foreign_keys = ON` e `PRAGMA recursive_triggers = ON`.
pub async fn aplicar_migracao_052_idempotente(pool: &SqlitePool) -> Result<(), ErroClienteNativo> {
    let mut conn = pool.acquire().await.map_err(|e| {
        ErroClienteNativo::erro_interno("sqlite_conexao", format!("falha ao adquirir conexão: {e}"))
    })?;
    sqlx::raw_sql("PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;")
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            ErroClienteNativo::erro_interno(
                "sqlite_pragma",
                format!("falha ao aplicar PRAGMAs: {e}"),
            )
        })?;
    sqlx::raw_sql("BEGIN IMMEDIATE;")
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            ErroClienteNativo::erro_interno(
                "sqlite_tx",
                format!("falha ao iniciar transação 052: {e}"),
            )
        })?;
    if let Err(e) = sqlx::raw_sql(SQL_MIGRACAO_052_NUCLEO)
        .execute(&mut *conn)
        .await
    {
        let _ = sqlx::raw_sql("ROLLBACK;").execute(&mut *conn).await;
        return Err(ErroClienteNativo::erro_interno(
            "migracao_052_falha",
            format!("falha ao aplicar migração 052: {e}"),
        ));
    }
    sqlx::raw_sql("COMMIT;")
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            ErroClienteNativo::erro_interno("sqlite_commit", format!("falha ao commitar 052: {e}"))
        })?;
    Ok(())
}

/// Reaplica explicitamente a migração `005` dentro de transação `BEGIN IMMEDIATE`, garantindo
/// idempotência com `PRAGMA foreign_keys = ON` e `PRAGMA recursive_triggers = ON`.
pub async fn aplicar_migracao_005_idempotente(pool: &SqlitePool) -> Result<(), ErroClienteNativo> {
    let mut conn = pool.acquire().await.map_err(|e| {
        ErroClienteNativo::erro_interno("sqlite_conexao", format!("falha ao adquirir conexão: {e}"))
    })?;
    sqlx::raw_sql("PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;")
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            ErroClienteNativo::erro_interno(
                "sqlite_pragma",
                format!("falha ao aplicar PRAGMAs: {e}"),
            )
        })?;
    sqlx::raw_sql("BEGIN IMMEDIATE;")
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            ErroClienteNativo::erro_interno(
                "sqlite_tx",
                format!("falha ao iniciar transação 005: {e}"),
            )
        })?;
    if let Err(e) = sqlx::raw_sql(SQL_MIGRACAO_005_EVENTOS)
        .execute(&mut *conn)
        .await
    {
        let _ = sqlx::raw_sql("ROLLBACK;").execute(&mut *conn).await;
        return Err(ErroClienteNativo::erro_interno(
            "migracao_005_falha",
            format!("falha ao aplicar migração 005: {e}"),
        ));
    }
    sqlx::raw_sql("COMMIT;")
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            ErroClienteNativo::erro_interno("sqlite_commit", format!("falha ao commitar 005: {e}"))
        })?;
    Ok(())
}
