-- Migração 003 de eventos.db: linha do tempo unificada `eventos_consumo` (CM-2 / CM-29),
-- contador O(1) `eventos_consumo_meta` e trilha `push_entregas`.
-- Executar sempre com:
--   PRAGMA foreign_keys = ON;
--   PRAGMA recursive_triggers = ON;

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

CREATE TABLE IF NOT EXISTS push_entregas (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    inscricao_id        TEXT NOT NULL,
    pessoa              TEXT NOT NULL,
    canal               TEXT NOT NULL CHECK (canal IN ('apns', 'fcm', 'web_push')),
    categoria           TEXT NOT NULL CHECK (categoria IN ('duvida', 'permissao', 'aviso', 'entrega', 'leitura')),
    ref_opaca           TEXT NOT NULL CHECK (length(ref_opaca) >= 16),
    estado              TEXT NOT NULL CHECK (estado IN ('enviado', 'falha_temporaria', 'removido_410', 'suprimido')),
    codigo_http         INTEGER,
    criado_em           INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_push_entregas_criado ON push_entregas(criado_em);
CREATE INDEX IF NOT EXISTS idx_push_entregas_pessoa ON push_entregas(pessoa, criado_em);
