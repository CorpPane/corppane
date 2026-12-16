-- Migração 110 em nucleo.db: tokens gerenciáveis para MCP externo (`cp_mcp_...`),
-- com hash SHA-256 único, escopos em array JSON, conversa âncora e revogação irreversível.
--
-- Só cria objetos novos (`IF NOT EXISTS`): compatível com a guarda de forma do executor.

CREATE TABLE IF NOT EXISTS mcp_tokens_externos (
    id                 TEXT PRIMARY KEY,
    pessoa             TEXT NOT NULL CHECK (length(pessoa) BETWEEN 1 AND 128),
    email              TEXT NOT NULL CHECK (length(email) BETWEEN 1 AND 254),
    nome               TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    prefixo            TEXT NOT NULL CHECK (length(prefixo) BETWEEN 1 AND 32),
    hash_sha256        TEXT NOT NULL UNIQUE CHECK (length(hash_sha256) = 64),
    escopos_json       TEXT NOT NULL CHECK (json_valid(escopos_json) AND json_type(escopos_json) = 'array'),
    area_id            TEXT NOT NULL CHECK (length(area_id) BETWEEN 1 AND 128),
    conversa_ancora_id INTEGER,
    criado_em          INTEGER NOT NULL CHECK (criado_em > 0),
    expira_em          INTEGER CHECK (expira_em IS NULL OR expira_em > 0),
    ultimo_uso_em      INTEGER CHECK (ultimo_uso_em IS NULL OR ultimo_uso_em > 0),
    ultimo_ip          TEXT,
    revogado_em        INTEGER CHECK (revogado_em IS NULL OR revogado_em > 0),
    revogado_por       TEXT
);

CREATE INDEX IF NOT EXISTS idx_mcp_tokens_externos_pessoa
    ON mcp_tokens_externos (pessoa, criado_em DESC);

CREATE INDEX IF NOT EXISTS idx_mcp_tokens_externos_area
    ON mcp_tokens_externos (area_id, revogado_em);

CREATE TRIGGER IF NOT EXISTS trg_mcp_tokens_externos_nao_desrevogar
BEFORE UPDATE ON mcp_tokens_externos
FOR EACH ROW
WHEN OLD.revogado_em IS NOT NULL AND (NEW.revogado_em IS NULL OR NEW.revogado_em <> OLD.revogado_em)
BEGIN
    SELECT RAISE(ABORT, 'mcp_tokens_externos.revogacao_irreversivel');
END;
