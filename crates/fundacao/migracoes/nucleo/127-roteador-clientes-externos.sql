-- Migração 127 em nucleo.db: tokens gerenciáveis para clientes externos do roteador de IA
-- (`cp_rot_...`), com hash SHA-256 único, permissão explícita de imagens, tetos por hora e de
-- concorrência, e revogação irreversível.
--
-- Só cria objetos novos (`IF NOT EXISTS`): compatível com a guarda de forma do executor.

CREATE TABLE IF NOT EXISTS roteador_tokens_externos (
    id                 TEXT PRIMARY KEY,
    pessoa             TEXT NOT NULL CHECK (length(pessoa) BETWEEN 1 AND 128),
    email              TEXT NOT NULL CHECK (length(email) BETWEEN 1 AND 254),
    nome               TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    prefixo            TEXT NOT NULL CHECK (length(prefixo) BETWEEN 1 AND 32),
    hash_sha256        TEXT NOT NULL UNIQUE CHECK (length(hash_sha256) = 64),
    permite_imagens    INTEGER NOT NULL DEFAULT 0 CHECK (permite_imagens IN (0, 1)),
    max_concorrencia   INTEGER NOT NULL DEFAULT 2 CHECK (max_concorrencia BETWEEN 1 AND 8),
    max_chamadas_hora  INTEGER NOT NULL DEFAULT 120 CHECK (max_chamadas_hora BETWEEN 1 AND 2000),
    criado_em          INTEGER NOT NULL CHECK (criado_em > 0),
    expira_em          INTEGER CHECK (expira_em IS NULL OR expira_em > 0),
    ultimo_uso_em      INTEGER CHECK (ultimo_uso_em IS NULL OR ultimo_uso_em > 0),
    ultimo_ip          TEXT,
    revogado_em        INTEGER CHECK (revogado_em IS NULL OR revogado_em > 0),
    revogado_por       TEXT
);

CREATE INDEX IF NOT EXISTS idx_roteador_tokens_externos_pessoa
    ON roteador_tokens_externos (pessoa, criado_em DESC);

CREATE TRIGGER IF NOT EXISTS trg_roteador_tokens_externos_nao_desrevogar
BEFORE UPDATE ON roteador_tokens_externos
FOR EACH ROW
WHEN OLD.revogado_em IS NOT NULL AND (NEW.revogado_em IS NULL OR NEW.revogado_em <> OLD.revogado_em)
BEGIN
    SELECT RAISE(ABORT, 'roteador_tokens_externos.revogacao_irreversivel');
END;
