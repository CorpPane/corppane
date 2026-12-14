-- Migração 006 de eventos.db: retenção de 365 dias e categorias próprias em `auditoria_c5` (CADERNO-5 §8.2).
-- (1) S-38: a 005 barrava todo DELETE em `auditoria_c5`, e a purga de 365 dias nunca podia rodar. O
--     gatilho de DELETE passa a barrar só linha com menos de 365 dias, na forma do
--     `trg_ag_aud_append_only_del` da 004.
-- (2) O CHECK de categoria ganha `prompt` (C5-34.4, prompts prontos) e `catalogo` (C5-34.4, aplicação
--     do catálogo embarcado). O SQLite não altera CHECK com ALTER TABLE: a tabela é recriada com as
--     linhas, os ids, a sequência do AUTOINCREMENT, os 3 índices e os 2 gatilhos. Não há chave
--     estrangeira nem outro gatilho que cite `auditoria_c5`.
-- Roda numa transação só, sob a guarda de forma do C3-40.1.

ALTER TABLE auditoria_c5 RENAME TO auditoria_c5_v5;

-- Auditoria append-only do Caderno 5 (C5-07.3, C5-18..24, C5-29.4, C5-34, C5-42, C5-44; retenção 365 d).
-- NUNCA armazena conteúdo de arquivo, teclas/saída de terminal ou valores secretos em claro.
CREATE TABLE auditoria_c5 (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    categoria       TEXT NOT NULL CHECK (categoria IN (
                        'caminho_trancado',
                        'execucao_automatica',
                        'historico_protegido',
                        'git_seg12',
                        'git_lock_orfao',
                        'terminal',
                        'habilidade',
                        'prompt',
                        'catalogo',
                        'cofre',
                        'chave',
                        'ditado',
                        'upload',
                        'wrapper_transitorio'
                    )),
    acao            TEXT NOT NULL CHECK (length(acao) BETWEEN 1 AND 80),
    pessoa          TEXT NOT NULL DEFAULT '',
    area_id         TEXT NOT NULL DEFAULT '',
    alvo            TEXT NOT NULL DEFAULT '',
    motivo          TEXT NOT NULL DEFAULT '',
    resultado       TEXT NOT NULL DEFAULT '',
    detalhes_json   TEXT NOT NULL DEFAULT '{}',
    criado_em       INTEGER NOT NULL
);

INSERT INTO auditoria_c5
    (id, categoria, acao, pessoa, area_id, alvo, motivo, resultado, detalhes_json, criado_em)
SELECT id, categoria, acao, pessoa, area_id, alvo, motivo, resultado, detalhes_json, criado_em
  FROM auditoria_c5_v5
 ORDER BY id;

-- A sequência do AUTOINCREMENT continua de onde estava (nunca reusa id), mesmo que a última linha
-- já tenha sido apagada.
UPDATE sqlite_sequence
   SET seq = (SELECT seq FROM sqlite_sequence WHERE name = 'auditoria_c5_v5')
 WHERE name = 'auditoria_c5'
   AND seq < (SELECT seq FROM sqlite_sequence WHERE name = 'auditoria_c5_v5');
INSERT INTO sqlite_sequence (name, seq)
SELECT 'auditoria_c5', seq FROM sqlite_sequence
 WHERE name = 'auditoria_c5_v5'
   AND NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'auditoria_c5');

-- DROP TABLE não dispara gatilho de DELETE; leva junto os índices e os gatilhos da forma da 005.
DROP TABLE auditoria_c5_v5;

CREATE INDEX IF NOT EXISTS idx_auditoria_c5_criado   ON auditoria_c5(criado_em);

CREATE INDEX IF NOT EXISTS idx_auditoria_c5_pessoa   ON auditoria_c5(pessoa, criado_em);

CREATE INDEX IF NOT EXISTS idx_auditoria_c5_cat_area ON auditoria_c5(categoria, area_id, criado_em);

CREATE TRIGGER IF NOT EXISTS trg_auditoria_c5_imutavel_upd
BEFORE UPDATE ON auditoria_c5
BEGIN
    SELECT RAISE(ABORT, 'auditoria_c5.somente_acrescimo');
END;

-- Só a purga de linha com 365 dias ou mais passa (S-38); `criado_em` é epoch em segundos.
CREATE TRIGGER IF NOT EXISTS trg_auditoria_c5_imutavel_del
BEFORE DELETE ON auditoria_c5
WHEN OLD.criado_em > CAST(strftime('%s', 'now') AS INTEGER) - 31536000
BEGIN
    SELECT RAISE(ABORT, 'auditoria_c5.somente_acrescimo');
END;
