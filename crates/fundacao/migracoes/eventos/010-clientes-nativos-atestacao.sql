-- Migração 010 de eventos.db: tipos de evento da atestação de aparelho na trilha de segurança
-- (CADERNO-9 CM-27, M1-WIRE-1b-b1).
-- O CHECK de `evento_tipo` de `eventos_seguranca_aparelhos` (009) ganha `atestacao_registrada` e
-- `atestacao_recusada`. O SQLite não altera CHECK com ALTER TABLE: a tabela é recriada com as linhas,
-- os `seq`, a sequência do AUTOINCREMENT, os 3 índices e os 2 gatilhos append-only (a forma da 006).
-- Não há chave estrangeira nem outro gatilho que cite a tabela. DROP TABLE não dispara gatilho de DELETE.
-- Número: 010, depois da 009 (a 007 é buraco permanente). Roda numa transação só, sob a guarda de
-- forma do C3-40.1.

ALTER TABLE eventos_seguranca_aparelhos RENAME TO eventos_seguranca_aparelhos_v9;

CREATE TABLE eventos_seguranca_aparelhos (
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
                                'a4_rejeitado',
                                'atestacao_registrada',
                                'atestacao_recusada'
                            )),
    pessoa                  TEXT NOT NULL CHECK (length(pessoa) BETWEEN 1 AND 128),
    aparelho_id             TEXT NOT NULL DEFAULT '',
    familia_id              TEXT NOT NULL DEFAULT '',
    referencia_id           TEXT NOT NULL DEFAULT '',
    codigo_resultado        TEXT NOT NULL DEFAULT '',
    detalhe_sanitizado_json TEXT NOT NULL DEFAULT '{}',
    criado_em               INTEGER NOT NULL
);

INSERT INTO eventos_seguranca_aparelhos
    (seq, evento_tipo, pessoa, aparelho_id, familia_id, referencia_id, codigo_resultado,
     detalhe_sanitizado_json, criado_em)
SELECT seq, evento_tipo, pessoa, aparelho_id, familia_id, referencia_id, codigo_resultado,
       detalhe_sanitizado_json, criado_em
  FROM eventos_seguranca_aparelhos_v9
 ORDER BY seq;

-- A sequência do AUTOINCREMENT continua de onde estava (nunca reusa `seq`).
UPDATE sqlite_sequence
   SET seq = (SELECT seq FROM sqlite_sequence WHERE name = 'eventos_seguranca_aparelhos_v9')
 WHERE name = 'eventos_seguranca_aparelhos'
   AND seq < (SELECT seq FROM sqlite_sequence WHERE name = 'eventos_seguranca_aparelhos_v9');
INSERT INTO sqlite_sequence (name, seq)
SELECT 'eventos_seguranca_aparelhos', seq FROM sqlite_sequence
 WHERE name = 'eventos_seguranca_aparelhos_v9'
   AND NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'eventos_seguranca_aparelhos');

-- Leva junto os índices e os gatilhos da forma da 009.
DROP TABLE eventos_seguranca_aparelhos_v9;

CREATE INDEX IF NOT EXISTS idx_ev_seg_ap_pessoa   ON eventos_seguranca_aparelhos(pessoa, seq);
CREATE INDEX IF NOT EXISTS idx_ev_seg_ap_aparelho ON eventos_seguranca_aparelhos(aparelho_id, seq) WHERE aparelho_id != '';
CREATE INDEX IF NOT EXISTS idx_ev_seg_ap_criado   ON eventos_seguranca_aparelhos(criado_em);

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
