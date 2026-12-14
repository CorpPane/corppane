-- 013 · Trilha de auditoria append-only do Google Colab GPU/TPU em eventos.db.
--
-- Somente acréscimo (bloqueia UPDATE e DELETE dentro da janela de retenção de 365 dias)
-- e bloqueio fail-closed de segredos em `detalhe_json`.

CREATE TABLE IF NOT EXISTS colab_auditoria (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    em           INTEGER NOT NULL,
    dono_pessoa  TEXT NOT NULL CHECK (length(dono_pessoa) BETWEEN 1 AND 128),
    conta_id     TEXT CHECK (conta_id IS NULL OR length(conta_id) <= 64),
    execucao_id  TEXT CHECK (execucao_id IS NULL OR length(execucao_id) <= 64),
    area_id      TEXT CHECK (area_id IS NULL OR length(area_id) <= 64),
    conversa_id  INTEGER,
    evento       TEXT NOT NULL CHECK (
                     evento IN (
                         'conta_conectada', 'conta_reautenticada', 'conta_alterada',
                         'conta_removida', 'padrao_definido', 'login_vencido',
                         'execucao_iniciada', 'execucao_concluida', 'execucao_falhou',
                         'execucao_timeout', 'execucao_cancelada',
                         'arquivo_bloqueado_segredo', 'conversa_contaminada_bloqueada',
                         'orfa_detectada', 'orfa_encerrada', 'uso_medido'
                     )
                 ),
    acelerador   TEXT CHECK (
                     acelerador IS NULL OR acelerador IN (
                         'CPU', 'T4', 'L4', 'G4', 'A100', 'H100', 'V5E1', 'V6E1'
                     )
                 ),
    duracao_ms   INTEGER CHECK (duracao_ms IS NULL OR duracao_ms >= 0),
    detalhe_json TEXT NOT NULL DEFAULT '{}' CHECK (
                     json_valid(detalhe_json)
                     AND length(CAST(detalhe_json AS BLOB)) <= 2048
                 )
);

CREATE INDEX IF NOT EXISTS idx_colab_aud_dono_em
    ON colab_auditoria(dono_pessoa, em DESC);
CREATE INDEX IF NOT EXISTS idx_colab_aud_conta_em
    ON colab_auditoria(conta_id, em DESC);
CREATE INDEX IF NOT EXISTS idx_colab_aud_em
    ON colab_auditoria(em);

CREATE TRIGGER IF NOT EXISTS trg_colab_aud_append_only_upd
BEFORE UPDATE ON colab_auditoria
BEGIN
    SELECT RAISE(ABORT, 'colab.auditoria_append_only');
END;

CREATE TRIGGER IF NOT EXISTS trg_colab_aud_append_only_del
BEFORE DELETE ON colab_auditoria
WHEN OLD.em > CAST(strftime('%s', 'now') AS INTEGER) - 31536000
BEGIN
    SELECT RAISE(ABORT, 'colab.auditoria_append_only');
END;

CREATE TRIGGER IF NOT EXISTS trg_colab_aud_bloqueia_segredo
BEFORE INSERT ON colab_auditoria
WHEN instr(upper(NEW.detalhe_json), 'PRIVATE KEY-----') > 0
  OR instr(NEW.detalhe_json, 'ya29.') > 0
  OR instr(NEW.detalhe_json, '1//') > 0
  OR instr(lower(NEW.detalhe_json), '"refresh_token"') > 0
  OR instr(lower(NEW.detalhe_json), '"client_secret"') > 0
  OR instr(lower(NEW.detalhe_json), 'bearer ') > 0
  OR instr(NEW.detalhe_json, 'orq_at_') > 0
  OR instr(NEW.detalhe_json, 'orq_rt_') > 0
  OR instr(lower(NEW.detalhe_json), '__host-') > 0
BEGIN
    SELECT RAISE(ABORT, 'colab.segredo_bloqueado_auditoria');
END;
