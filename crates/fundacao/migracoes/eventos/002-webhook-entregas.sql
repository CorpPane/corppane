-- Migração 002 de eventos.db: trilha de entregas de webhook (entrantes e saídas) + tabela
-- dedicada de deduplicação atômica com PRIMARY KEY (sem interferência da retenção de trilha).

CREATE TABLE IF NOT EXISTS webhook_entregas (
  id                 INTEGER PRIMARY KEY AUTOINCREMENT,
  email              TEXT NOT NULL,
  fonte_id           INTEGER,
  rotina_id          INTEGER,
  direcao            TEXT NOT NULL DEFAULT 'entrada',
  chave_entrega      TEXT NOT NULL DEFAULT '',
  status_http        INTEGER NOT NULL DEFAULT 0,
  situacao           TEXT NOT NULL DEFAULT '',
  evento_nome        TEXT NOT NULL DEFAULT '',
  cabecalhos_seguros TEXT NOT NULL DEFAULT '{}',
  dados_json         TEXT NOT NULL DEFAULT '{}',
  payload_resumo     TEXT NOT NULL DEFAULT '',
  disparos           INTEGER NOT NULL DEFAULT 0,
  em                 INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_webhook_entregas_email_em
  ON webhook_entregas(email, em DESC);

CREATE TABLE IF NOT EXISTS webhook_dedup (
  fonte_id      INTEGER NOT NULL,
  chave_entrega TEXT NOT NULL,
  em            INTEGER NOT NULL,
  PRIMARY KEY (fonte_id, chave_entrega)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_webhook_dedup_em
  ON webhook_dedup(em);
