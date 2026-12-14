-- Migração 047: fontes de webhook entrante (Bearer/URL/HMAC), chaves de API de eventos externos
-- e regras de ação fan-out (criar tarefa, Caixa, webhook de saída SSRF R12).

CREATE TABLE IF NOT EXISTS webhook_fontes (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  email           TEXT NOT NULL,
  slug            TEXT NOT NULL,
  nome            TEXT NOT NULL,
  descricao       TEXT NOT NULL DEFAULT '',
  modo_auth       TEXT NOT NULL DEFAULT 'bearer',
  header_nome     TEXT NOT NULL DEFAULT '',
  segredo_hash    TEXT NOT NULL DEFAULT '',
  segredo_cifrado TEXT NOT NULL DEFAULT '',
  segredo_dica    TEXT NOT NULL DEFAULT '',
  evento_base     TEXT NOT NULL,
  teto_hora       INTEGER NOT NULL DEFAULT 120,
  ativa           INTEGER NOT NULL DEFAULT 1,
  criado_em       INTEGER NOT NULL,
  atualizado_em   INTEGER NOT NULL,
  UNIQUE(email, slug)
);

CREATE INDEX IF NOT EXISTS idx_webhook_fontes_slug
  ON webhook_fontes(slug);

CREATE INDEX IF NOT EXISTS idx_webhook_fontes_segredo_hash
  ON webhook_fontes(segredo_hash)
  WHERE segredo_hash != '';

CREATE TABLE IF NOT EXISTS eventos_chaves (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  email         TEXT NOT NULL,
  nome          TEXT NOT NULL,
  prefixos      TEXT NOT NULL DEFAULT '["externo.*"]',
  token_hash    TEXT NOT NULL UNIQUE,
  token_dica    TEXT NOT NULL DEFAULT '',
  teto_hora     INTEGER NOT NULL DEFAULT 240,
  ativa         INTEGER NOT NULL DEFAULT 1,
  ultimo_uso_em INTEGER,
  criado_em     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_eventos_chaves_email
  ON eventos_chaves(email, ativa);

CREATE TABLE IF NOT EXISTS gatilho_regras (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  email          TEXT NOT NULL,
  nome           TEXT NOT NULL,
  ativa          INTEGER NOT NULL DEFAULT 1,
  gatilho_evento TEXT NOT NULL,
  gatilho_filtro TEXT NOT NULL DEFAULT '{}',
  espera_min     INTEGER NOT NULL DEFAULT 0,
  teto_hora      INTEGER NOT NULL DEFAULT 30,
  acao_tipo      TEXT NOT NULL,
  acao_config    TEXT NOT NULL DEFAULT '{}',
  aprov_hash     TEXT NOT NULL DEFAULT '',
  aprov_selo     TEXT NOT NULL DEFAULT '',
  disparos_total INTEGER NOT NULL DEFAULT 0,
  ultimo_em      INTEGER,
  criado_em      INTEGER NOT NULL,
  atualizado_em  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_gatilho_regras_email_ativa
  ON gatilho_regras(email, ativa);
