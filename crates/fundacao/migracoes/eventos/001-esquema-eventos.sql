-- Migração 001: esquema append-only de eventos.db (trilha de eventos, registro e eventos de sessão)

CREATE TABLE IF NOT EXISTS `eventos` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`nome` text NOT NULL,
	`dados` text DEFAULT '{}' NOT NULL,
	`origem` text DEFAULT 'app' NOT NULL,
	`conversa_id` integer,
	`disparos` integer DEFAULT 0 NOT NULL,
	`em` integer NOT NULL
);

CREATE TABLE IF NOT EXISTS `registro` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`via` text NOT NULL,
	`acao` text NOT NULL,
	`alvo` text DEFAULT '' NOT NULL,
	`detalhe` text DEFAULT '' NOT NULL,
	`em` integer NOT NULL
);

CREATE TABLE IF NOT EXISTS sessao_eventos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sessao_id TEXT NOT NULL,
  no_id TEXT NOT NULL DEFAULT '',
  epoca INTEGER NOT NULL DEFAULT 1,
  seq INTEGER NOT NULL,
  tipo TEXT NOT NULL,
  dados TEXT NOT NULL DEFAULT '{}',
  em INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS `eventos_email` ON `eventos` (`email`,`em`);
CREATE INDEX IF NOT EXISTS `registro_em` ON `registro` (`em`);
CREATE UNIQUE INDEX IF NOT EXISTS sessao_eventos_ordem ON sessao_eventos (sessao_id, epoca, seq);
CREATE INDEX IF NOT EXISTS sessao_eventos_em ON sessao_eventos (em);
