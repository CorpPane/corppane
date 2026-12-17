-- Migração 115 em nucleo.db: preferências completas de avisos por pessoa (`/config/avisos`).
-- Só cria tabela nova (`IF NOT EXISTS`): compatível com a guarda de forma do executor.

CREATE TABLE IF NOT EXISTS config_avisos_pessoa (
    pessoa         TEXT PRIMARY KEY REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    navegador      INTEGER NOT NULL DEFAULT 0 CHECK (navegador IN (0, 1)),
    resumo_email   TEXT NOT NULL DEFAULT 'nunca' CHECK (resumo_email IN ('nunca', 'diario', 'semanal')),
    gatilhos_json  TEXT NOT NULL DEFAULT '{}',
    silencio_json  TEXT NOT NULL DEFAULT '{"ligado":false,"inicio":"22:00","fim":"07:00","excecoes_criticas":true}',
    som_json       TEXT NOT NULL DEFAULT '{"ligado":true,"timbre":"sino"}',
    etag           TEXT NOT NULL DEFAULT 'av1',
    atualizado_em  INTEGER NOT NULL DEFAULT 0
);
