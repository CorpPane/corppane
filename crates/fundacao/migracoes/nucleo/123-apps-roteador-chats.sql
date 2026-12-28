-- Migração 123 em nucleo.db: apps usando o roteador do CorpPane com chats visíveis ou ocultos.
--
-- Classe A (aditiva):
-- - `itens.origem_app` e `itens.chat_visivel` (padrão '' e 1);
-- - `conversas.origem_app` e `conversas.oculta` (padrão '' e 0);
-- - `apps_roteador_manifesto`: declaração lida do `nucleo-app.json` (ou `ratoeira-app.json`);
-- - `apps_roteador_aprovacoes`: liberação do admin (etapa 2), invalidada se o manifesto escalar;
-- - `apps_roteador_consentimentos`: consentimento por pessoa (etapa 3), com modo e opt-in de chat oculto;
-- - `apps_roteador_nonces`: anti-replay e taxa por app para chamadas HMAC ao roteador.

ALTER TABLE itens ADD COLUMN origem_app TEXT NOT NULL DEFAULT ''
    CHECK (length(origem_app) <= 64);

ALTER TABLE itens ADD COLUMN chat_visivel INTEGER NOT NULL DEFAULT 1
    CHECK (chat_visivel IN (0, 1));

ALTER TABLE conversas ADD COLUMN origem_app TEXT NOT NULL DEFAULT ''
    CHECK (length(origem_app) <= 64);

ALTER TABLE conversas ADD COLUMN oculta INTEGER NOT NULL DEFAULT 0
    CHECK (oculta IN (0, 1));

CREATE INDEX IF NOT EXISTS idx_conversas_origem_app
    ON conversas (email, origem_app, criado_em DESC)
    WHERE origem_app <> '';

CREATE INDEX IF NOT EXISTS idx_conversas_oculta
    ON conversas (email, oculta, estado);

CREATE TABLE IF NOT EXISTS apps_roteador_manifesto (
    app_slug        TEXT PRIMARY KEY CHECK (length(app_slug) BETWEEN 1 AND 64),
    motivo          TEXT NOT NULL DEFAULT '' CHECK (length(motivo) <= 200),
    modo            TEXT NOT NULL DEFAULT 'pergunta_sempre'
                    CHECK (modo IN ('pergunta_sempre', 'aceita_edicoes', 'automatico', 'sem_permissao')),
    visibilidade    TEXT NOT NULL DEFAULT 'visivel'
                    CHECK (visibilidade IN ('visivel', 'oculto', 'escolha')),
    rodando_max     INTEGER NOT NULL DEFAULT 3 CHECK (rodando_max BETWEEN 1 AND 12),
    atualizado_em   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS apps_roteador_aprovacoes (
    app_slug                TEXT PRIMARY KEY CHECK (length(app_slug) BETWEEN 1 AND 64),
    habilitado              INTEGER NOT NULL DEFAULT 0 CHECK (habilitado IN (0, 1)),
    motivo_aprovado         TEXT NOT NULL DEFAULT '' CHECK (length(motivo_aprovado) <= 200),
    modo_teto_aprovado      TEXT NOT NULL DEFAULT 'pergunta_sempre'
                            CHECK (modo_teto_aprovado IN ('pergunta_sempre', 'aceita_edicoes', 'automatico', 'sem_permissao')),
    visibilidade_aprovada   TEXT NOT NULL DEFAULT 'visivel'
                            CHECK (visibilidade_aprovada IN ('visivel', 'oculto', 'escolha')),
    rodando_max_aprovado    INTEGER NOT NULL DEFAULT 3 CHECK (rodando_max_aprovado BETWEEN 1 AND 12),
    aprovado_por            TEXT NOT NULL DEFAULT '' CHECK (length(aprovado_por) <= 128),
    aprovado_em             INTEGER NOT NULL DEFAULT 0,
    atualizado_em           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS apps_roteador_consentimentos (
    app_slug            TEXT NOT NULL CHECK (length(app_slug) BETWEEN 1 AND 64),
    pessoa              TEXT NOT NULL CHECK (length(pessoa) BETWEEN 1 AND 128),
    permitido           INTEGER NOT NULL DEFAULT 0 CHECK (permitido IN (0, 1)),
    modo_escolhido      TEXT NOT NULL DEFAULT 'pergunta_sempre'
                        CHECK (modo_escolhido IN ('pergunta_sempre', 'aceita_edicoes', 'automatico', 'sem_permissao')),
    permite_chat_oculto INTEGER NOT NULL DEFAULT 0 CHECK (permite_chat_oculto IN (0, 1)),
    ultimo_aviso_em     INTEGER NOT NULL DEFAULT 0,
    atualizado_em       INTEGER NOT NULL,
    PRIMARY KEY (app_slug, pessoa)
);

CREATE INDEX IF NOT EXISTS idx_apps_roteador_consentimentos_pessoa
    ON apps_roteador_consentimentos (pessoa, permitido);

CREATE TABLE IF NOT EXISTS apps_roteador_nonces (
    app_slug    TEXT NOT NULL CHECK (length(app_slug) BETWEEN 1 AND 64),
    nonce_hash  TEXT NOT NULL CHECK (length(nonce_hash) = 64),
    criado_em   INTEGER NOT NULL,
    PRIMARY KEY (app_slug, nonce_hash)
);

CREATE INDEX IF NOT EXISTS idx_apps_roteador_nonces_app_em
    ON apps_roteador_nonces (app_slug, criado_em);
