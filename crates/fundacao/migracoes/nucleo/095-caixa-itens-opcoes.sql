-- Migração 095 em nucleo.db: opções de execução e contexto de entrada dos itens da Caixa.
-- Número contíguo após 094-colab-gpu.sql; a 093, reservada para esta entrega, ficou buraco
-- permanente porque a 094 pousou na main antes. Tabela satélite 1:1 com `itens(id)`.
--
-- `itens_opcoes`: tabela satélite 1:1 com `itens(id)` (evita ALTER TABLE em `itens`, cuja forma física
-- varia em bancos migrados, mantendo `alterados` vazio na guarda de forma).
-- Persiste de forma durável `anexos_ids`, `no_id` (máquina ou `pc:<id>`), override explícito de `pasta`,
-- `conta_id` (EP10-09 Fase B), `modo` (override de permissão), `origem_entrada`, `auxiliado_por_ditado`
-- e `contexto_tela` entre `POST /api/orq/itens`, roteamento e entrega automática no servidor.

CREATE TABLE IF NOT EXISTS itens_opcoes (
    item_id              INTEGER PRIMARY KEY REFERENCES itens(id) ON DELETE CASCADE,
    anexos_ids_json      TEXT NOT NULL DEFAULT '[]'
                         CHECK (json_valid(anexos_ids_json) AND json_type(anexos_ids_json) = 'array'),
    no_id                TEXT NOT NULL DEFAULT '' CHECK (length(no_id) <= 128),
    pasta                TEXT NOT NULL DEFAULT '' CHECK (length(pasta) <= 4096),
    conta_id             TEXT NOT NULL DEFAULT '' CHECK (length(conta_id) <= 128),
    modo_json            TEXT NOT NULL DEFAULT ''
                         CHECK (modo_json = '' OR json_valid(modo_json)),
    origem_entrada       TEXT NOT NULL DEFAULT ''
                         CHECK (origem_entrada IN ('', 'app', 'ditado', 'compartilhar')),
    auxiliado_por_ditado INTEGER NOT NULL DEFAULT 0 CHECK (auxiliado_por_ditado IN (0, 1)),
    contexto_tela_json   TEXT NOT NULL DEFAULT ''
                         CHECK (contexto_tela_json = '' OR json_valid(contexto_tela_json)),
    criado_em            INTEGER NOT NULL
);
