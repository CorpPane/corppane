-- Migração 091 em nucleo.db: Ideias, Rotinas Prontas e Brainstorming Personalizado.
-- Número reservado 091 (: 084–086 Cofre na main, 087 F8 Contas, 088–090 CorpPane 0.17.1).
-- O executor só aplica `versao > user_version` e aceita buracos.
--
-- As 40 ideias embarcadas de fábrica (`fab_ideia_<slug>`) vivem fora do banco em
-- `dados/catalogo-fabrica/ideias-prontas.json` (`D6`, zero loja externa). Este esquema persiste:
-- 1. `ideias_rodadas`: sessões de brainstorming personalizado por pessoa/área (`brd_<32hex>`), com
--    teto rígido de propostas por rodada;
-- 2. `ideias`: ideias geradas por brainstorming ou criadas manualmente (`ide_<32hex>`), com blocos
--    `incluido_json` (1..=4), `como_funciona`, `frequencia_sugerida_json`, `requisitos_json`,
--    `variaveis_json` e vínculos reais para reconciliação de estado (`prompt_id`, `agendado_id`,
--    `rotina_so_id` XOR `agenda_item_id`);
-- 3. `ideias_fabrica_estados`: estado (`disponivel | instalada | dispensada`) e vínculos reais dos
--    itens imutáveis de fábrica `fab_ideia_*` por pessoa (`pessoal`) ou por área (`empresa`).
--
-- Isolamento:
-- - `esfera = 'pessoal'`: `area_id IS NULL` e `pessoa IS NOT NULL` (visível/mutável só ao titular);
-- - `esfera = 'empresa'`: `area_id IS NOT NULL` e `pessoa IS NULL` (vinculado à área);
-- - contas `so_apps` são bloqueadas na API e em gatilhos `BEFORE INSERT`/`BEFORE UPDATE`.

CREATE TABLE IF NOT EXISTS ideias_rodadas (
    id                  TEXT PRIMARY KEY
                        CHECK (length(id) BETWEEN 8 AND 64 AND substr(id, 1, 4) = 'brd_'),
    esfera              TEXT NOT NULL CHECK (esfera IN ('empresa', 'pessoal', 'ambas')),
    area_id             TEXT REFERENCES areas(id) ON DELETE CASCADE,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    foco                TEXT NOT NULL DEFAULT '' CHECK (length(foco) <= 400),
    conversa_id         INTEGER REFERENCES conversas(id) ON DELETE SET NULL,
    sessao_id           TEXT NOT NULL DEFAULT '' CHECK (length(sessao_id) <= 128),
    estado              TEXT NOT NULL DEFAULT 'aberta'
                        CHECK (estado IN ('aberta', 'concluida', 'cancelada', 'falhou')),
    total_propostas     INTEGER NOT NULL DEFAULT 0 CHECK (total_propostas BETWEEN 0 AND 24),
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    CHECK (
        (esfera = 'pessoal' AND area_id IS NULL) OR
        (esfera = 'empresa' AND area_id IS NOT NULL) OR
        (esfera = 'ambas')
    )
);

CREATE INDEX IF NOT EXISTS idx_ideias_rodadas_pessoa
    ON ideias_rodadas(pessoa, criado_em DESC);

CREATE INDEX IF NOT EXISTS idx_ideias_rodadas_conversa
    ON ideias_rodadas(conversa_id) WHERE conversa_id IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_ideias_rodadas_bloqueia_so_apps_ins
BEFORE INSERT ON ideias_rodadas
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TABLE IF NOT EXISTS ideias (
    id                          TEXT PRIMARY KEY
                                CHECK (length(id) BETWEEN 8 AND 64 AND substr(id, 1, 4) = 'ide_'),
    slug                        TEXT NOT NULL
                                CHECK (
                                    length(slug) BETWEEN 1 AND 63
                                    AND slug GLOB '[a-z0-9]*'
                                    AND slug NOT GLOB '*[^a-z0-9-]*'
                                ),
    esfera                      TEXT NOT NULL CHECK (esfera IN ('empresa', 'pessoal')),
    origem                      TEXT NOT NULL CHECK (origem IN ('brainstorming', 'customizada')),
    area_id                     TEXT REFERENCES areas(id) ON DELETE CASCADE,
    pessoa                      TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    rodada_id                   TEXT REFERENCES ideias_rodadas(id) ON DELETE SET NULL,
    categoria                   TEXT NOT NULL
                                CHECK (categoria IN (
                                    'briefing-gestao',
                                    'caixa-atendimento',
                                    'financeiro-custos',
                                    'vendas-clientes',
                                    'marketing-radar',
                                    'operacao-processos',
                                    'rotina-produtividade',
                                    'financas-pessoais',
                                    'compras-pesquisa',
                                    'viagens-habitos'
                                )),
    tipo                        TEXT NOT NULL CHECK (tipo IN ('pedido', 'agendamento', 'rotina')),
    icone                       TEXT NOT NULL DEFAULT 'centelha'
                                CHECK (icone IN (
                                    'alvo',
                                    'caixa-entrada',
                                    'calendario',
                                    'cifrao',
                                    'doc',
                                    'equipe',
                                    'escudo',
                                    'grafico',
                                    'lua',
                                    'lupa',
                                    'mala',
                                    'microfone',
                                    'raio',
                                    'relogio',
                                    'sacola',
                                    'centelha'
                                )),
    titulo                      TEXT NOT NULL CHECK (length(titulo) BETWEEN 1 AND 140 AND length(trim(titulo)) >= 1),
    descricao                   TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 500),
    incluido_json               TEXT NOT NULL
                                CHECK (
                                    json_valid(incluido_json)
                                    AND json_type(incluido_json) = 'array'
                                    AND json_array_length(incluido_json) BETWEEN 1 AND 4
                                ),
    como_funciona               TEXT NOT NULL DEFAULT '' CHECK (length(como_funciona) <= 600),
    corpo_prompt                TEXT NOT NULL CHECK (length(corpo_prompt) <= 32768 AND length(trim(corpo_prompt)) >= 1),
    variaveis_json              TEXT NOT NULL DEFAULT '[]'
                                CHECK (json_valid(variaveis_json) AND json_type(variaveis_json) = 'array'),
    frequencia_sugerida_json    TEXT
                                CHECK (
                                    frequencia_sugerida_json IS NULL
                                    OR (json_valid(frequencia_sugerida_json) AND json_type(frequencia_sugerida_json) = 'object')
                                ),
    requisitos_json             TEXT NOT NULL DEFAULT '[]'
                                CHECK (json_valid(requisitos_json) AND json_type(requisitos_json) = 'array'),
    motivo_personalizacao       TEXT NOT NULL DEFAULT '' CHECK (length(motivo_personalizacao) <= 300),
    slug_paleta                 TEXT
                                CHECK (
                                    slug_paleta IS NULL
                                    OR (
                                        length(slug_paleta) BETWEEN 1 AND 63
                                        AND slug_paleta GLOB '[a-z0-9]*'
                                        AND slug_paleta NOT GLOB '*[^a-z0-9-]*'
                                    )
                                ),
    estado                      TEXT NOT NULL DEFAULT 'disponivel'
                                CHECK (estado IN ('disponivel', 'instalada', 'dispensada')),
    prompt_id                   TEXT REFERENCES prompts_prontos(id) ON DELETE SET NULL,
    agendado_id                 INTEGER REFERENCES agendados(id) ON DELETE SET NULL,
    rotina_so_id                INTEGER REFERENCES rotinas_so(id) ON DELETE SET NULL,
    agenda_item_id              TEXT REFERENCES agenda_itens(id) ON DELETE SET NULL,
    etag                        TEXT NOT NULL CHECK (trim(etag) != ''),
    criado_por                  TEXT NOT NULL CHECK (trim(criado_por) != ''),
    criado_em                   INTEGER NOT NULL,
    atualizado_em               INTEGER NOT NULL,
    CHECK (
        (esfera = 'pessoal' AND area_id IS NULL AND pessoa IS NOT NULL AND trim(pessoa) != '') OR
        (esfera = 'empresa' AND area_id IS NOT NULL AND pessoa IS NULL)
    ),
    CHECK (NOT (rotina_so_id IS NOT NULL AND agenda_item_id IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS idx_ideias_esfera_area_estado
    ON ideias(esfera, area_id, estado, atualizado_em DESC);

CREATE INDEX IF NOT EXISTS idx_ideias_pessoa_estado
    ON ideias(pessoa, estado, atualizado_em DESC) WHERE pessoa IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_ideias_rodada
    ON ideias(rodada_id) WHERE rodada_id IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_ideias_bloqueia_so_apps_ins
BEFORE INSERT ON ideias
WHEN NEW.pessoa IS NOT NULL
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_ideias_bloqueia_so_apps_upd
BEFORE UPDATE OF pessoa ON ideias
WHEN NEW.pessoa IS NOT NULL
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TABLE IF NOT EXISTS ideias_fabrica_estados (
    id                  TEXT PRIMARY KEY
                        CHECK (length(id) BETWEEN 8 AND 64 AND substr(id, 1, 4) = 'ife_'),
    fabrica_id          TEXT NOT NULL
                        CHECK (length(fabrica_id) BETWEEN 11 AND 80 AND substr(fabrica_id, 1, 10) = 'fab_ideia_'),
    esfera              TEXT NOT NULL CHECK (esfera IN ('empresa', 'pessoal')),
    area_id             TEXT REFERENCES areas(id) ON DELETE CASCADE,
    pessoa              TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    estado              TEXT NOT NULL DEFAULT 'disponivel'
                        CHECK (estado IN ('disponivel', 'instalada', 'dispensada')),
    prompt_id           TEXT REFERENCES prompts_prontos(id) ON DELETE SET NULL,
    agendado_id         INTEGER REFERENCES agendados(id) ON DELETE SET NULL,
    rotina_so_id        INTEGER REFERENCES rotinas_so(id) ON DELETE SET NULL,
    agenda_item_id      TEXT REFERENCES agenda_itens(id) ON DELETE SET NULL,
    etag                TEXT NOT NULL CHECK (trim(etag) != ''),
    atualizado_por      TEXT NOT NULL CHECK (trim(atualizado_por) != ''),
    atualizado_em       INTEGER NOT NULL,
    CHECK (
        (esfera = 'pessoal' AND area_id IS NULL AND pessoa IS NOT NULL AND trim(pessoa) != '') OR
        (esfera = 'empresa' AND area_id IS NOT NULL AND pessoa IS NULL)
    ),
    CHECK (NOT (rotina_so_id IS NOT NULL AND agenda_item_id IS NOT NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_ideias_fab_escopo
    ON ideias_fabrica_estados(fabrica_id, esfera, COALESCE(area_id, ''), COALESCE(pessoa, ''));

CREATE INDEX IF NOT EXISTS idx_ideias_fab_area
    ON ideias_fabrica_estados(area_id, estado) WHERE area_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_ideias_fab_pessoa
    ON ideias_fabrica_estados(pessoa, estado) WHERE pessoa IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_ideias_fab_bloqueia_so_apps_ins
BEFORE INSERT ON ideias_fabrica_estados
WHEN NEW.pessoa IS NOT NULL
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;
