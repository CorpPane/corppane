-- Migração 052 em nucleo.db: prompts prontos do CADERNO-5 (C5-34.4,, TC5-33).
-- Cria só a tabela prompts_prontos e os seus 2 índices (os 17 prompts embarcados ficam em
-- dados/catalogo-fabrica/, fora do banco). O texto vem 1:1 da Seção 8.1 (item 7b) do caderno e do
-- DDL embutido do repositório C5 (crates/arquivos-eventos/src/c5/repositorio.rs); o teste
-- c5_esquema_oficial.rs confere a igualdade estrutural. Número pela ordem de pouso: se outra 052
-- chegar antes à main, este arquivo vira 053 (renomear e trocar o bloco em esquema.rs).
-- Em banco já migrado, a guarda de forma (banco.rs, guardar_forma_migracao) aborta antes de
-- gravar qualquer coisa se a tabela ou um índice já existir em forma divergente.

-- 7b. Prompts prontos customizados e ativações por escopo (C5-34.4; os 17 embarcados ficam em dados/catalogo-fabrica/)
CREATE TABLE IF NOT EXISTS prompts_prontos (
    id                      TEXT PRIMARY KEY,       -- prm_<ulid>
    slug                    TEXT NOT NULL
                            CHECK (
                                length(slug) BETWEEN 1 AND 63 AND
                                slug GLOB '[a-z0-9]*' AND
                                slug NOT GLOB '*[^a-z0-9-]*'
                            ),
    escopo                  TEXT NOT NULL CHECK (escopo IN ('pessoal', 'equipe')),
    origem                  TEXT NOT NULL DEFAULT 'customizado' CHECK (origem IN ('customizado', 'catalogo')),
    area_id                 TEXT REFERENCES areas(id) ON DELETE CASCADE,
    pessoa                  TEXT,
    categoria               TEXT NOT NULL
                            CHECK (categoria IN (
                                'essencial', 'rust', 'frontend-web', 'api-dados',
                                'seguranca', 'agentes-ia', 'qualidade-testes',
                                'operacao-docs', 'pesquisa-conteudo'
                            )),
    nome                    TEXT NOT NULL CHECK (length(nome) <= 120 AND length(trim(nome)) >= 1),
    resumo                  TEXT NOT NULL DEFAULT '' CHECK (length(resumo) <= 400),
    corpo                   TEXT NOT NULL CHECK (length(corpo) <= 32768 AND length(trim(corpo)) >= 1),
    variaveis_json          TEXT NOT NULL DEFAULT '[]'
                            CHECK (json_valid(variaveis_json) AND json_type(variaveis_json) = 'array'),
    ligado                  INTEGER NOT NULL DEFAULT 1 CHECK (ligado IN (0, 1)),
    etag                    TEXT NOT NULL CHECK (trim(etag) != ''),
    criado_por              TEXT NOT NULL CHECK (trim(criado_por) != ''),
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    CHECK (
        (escopo = 'pessoal' AND area_id IS NULL AND pessoa IS NOT NULL AND trim(pessoa) != '') OR
        (escopo = 'equipe'  AND area_id IS NOT NULL AND pessoa IS NULL)
    )
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_prompts_unico_escopo
    ON prompts_prontos(slug, escopo, COALESCE(area_id, ''), COALESCE(pessoa, ''));
CREATE INDEX IF NOT EXISTS idx_prompts_escopo_area ON prompts_prontos(escopo, area_id);
