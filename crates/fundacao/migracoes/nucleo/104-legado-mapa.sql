-- Migração 104 em nucleo.db: mapa da sincronização incremental do Orquestrador antigo para o
-- CorpPane (`servico operar legado sincronizar`). Slot dado pela coordenação.
--
-- `legado_mapa`: uma linha por linha do antigo que a sincronização já trouxe (`importada`) ou
-- reconheceu como a mesma do `migrar-legado` de 10/12 (`adotada`). `base` guarda, por coluna, o
-- resumo (sha256, 16 hex) do valor que a sincronização deixou combinado na última rodada: é a
-- base da fusão de três vias que nunca sobrescreve o que o CorpPane mudou depois.
-- `tabela` fica aberta (sem CHECK) para as fatias seguintes (wiki, drive, memórias, lotes…).
--
-- `legado_sincronizacoes`: uma linha por rodada que gravou alguma coisa, com o relatório inteiro.
--
-- Só cria objetos: `IF NOT EXISTS` em tudo (a guarda de forma adota banco rebaixado).

CREATE TABLE IF NOT EXISTS legado_mapa (
    tabela TEXT NOT NULL CHECK (tabela <> ''),
    id_antigo INTEGER NOT NULL,
    id_novo INTEGER NOT NULL,
    como TEXT NOT NULL CHECK (como IN ('importada', 'adotada')),
    base TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(base)),
    criado_em INTEGER NOT NULL,
    atualizado_em INTEGER NOT NULL,
    PRIMARY KEY (tabela, id_antigo)
) WITHOUT ROWID;

CREATE UNIQUE INDEX IF NOT EXISTS legado_mapa_novo ON legado_mapa (tabela, id_novo);

CREATE TABLE IF NOT EXISTS legado_sincronizacoes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    origem TEXT NOT NULL,
    incluir_vivos INTEGER NOT NULL DEFAULT 0 CHECK (incluir_vivos IN (0, 1)),
    pessoa TEXT NOT NULL DEFAULT '',
    relatorio TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(relatorio)),
    iniciado_em INTEGER NOT NULL,
    terminado_em INTEGER NOT NULL
);
