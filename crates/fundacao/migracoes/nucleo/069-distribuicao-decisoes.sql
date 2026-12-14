-- Migração 069 em nucleo.db: auditoria de cada decisão de distribuição entre nós (fatia D4,
-- `docs/distribuicao-entre-nos.md` 3.9 e 4.4). Número dado pela coordenação.
--
-- `distribuicao_decisoes`: uma linha por decisão (abertura, subchat, rotina, processamento,
-- sucessão, retentativa), gravada na mesma transação da decisão. Sem linha gravada, não há
-- redistribuição (4.4).
--
-- Regras no banco:
-- - só inserção: UPDATE aborta sempre; DELETE aborta enquanto a linha tem menos de 90 dias (a
--   retenção é o único que apaga); INSERT com `id` já usado aborta antes do conflito, e assim o
--   `INSERT OR REPLACE` e o UPSERT não apagam nem reescrevem uma decisão (o REPLACE só dispararia
--   o gatilho de DELETE com `recursive_triggers` ligado, e a linha recente ele também recusa);
-- - nada de caminho absoluto, segredo nem texto do pedido: `ref` e `candidatos_json` recusam
--   caminho absoluto (`/…`, `X:\…`); pasta, quando entrar, vai como sha256 do caminho relativo;
-- - `candidatos_json`: lista JSON de no máximo 32 itens e 8 KiB;
-- - sem FK para pessoa nem área: a trilha sobrevive à conta e à área (como `registro`).
--
-- Projeção na auditoria central: o gatilho AFTER INSERT escreve a linha em
-- `servico_auditoria_outbox` (via `dist:decisao`) na mesma transação. Qualquer dreno do outbox
-- a copia para `eventos.db::registro` sem validar a via, então não há dreno nem tabela próprios.
--
-- Só cria objetos, todos com `IF NOT EXISTS`: banco que já tem a forma desta migração (por exemplo, o
-- esquema atual com `user_version` rebaixado) é adotado sem erro; a guarda de forma do executor
-- confere antes que todo objeto já presente está exatamente na forma daqui.

CREATE TABLE IF NOT EXISTS distribuicao_decisoes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    criado_em       INTEGER NOT NULL CHECK (criado_em > 0),
    pessoa          TEXT NOT NULL CHECK (length(pessoa) BETWEEN 1 AND 128),
    area_id         TEXT NOT NULL CHECK (length(area_id) BETWEEN 1 AND 31),
    tipo            TEXT NOT NULL CHECK (tipo IN ('abertura', 'subchat', 'rotina', 'processamento',
                                                  'sucessao', 'retentativa')),
    ref             TEXT NOT NULL
                    CHECK (length(ref) BETWEEN 1 AND 128
                           AND substr(ref, 1, 1) != '/'
                           AND ref NOT GLOB '[A-Za-z]:[\/]*'),
    modo            TEXT NOT NULL CHECK (modo IN ('auto', 'fixo', 'so_este')),
    no_preferido    TEXT CHECK (no_preferido IS NULL OR length(no_preferido) BETWEEN 1 AND 128),
    no_escolhido    TEXT CHECK (no_escolhido IS NULL OR length(no_escolhido) BETWEEN 1 AND 128),
    resultado       TEXT NOT NULL CHECK (resultado IN ('escolhido', 'fila', 'recusado')),
    motivo          TEXT NOT NULL
                    CHECK (length(motivo) BETWEEN 1 AND 64 AND motivo NOT GLOB '*[^a-z0-9_.]*'),
    candidatos_json TEXT NOT NULL DEFAULT '[]'
                    CHECK (length(candidatos_json) <= 8192
                           AND json_valid(candidatos_json)
                           AND json_type(candidatos_json) = 'array'
                           AND json_array_length(candidatos_json) <= 32
                           AND instr(candidatos_json, '"/') = 0
                           AND candidatos_json NOT GLOB '*"[A-Za-z]:[\/]*'),
    versao_regra    INTEGER NOT NULL CHECK (versao_regra >= 1),
    -- Escolhido tem nó; recusado não tem; fila pode ter (o nó da fila) ou não.
    CHECK (resultado != 'escolhido' OR no_escolhido IS NOT NULL),
    CHECK (resultado != 'recusado' OR no_escolhido IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_dist_decisoes_pessoa ON distribuicao_decisoes(pessoa, criado_em);
CREATE INDEX IF NOT EXISTS idx_dist_decisoes_ref ON distribuicao_decisoes(tipo, ref);

CREATE TRIGGER IF NOT EXISTS trg_dist_decisoes_id_unico_ins
BEFORE INSERT ON distribuicao_decisoes
WHEN NEW.id IS NOT NULL AND EXISTS (SELECT 1 FROM distribuicao_decisoes d WHERE d.id = NEW.id)
BEGIN
    SELECT RAISE(ABORT, 'dist_decisao.so_insercao');
END;

CREATE TRIGGER IF NOT EXISTS trg_dist_decisoes_sem_update
BEFORE UPDATE ON distribuicao_decisoes
BEGIN
    SELECT RAISE(ABORT, 'dist_decisao.so_insercao');
END;

-- Retenção de 90 dias (`criado_em` em ms): antes disso, ninguém apaga.
CREATE TRIGGER IF NOT EXISTS trg_dist_decisoes_delete_retencao
BEFORE DELETE ON distribuicao_decisoes
WHEN OLD.criado_em > (CAST(strftime('%s', 'now') AS INTEGER) - 90 * 86400) * 1000
BEGIN
    SELECT RAISE(ABORT, 'dist_decisao.delete_proibido');
END;

CREATE TRIGGER IF NOT EXISTS trg_dist_decisoes_auditoria
AFTER INSERT ON distribuicao_decisoes
BEGIN
    INSERT INTO servico_auditoria_outbox (email, via, acao, alvo, detalhe, em)
    VALUES (
        NEW.pessoa,
        'dist:decisao',
        'distribuicao.decidida',
        NEW.tipo || ':' || NEW.ref,
        json_object(
            'decisao', NEW.id,
            'area', NEW.area_id,
            'tipo', NEW.tipo,
            'ref', NEW.ref,
            'modo', NEW.modo,
            'no_preferido', NEW.no_preferido,
            'no_escolhido', NEW.no_escolhido,
            'resultado', NEW.resultado,
            'motivo', NEW.motivo,
            'candidatos', json_array_length(NEW.candidatos_json),
            'versao_regra', NEW.versao_regra
        ),
        NEW.criado_em
    );
END;
