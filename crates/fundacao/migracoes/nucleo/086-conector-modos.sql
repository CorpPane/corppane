-- 086 · Modo do conector: código ou direto (M-c, docs/cofre-e-modo-codigo.md §4).
--
-- Padrão (sem linha aqui): o conector só é usado pelo modo código (`orq_codigo`) e aparece no índice
-- de `orq_conectores`. `direto` põe até 8 ferramentas dele no `tools/list` da conversa, com o nome
-- `c_<slug>_<ferramenta>`. Três níveis, o mais específico ganha: conversa > área > conector.
-- `codigo` num nível mais específico desliga o `direto` de um nível mais geral. A lista de
-- ferramentas é escolhida por quem administra; o teto de 8 vale aqui e no servidor. Apagar o
-- conector apaga os modos dele.

CREATE TABLE IF NOT EXISTS conector_modos (
    conector_id      INTEGER NOT NULL REFERENCES conectores(id) ON DELETE CASCADE,
    nivel            TEXT NOT NULL CHECK (nivel IN ('conector', 'area', 'conversa')),
    alvo             TEXT NOT NULL DEFAULT '' CHECK (length(alvo) <= 64),
    modo             TEXT NOT NULL CHECK (modo IN ('codigo', 'direto')),
    ferramentas_json TEXT NOT NULL DEFAULT '[]'
                     CHECK (json_valid(ferramentas_json)
                            AND json_type(ferramentas_json) = 'array'
                            AND json_array_length(ferramentas_json) <= 8),
    definido_por     TEXT NOT NULL CHECK (length(definido_por) BETWEEN 1 AND 128),
    definido_em      INTEGER NOT NULL,
    PRIMARY KEY (conector_id, nivel, alvo),
    CHECK ((nivel = 'conector') = (alvo = '')),
    CHECK (modo = 'direto' OR json_array_length(ferramentas_json) = 0),
    CHECK (modo = 'codigo' OR json_array_length(ferramentas_json) >= 1)
);

CREATE INDEX IF NOT EXISTS idx_conector_modos_alvo ON conector_modos(nivel, alvo);
