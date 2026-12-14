-- Migração 090 em nucleo.db: aparência padrão da empresa na tela de login e no portal.
-- Número reservado para a leva 0.17.1 Frente C (087 reservada para Contas F8).
--
-- Tabela singleton (`id = 1`): guarda apenas a paleta oficial da instância e o matiz opcional da
-- paleta `grade` (sem upload de fonte, mantendo Bricolage nos títulos e CSP intacta).

CREATE TABLE IF NOT EXISTS aparencia_instancia (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    paleta         TEXT NOT NULL DEFAULT 'grade'
                   CHECK (paleta IN (
                       'grade',
                       'oldschool',
                       'matrix',
                       'ambar',
                       'contraste',
                       'neutro',
                       'noturno',
                       'solar',
                       'sepia',
                       'lavanda'
                   )),
    matiz          INTEGER
                   CHECK (
                       matiz IS NULL
                       OR (
                           matiz BETWEEN 0 AND 355
                           AND (matiz % 5 = 0 OR matiz = 268)
                       )
                   ),
    atualizado_por TEXT NOT NULL DEFAULT ''
                   CHECK (length(atualizado_por) <= 254),
    atualizado_em  INTEGER NOT NULL DEFAULT 0
                   CHECK (atualizado_em >= 0),
    CHECK (paleta = 'grade' OR matiz IS NULL)
);
