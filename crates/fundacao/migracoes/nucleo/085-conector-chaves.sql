-- 085 · Conector usa chave do cofre (M-b, docs/cofre-e-modo-codigo.md §2.1).
--
-- Até aqui o segredo de um conector MCP mora cifrado em `conectores.segredos`, fora do cofre: a tela
-- mostra `chave_nome: null` e trocar o token pede redigitar no conector. `conector_chaves` liga um
-- cabeçalho ou parâmetro do conector a um item de `chaves_cofre`; na chamada, o valor do item
-- vale no lugar do guardado no conector com o mesmo (onde, nome), e a rotação da chave vale na
-- próxima chamada. O item só abre para o conector se `conector:<slug>` estiver nos alvos dele
-- (conferido no servidor). Apagar a chave em uso é recusado (RESTRICT); apagar o conector solta a
-- ligação. Valor nunca entra aqui.

CREATE TABLE IF NOT EXISTS conector_chaves (
    conector_id     INTEGER NOT NULL REFERENCES conectores(id) ON DELETE CASCADE,
    onde            TEXT NOT NULL CHECK (onde IN ('cabecalho', 'consulta')),
    nome            TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 120),
    chave_id        TEXT NOT NULL REFERENCES chaves_cofre(id) ON DELETE RESTRICT,
    ligada_por      TEXT NOT NULL CHECK (length(ligada_por) BETWEEN 1 AND 128),
    ligada_em       INTEGER NOT NULL,
    PRIMARY KEY (conector_id, onde, nome)
);

CREATE INDEX IF NOT EXISTS idx_conector_chaves_chave ON conector_chaves(chave_id);
