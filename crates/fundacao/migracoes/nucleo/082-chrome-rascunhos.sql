-- Migração 082 em nucleo.db: rascunhos que a extensão do Chrome manda para a Caixa.
-- Número dado pela coordenação; 061–081 são de outras frentes.
--
-- A extensão não abre conversa nem envia nada sozinha: o pedido da pessoa, o contexto da aba e o
-- trecho citado viram um rascunho de uso único, que o portal abre em `/conversas/nova#rascunho=<id>`
-- e a pessoa revisa e envia com clique. Tabela própria (não `apps_rascunhos`): lá `app_slug`
-- aponta para `apps_hospedados` e o texto tem teto de 16 KiB, e a extensão não é app hospedado.
--
-- `pessoa`: resolvida no momento de gravar a partir do e-mail da sessão do Chrome, só se casar com
-- conta `ativa` (o servidor recusa antes do INSERT). `texto`: o pedido (≤ 8000) + o bloco de
-- contexto da aba já cercado pelo aviso de dado de site externo (≤ 18.800 + aviso e tags), com
-- teto próprio de 28.000 caracteres; acima disso o servidor recusa, nunca corta. Print não entra.
-- Uso único e TTL ≤ 10 min, como os rascunhos dos apps.
--
-- `IF NOT EXISTS`, como as outras que só criam (055–059): a guarda de forma do executor confere antes
-- que o que já existe está idêntico, e o banco já na forma final com `user_version` rebaixado é
-- adotado sem erro.

CREATE TABLE IF NOT EXISTS chrome_rascunhos (
    id                  TEXT PRIMARY KEY
                        CHECK (length(id) BETWEEN 32 AND 80 AND substr(id, 1, 7) = 'chrome-'),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    chrome_sessao_id    INTEGER NOT NULL REFERENCES chrome_sessoes(id) ON DELETE CASCADE,
    texto               TEXT NOT NULL
                        CHECK (length(texto) BETWEEN 1 AND 28000
                               AND length(CAST(texto AS BLOB)) <= 112000),
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    consumido_em        INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 600),
    CHECK (consumido_em IS NULL OR consumido_em >= criado_em)
);

CREATE INDEX IF NOT EXISTS idx_chrome_rasc_pessoa ON chrome_rascunhos(pessoa, consumido_em, expira_em);

CREATE INDEX IF NOT EXISTS idx_chrome_rasc_expira ON chrome_rascunhos(expira_em);
