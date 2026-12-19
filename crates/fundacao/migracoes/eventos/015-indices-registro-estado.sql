-- Migração 015 em eventos.db: só índice aditivo para `GET /api/orq/estado` (`regras.rs`).
-- Sem este índice, `SELECT alvo, em FROM registro WHERE email = ? AND acao = ? AND em >= ?
-- ORDER BY em DESC, id DESC LIMIT 300` percorre `registro_em` em toda a janela de 7 dias
-- (centenas de milhares de `credencial.emitida`/`credencial.revogada`).
-- O `id` (rowid) já acompanha a folha do índice, entregando a ordem sem B-tree temporária.
CREATE INDEX IF NOT EXISTS idx_registro_email_acao_em ON registro(email, acao, em);
