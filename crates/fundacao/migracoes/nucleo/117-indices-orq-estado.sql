-- Migração 117 em nucleo.db: só índices aditivos para `GET /api/orq/estado` e enriquecimento de gasto.
-- 1. Expansão da subárvore de sub-conversas (`mae_id`) em `gasto.rs` sem varrer toda a tabela `conversas`.
CREATE INDEX IF NOT EXISTS idx_conversas_mae_id ON conversas(mae_id) WHERE mae_id IS NOT NULL;
-- 2. Conferência de item manual por conversa (`regras.rs`, `com_item_manual`) por índice coberto,
--    sem varrer nem ler a coluna `texto` de todos os itens históricos.
CREATE INDEX IF NOT EXISTS idx_itens_email_conversa_origem ON itens(email, conversa_id, origem) WHERE conversa_id IS NOT NULL;
-- 3. Entregas recentes da pessoa em `regras.rs` (`WHERE email = ? ORDER BY id DESC LIMIT 2000`)
--    sem B-tree temporária sobre `entregas_email(email, estado)`.
CREATE INDEX IF NOT EXISTS idx_entregas_email_id ON entregas(email, id);
