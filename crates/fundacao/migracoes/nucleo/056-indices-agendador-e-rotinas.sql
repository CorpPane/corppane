-- Migração 056 em nucleo.db: só índices. Nenhuma tabela muda e nenhum dado se move.
-- Número pela ordem de pouso: 053 é buraco permanente, 054 é da A-3a, 055 da S2-WIRE e 057/009
-- ficam para a M1-WIRE. Se o número mudar, renomeie o arquivo e troque o bloco em esquema.rs.
-- Em banco já migrado, a guarda de forma (banco.rs, guardar_forma_migracao) aborta antes de
-- gravar qualquer coisa se um índice de mesmo nome já existir em forma divergente.

-- 1. Vencidos do agendador (crates/servico/src/nucleo_passo.rs, passo 2): `estado = 'agendado'
--    AND quando <= ?`. Sem este índice o passo varre a tabela inteira a cada volta.
CREATE INDEX IF NOT EXISTS agendados_vencidos ON agendados(estado, quando);

-- 2. Rotina rodando numa conversa (crates/servico/src/servidores_rotas.rs, rotina_da_conversa;
--    achado R2-2 da S2-WIRE): `conversa_id = ? AND estado = 'rodando' ORDER BY id DESC LIMIT 1`.
--    O `id` (rowid) já vem no fim de cada entrada do índice, então a ordem sai sem B-tree temporária.
CREATE INDEX IF NOT EXISTS rotinas_execucoes_conversa ON rotinas_execucoes(conversa_id, estado);
