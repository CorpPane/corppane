-- Migração 016 em eventos.db: índices não-parciais em `eventos_consumo` para eliminar
-- varreduras completas da tabela (centenas de MB/s em produção) quando `sessao_id` é
-- parâmetro (`?1`) em `equipe.rs`, `agentes_limites.rs`, `nucleo_despachante.rs` e `banco.rs`.
-- Os índices parciais antigos (`WHERE sessao_id != ''`) eram ignorados pelo planejador SQLite
-- quando o filtro era `sessao_id = ?1`, fazendo `ORDER BY evento_id DESC LIMIT 1` varrer a
-- tabela inteira (especialmente para `nome = 'plano'`, que pode ter 0 linhas).
CREATE INDEX IF NOT EXISTS idx_ev_consumo_sessao_nome_ev
    ON eventos_consumo(sessao_id, nome, evento_id);
CREATE INDEX IF NOT EXISTS idx_ev_consumo_sessao_ev_cheio
    ON eventos_consumo(sessao_id, evento_id);
CREATE INDEX IF NOT EXISTS idx_ev_consumo_pessoa_sessao_seq
    ON eventos_consumo(pessoa, sessao_id, seq_global);
