-- Migração 088 em nucleo.db: lembretes em conversas (inclusive modo sem texto).
-- Número reservado para a leva 0.17.1 Frente C (087 reservada para Contas F8).
--
-- `conversas_lembretes`: tabela satélite (evita ALTER TABLE em `conversas`, cuja forma física
-- varia em bancos reais migrados do Orquestrador legado) com o carimbo `lembrado_em` em ms UTC
-- do último lembrete sem texto disparado para a conversa (`lembrado_em > visto_em`).
-- `idx_agendados_email_conv_estado`: índice para consulta dos lembretes pendentes por pessoa e
-- conversa (`GET /api/v1/sessoes/{sessao}/lembretes` e enriquecimento de `GET /api/v1/sessoes`).

CREATE TABLE IF NOT EXISTS conversas_lembretes (
    conversa_id INTEGER PRIMARY KEY REFERENCES conversas(id) ON DELETE CASCADE,
    lembrado_em INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agendados_email_conv_estado
    ON agendados(email, conversa_id, estado, quando);
