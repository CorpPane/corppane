-- Migração 089 em nucleo.db: persistência dos passos únicos pós-atualização (P11).
-- Número reservado para a leva 0.17.1 Frente C (087 reservada para Contas F8).
--
-- `instalacao_passos_aplicados`: registra cada passo idempotente executado com sucesso após uma
-- atualização (`N-1 -> N`), garantindo que a reexecução seja no-op e que falhas não marquem o
-- passo como aplicado.

CREATE TABLE IF NOT EXISTS instalacao_passos_aplicados (
    passo_id    TEXT PRIMARY KEY
                CHECK (length(passo_id) BETWEEN 1 AND 128),
    aplicado_em INTEGER NOT NULL
                CHECK (aplicado_em >= 0),
    versao      TEXT NOT NULL
                CHECK (length(versao) BETWEEN 1 AND 64)
);
