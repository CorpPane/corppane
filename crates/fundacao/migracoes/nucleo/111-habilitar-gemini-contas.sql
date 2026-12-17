-- Migração 111 em nucleo.db: remove o gatilho `trg_ag_contas_gemini_desligado` da 050
-- para habilitar o cadastro de contas Gemini no catálogo (`dados/agentes.toml`),
-- mantendo todas as demais travas de tipo, isolamento por nó e ciclo de vida.

DROP TRIGGER IF EXISTS trg_ag_contas_gemini_desligado;

CREATE VIEW IF NOT EXISTS v_ag_contas_gemini_habilitado AS
SELECT 1 AS habilitado;
