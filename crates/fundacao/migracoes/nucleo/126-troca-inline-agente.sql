-- Migração 126 em nucleo.db: troca inline de agente/modelo com 1 thread canônica -> N sessões
-- de provedor (Fase 1 + Fase 2, pedido #106567).
--
-- Classe A (aditiva, 100% tabelas satélite — sem ALTER TABLE em `conversas` nem `servico_sessoes`):
-- - `thread_estado`: estado canônico da thread (`thread_id` = `conv:<id>` ou `ses:<sessao_raiz>`),
--   preservando `modo_canonico`, `troca_pendente_json` e `epoca_troca` (CAS monotônico).
-- - `thread_sessoes`: vínculo `1 thread -> N sessões` com exatamente uma sessão `'ativa'` por
--   `thread_id` (`idx_thread_sess_uma_ativa`) e índice de retorno por `(thread_id, provedor, conta_id)`
--   para retomar sessões `'hibernada'` ao voltar ao provedor anterior.

CREATE TABLE IF NOT EXISTS thread_estado (
    thread_id           TEXT PRIMARY KEY CHECK (length(thread_id) BETWEEN 3 AND 128),
    conversa_id         INTEGER CHECK (conversa_id IS NULL OR conversa_id > 0),
    dono_pessoa         TEXT NOT NULL DEFAULT '' CHECK (length(dono_pessoa) <= 128),
    modo_canonico       TEXT NOT NULL DEFAULT '' CHECK (length(modo_canonico) <= 64),
    troca_pendente_json TEXT NOT NULL DEFAULT '' CHECK (length(troca_pendente_json) <= 4096),
    epoca_troca         INTEGER NOT NULL DEFAULT 0 CHECK (epoca_troca >= 0),
    criada_em           INTEGER NOT NULL CHECK (criada_em > 0),
    atualizado_em       INTEGER NOT NULL CHECK (atualizado_em > 0)
);

CREATE TABLE IF NOT EXISTS thread_sessoes (
    thread_id        TEXT NOT NULL REFERENCES thread_estado(thread_id) ON DELETE CASCADE,
    sessao_id        TEXT NOT NULL CHECK (length(sessao_id) BETWEEN 1 AND 128),
    provedor         TEXT NOT NULL CHECK (length(provedor) BETWEEN 1 AND 64),
    conta_id         TEXT NOT NULL DEFAULT '' CHECK (length(conta_id) <= 128),
    modelo_ultimo    TEXT NOT NULL DEFAULT '' CHECK (length(modelo_ultimo) <= 128),
    esforco_ultimo   TEXT NOT NULL DEFAULT '' CHECK (length(esforco_ultimo) <= 64),
    estado           TEXT NOT NULL CHECK (estado IN ('ativa', 'hibernada', 'fechada')),
    ultimo_evento_id INTEGER NOT NULL DEFAULT 0 CHECK (ultimo_evento_id >= 0),
    criada_em        INTEGER NOT NULL CHECK (criada_em > 0),
    ultima_vez_em    INTEGER NOT NULL CHECK (ultima_vez_em > 0),
    PRIMARY KEY (thread_id, sessao_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_thread_sess_uma_ativa
    ON thread_sessoes (thread_id)
    WHERE estado = 'ativa';

CREATE UNIQUE INDEX IF NOT EXISTS idx_thread_sess_por_sessao
    ON thread_sessoes (sessao_id);

CREATE INDEX IF NOT EXISTS idx_thread_sess_retorno
    ON thread_sessoes (thread_id, provedor, conta_id, ultima_vez_em DESC)
    WHERE estado = 'hibernada';

CREATE INDEX IF NOT EXISTS idx_thread_estado_conversa
    ON thread_estado (conversa_id)
    WHERE conversa_id IS NOT NULL;
