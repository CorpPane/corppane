-- Migração 119 em nucleo.db: política e controle de redefinição de limite (banked limit reset)
-- por pessoa (`agentes_fila_config`) e estado por conta (`agentes_redefinicoes_limite`).
--
-- Classe A (aditiva): duas colunas com DEFAULT constante em `agentes_fila_config` e tabela nova
-- `agentes_redefinicoes_limite` sem REFERENCES.
-- Sem `IF NOT EXISTS` nos ALTER TABLE: a guarda de forma (`C3-40.1`) confere a sentinela antes.

ALTER TABLE agentes_fila_config ADD COLUMN redefinicao_modo TEXT NOT NULL DEFAULT 'alerta'
    CHECK (redefinicao_modo IN ('desligado', 'alerta', 'chrome_automatico'));

ALTER TABLE agentes_fila_config ADD COLUMN redefinicao_chrome_sessao TEXT NOT NULL DEFAULT ''
    CHECK (length(redefinicao_chrome_sessao) <= 64);

CREATE TABLE IF NOT EXISTS agentes_redefinicoes_limite (
    conta_id                TEXT PRIMARY KEY CHECK (length(conta_id) BETWEEN 1 AND 64),
    provedor                TEXT NOT NULL CHECK (length(provedor) BETWEEN 1 AND 48 AND provedor = lower(provedor)),
    disponivel              INTEGER NOT NULL DEFAULT 0 CHECK (disponivel IN (0, 1)),
    quantidade              INTEGER NOT NULL DEFAULT 0 CHECK (quantidade >= 0),
    expira_em               INTEGER,
    origem                  TEXT NOT NULL DEFAULT 'desconhecido'
                            CHECK (origem IN ('desconhecido', 'manual', 'chrome', 'cli')),
    ultimo_estado           TEXT NOT NULL DEFAULT 'desconhecido'
                            CHECK (ultimo_estado IN (
                                'desconhecido', 'disponivel', 'indisponivel', 'aplicada',
                                'alerta_enviado', 'chrome_offline', 'conta_divergente',
                                'precisa_login', 'bloqueio_antirobo', 'sem_automacao', 'erro'
                            )),
    ultimo_detalhe          TEXT NOT NULL DEFAULT '' CHECK (length(ultimo_detalhe) <= 500),
    ultima_verificacao_em   INTEGER,
    ultima_tentativa_em     INTEGER,
    ultima_aplicacao_em     INTEGER,
    atualizado_em           INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agentes_redefinicoes_provedor
    ON agentes_redefinicoes_limite (provedor, disponivel, expira_em);
