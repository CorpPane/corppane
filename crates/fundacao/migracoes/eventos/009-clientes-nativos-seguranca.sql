-- Migração 009 de eventos.db: trilha append-only de segurança de aparelhos dos Clientes Nativos
-- (CADERNO-9 / M1-DOM-1, M1-WIRE-0). Promove a migração que morava na crate `clientes-nativos`
-- (`migracoes_sql.rs`, lá numerada 005): cria `eventos_seguranca_aparelhos` com o seu índice e os
-- gatilhos que a deixam só de acréscimo, e gatilhos append-only em `push_entregas` (003) e de
-- UPDATE em `eventos_consumo` (003; a poda por DELETE da retenção continua livre).
-- Número final: 009, depois da 008 (Servidores SSH); a 007 ficou buraco.
-- Executa com PRAGMA foreign_keys = ON e recursive_triggers = ON, sob a guarda de forma do C3-40.1.

CREATE TABLE IF NOT EXISTS eventos_seguranca_aparelhos (
    seq                     INTEGER PRIMARY KEY AUTOINCREMENT,
    evento_tipo             TEXT NOT NULL CHECK (evento_tipo IN (
                                'pareamento_criado',
                                'pareamento_comprometido',
                                'pareamento_revelado',
                                'pareamento_confirmado',
                                'pareamento_recusado',
                                'pareamento_queimado',
                                'pareamento_mitm_queimado',
                                'pareamento_sas_queimado',
                                'refresh_rotacionado',
                                'refresh_graca_memoria',
                                'refresh_graca_fallback_reinicio',
                                'refresh_reuso_revogado',
                                'aparelho_revogado',
                                'todos_aparelhos_revogados',
                                'dpop_replay_bloqueado',
                                'dpop_chave_divergente',
                                'nivel3_criado',
                                'nivel3_confirmado',
                                'nivel3_rejeitado',
                                'a4_rejeitado'
                            )),
    pessoa                  TEXT NOT NULL CHECK (length(pessoa) BETWEEN 1 AND 128),
    aparelho_id             TEXT NOT NULL DEFAULT '',
    familia_id              TEXT NOT NULL DEFAULT '',
    referencia_id           TEXT NOT NULL DEFAULT '',
    codigo_resultado        TEXT NOT NULL DEFAULT '',
    detalhe_sanitizado_json TEXT NOT NULL DEFAULT '{}',
    criado_em               INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ev_seg_ap_pessoa   ON eventos_seguranca_aparelhos(pessoa, seq);
CREATE INDEX IF NOT EXISTS idx_ev_seg_ap_aparelho ON eventos_seguranca_aparelhos(aparelho_id, seq) WHERE aparelho_id != '';
CREATE INDEX IF NOT EXISTS idx_ev_seg_ap_criado   ON eventos_seguranca_aparelhos(criado_em);
CREATE INDEX IF NOT EXISTS idx_ev_consumo_pessoa_seq ON eventos_consumo(pessoa, seq_global);

-- Imutabilidade estrita (append-only) na trilha de segurança de aparelhos
CREATE TRIGGER IF NOT EXISTS trg_ev_seg_aparelhos_imutavel_upd
BEFORE UPDATE ON eventos_seguranca_aparelhos
BEGIN
    SELECT RAISE(ABORT, 'eventos_seguranca_aparelhos.somente_acrescimo');
END;

CREATE TRIGGER IF NOT EXISTS trg_ev_seg_aparelhos_imutavel_del
BEFORE DELETE ON eventos_seguranca_aparelhos
BEGIN
    SELECT RAISE(ABORT, 'eventos_seguranca_aparelhos.somente_acrescimo');
END;

-- Imutabilidade estrita (append-only) na trilha de entregas de push
CREATE TRIGGER IF NOT EXISTS trg_push_entregas_imutavel_upd
BEFORE UPDATE ON push_entregas
BEGIN
    SELECT RAISE(ABORT, 'push_entregas.somente_acrescimo');
END;

CREATE TRIGGER IF NOT EXISTS trg_push_entregas_imutavel_del
BEFORE DELETE ON push_entregas
BEGIN
    SELECT RAISE(ABORT, 'push_entregas.somente_acrescimo');
END;

-- Eventos de consumo não podem ser reescritos (apenas acrescentados ou podados por retenção)
CREATE TRIGGER IF NOT EXISTS trg_ev_consumo_imutavel_upd
BEFORE UPDATE ON eventos_consumo
BEGIN
    SELECT RAISE(ABORT, 'eventos_consumo.somente_acrescimo');
END;
