-- Migração 014 de eventos.db: inclui 'medicao_uso' no CHECK de `acao` de
-- `agentes_contas_auditoria` (`crates/servico/src/agentes_cotas_ativas.rs` grava
-- `medicao_uso` a cada coleta de uso ativo). Recria a tabela na mesma forma da 012,
-- preservando linhas, AUTOINCREMENT, índices e gatilhos append-only.

ALTER TABLE agentes_contas_auditoria RENAME TO agentes_contas_auditoria_v12;

CREATE TABLE agentes_contas_auditoria (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    pessoa          TEXT NOT NULL CHECK (length(pessoa) BETWEEN 1 AND 128),
    tipo_ator       TEXT NOT NULL CHECK (tipo_ator IN ('pessoa', 'servico', 'sistema')),
    acao            TEXT NOT NULL CHECK (acao IN (
                        'conta_criada', 'conta_renomeada', 'conta_pausada', 'conta_ativada',
                        'conta_removida', 'conta_estado', 'chave_trocada', 'cobranca_confirmada',
                        'risco_aceito', 'acesso_concedido', 'acesso_retirado', 'regra_definida',
                        'padrao_definido', 'conversa_conta_trocada', 'fila_alterada',
                        'verificacao_declarada', 'login_iniciado', 'login_assumido',
                        'login_codigo_enviado', 'login_concluido', 'login_falhou', 'login_cancelado',
                        'login_expirado', 'login_endereco_recusado', 'login_conferido',
                        'isolamento_reprovado', 'perfil_importado',
                        'perfil_adotado', 'perfil_removido', 'perfil_conferido', 'perfil_desconhecido',
                        'credencial_entregue', 'credencial_recusada', 'recusa_autorizacao',
                        'recusa_politica_local', 'identidade_divergente', 'provedor_desligado',
                        'provedor_liberado', 'prova_isolamento', 'residuo_resolvido', 'alcance_perdido',
                        'concessao_criada', 'concessao_revogada', 'concessao_expirada',
                        'conta_usada_por_concessao', 'teto_pessoa_definido', 'teto_pessoa_atingido',
                        'medicao_uso'
                    )),
    conta_id        TEXT NOT NULL DEFAULT '' CHECK (length(conta_id) <= 64),
    provedor        TEXT NOT NULL DEFAULT '' CHECK (length(provedor) <= 48),
    no_id           TEXT NOT NULL DEFAULT '' CHECK (length(no_id) <= 128),
    login_id        TEXT NOT NULL DEFAULT '' CHECK (length(login_id) <= 64),
    resultado       TEXT NOT NULL CHECK (resultado IN ('ok', 'negado', 'falhou', 'expirado', 'cancelado')),
    codigo_erro     TEXT NOT NULL DEFAULT '' CHECK (length(codigo_erro) <= 64),
    detalhe         TEXT NOT NULL DEFAULT ''
                    CHECK (
                        length(CAST(detalhe AS BLOB)) <= 400
                        AND instr(detalhe, '://') = 0
                        AND instr(detalhe, '@') = 0
                        AND instr(lower(detalhe), 'bearer ') = 0
                        AND NOT ((' ' || detalhe) GLOB '*[^A-Za-z0-9]sk-[A-Za-z0-9]*')
                        AND instr(detalhe, 'eyJ') = 0
                        AND instr(detalhe, 'ya29.') = 0
                        AND instr(detalhe, 'AIza') = 0
                        AND NOT ((' ' || detalhe) GLOB '*[^A-Za-z0-9]xai-[A-Za-z0-9]*')
                        AND instr(detalhe, 'ghp_') = 0
                        AND instr(detalhe, 'github_pat_') = 0
                        AND instr(detalhe, 'AKIA') = 0
                        AND instr(detalhe, '-----BEGIN ') = 0
                        AND instr(lower(detalhe), 'orq_at_') = 0
                        AND instr(lower(detalhe), 'orq_rt_') = 0
                        AND instr(lower(detalhe), '__host-') = 0
                    ),
    em              INTEGER NOT NULL
);

INSERT INTO agentes_contas_auditoria
    (id, pessoa, tipo_ator, acao, conta_id, provedor, no_id, login_id, resultado, codigo_erro, detalhe, em)
SELECT id, pessoa, tipo_ator, acao, conta_id, provedor, no_id, login_id, resultado, codigo_erro, detalhe, em
  FROM agentes_contas_auditoria_v12
 ORDER BY id;

UPDATE sqlite_sequence
   SET seq = (SELECT seq FROM sqlite_sequence WHERE name = 'agentes_contas_auditoria_v12')
 WHERE name = 'agentes_contas_auditoria'
   AND seq < (SELECT seq FROM sqlite_sequence WHERE name = 'agentes_contas_auditoria_v12');
INSERT INTO sqlite_sequence (name, seq)
SELECT 'agentes_contas_auditoria', seq FROM sqlite_sequence
 WHERE name = 'agentes_contas_auditoria_v12'
   AND NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'agentes_contas_auditoria');

DROP TABLE agentes_contas_auditoria_v12;

CREATE INDEX IF NOT EXISTS idx_ag_aud_conta_em  ON agentes_contas_auditoria(conta_id, em DESC);
CREATE INDEX IF NOT EXISTS idx_ag_aud_pessoa_em ON agentes_contas_auditoria(pessoa, em DESC);

CREATE TRIGGER IF NOT EXISTS trg_ag_aud_append_only_upd
BEFORE UPDATE ON agentes_contas_auditoria
BEGIN
    SELECT RAISE(ABORT, 'auditoria_contas.append_only');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_aud_append_only_del
BEFORE DELETE ON agentes_contas_auditoria
WHEN OLD.em > CAST(strftime('%s', 'now') AS INTEGER) - 31536000
BEGIN
    SELECT RAISE(ABORT, 'auditoria_contas.append_only');
END;
