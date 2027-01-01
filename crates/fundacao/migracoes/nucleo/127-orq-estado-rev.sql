-- Migração 127 em nucleo.db: revisão semântica para cache de `GET /api/orq/estado` + índices
-- aditivos que eliminam B-trees temporárias em `conversas` e `duvidas`.
--
-- Problema observado em produção (01/01/2027):
-- 1. `GET /api/orq/estado` validava o cache com `PRAGMA data_version` global em `nucleo.db` e
--    `eventos.db`. Tabelas ruidosas (`nos_metricas`, `servico_ferramentas_credenciais`,
--    heartbeats em `servico_nos`, `servico_eventos_dedup`, `eventos_consumo`, `registro` com
--    `credencial.*`) mudavam `data_version` a cada ~1 s, zerando o hit rate até em `304`.
-- 2. As consultas de `conversas` e `duvidas` em `regras.rs` faziam `USE TEMP B-TREE FOR ORDER BY`
--    lendo todas as linhas da pessoa a cada recomputação.
--
-- Solução:
-- - `orq_estado_rev`: contador monotônico por escopo (`'orq'` para o domínio do Orquestrador e
--   `'gasto'` para mutações de gasto em `servico_sessoes`), mantido por triggers leves nas tabelas
--   que realmente alimentam `GET /api/orq/estado` (inclusive `UPDATE` direto em SQLite/testes).
-- - `servico_sessoes_gasto_rev`: versão monotônica por `sessao_id` para cache incremental em
--   memória no enriquecimento de gasto (evita reler ~20–30 MB de `servico_sessoes.dados_json`).
-- - Índices aditivos `idx_conversas_email_ativ` e `idx_duvidas_email_estado_id`.

CREATE TABLE IF NOT EXISTS orq_estado_rev (
    escopo TEXT PRIMARY KEY CHECK (length(escopo) BETWEEN 1 AND 32),
    rev    INTEGER NOT NULL DEFAULT 1 CHECK (rev >= 0)
);

INSERT OR IGNORE INTO orq_estado_rev (escopo, rev) VALUES ('orq', 1);
INSERT OR IGNORE INTO orq_estado_rev (escopo, rev) VALUES ('gasto', 1);

CREATE TABLE IF NOT EXISTS servico_sessoes_gasto_rev (
    sessao_id TEXT PRIMARY KEY CHECK (length(sessao_id) BETWEEN 1 AND 128),
    rev       INTEGER NOT NULL DEFAULT 1 CHECK (rev >= 0)
);

-- Índices para eliminar `USE TEMP B-TREE FOR ORDER BY` em `regras.estado()`.
CREATE INDEX IF NOT EXISTS idx_conversas_email_ativ
    ON conversas(email, coalesce(ultima_atividade, criado_em) DESC);

CREATE INDEX IF NOT EXISTS idx_duvidas_email_estado_id
    ON duvidas(email, estado, id DESC);

CREATE INDEX IF NOT EXISTS idx_duvidas_email_id
    ON duvidas(email, id DESC);

-- Triggers de revisão do domínio do Orquestrador (`escopo = 'orq'`).

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_pessoas_ins AFTER INSERT ON pessoas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_pessoas_upd AFTER UPDATE ON pessoas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_pessoas_del AFTER DELETE ON pessoas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_conversas_ins AFTER INSERT ON conversas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_conversas_upd AFTER UPDATE ON conversas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_conversas_del AFTER DELETE ON conversas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_conv_origem_app_ins AFTER INSERT ON conversas_origem_app BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_conv_origem_app_upd AFTER UPDATE ON conversas_origem_app BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_conv_origem_app_del AFTER DELETE ON conversas_origem_app BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_itens_ins AFTER INSERT ON itens BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_itens_upd AFTER UPDATE ON itens BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_itens_del AFTER DELETE ON itens BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_itens_origem_app_ins AFTER INSERT ON itens_origem_app BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_itens_origem_app_upd AFTER UPDATE ON itens_origem_app BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_itens_origem_app_del AFTER DELETE ON itens_origem_app BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_duvidas_ins AFTER INSERT ON duvidas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_duvidas_upd AFTER UPDATE ON duvidas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_duvidas_del AFTER DELETE ON duvidas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_agendados_ins AFTER INSERT ON agendados BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_agendados_upd AFTER UPDATE ON agendados BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_agendados_del AFTER DELETE ON agendados BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_entregas_ins AFTER INSERT ON entregas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_entregas_upd AFTER UPDATE ON entregas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_entregas_del AFTER DELETE ON entregas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_lotes_ins AFTER INSERT ON lotes BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_lotes_upd AFTER UPDATE ON lotes BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_lotes_del AFTER DELETE ON lotes BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_trocas_ins AFTER INSERT ON trocas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_trocas_upd AFTER UPDATE ON trocas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_trocas_del AFTER DELETE ON trocas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_retomadas_ins AFTER INSERT ON retomadas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_retomadas_upd AFTER UPDATE ON retomadas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_retomadas_del AFTER DELETE ON retomadas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_funcionarios_ins AFTER INSERT ON funcionarios BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_funcionarios_upd AFTER UPDATE ON funcionarios BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_funcionarios_del AFTER DELETE ON funcionarios BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_empresa_config_ins AFTER INSERT ON empresa_config BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_empresa_config_upd AFTER UPDATE ON empresa_config BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_empresa_config_del AFTER DELETE ON empresa_config BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_areas_ins AFTER INSERT ON areas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_areas_upd AFTER UPDATE ON areas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_areas_del AFTER DELETE ON areas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_areas_membros_ins AFTER INSERT ON areas_membros BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_areas_membros_upd AFTER UPDATE ON areas_membros BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_areas_membros_del AFTER DELETE ON areas_membros BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_s24_pedidos_ins AFTER INSERT ON servidores_ssh_pedidos_s24 BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_s24_pedidos_upd AFTER UPDATE ON servidores_ssh_pedidos_s24 BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_s24_pedidos_del AFTER DELETE ON servidores_ssh_pedidos_s24 BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_servidores_ssh_ins AFTER INSERT ON servidores_ssh BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_servidores_ssh_upd AFTER UPDATE ON servidores_ssh BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_servidores_ssh_del AFTER DELETE ON servidores_ssh BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_servidores_ssh_perm_ins AFTER INSERT ON servidores_ssh_permissoes BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_servidores_ssh_perm_upd AFTER UPDATE ON servidores_ssh_permissoes BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_servidores_ssh_perm_del AFTER DELETE ON servidores_ssh_permissoes BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_admin_chat_ins AFTER INSERT ON admin_chat_pedidos BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_admin_chat_upd AFTER UPDATE ON admin_chat_pedidos BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_admin_chat_del AFTER DELETE ON admin_chat_pedidos BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_conector_chamadas_ins AFTER INSERT ON conector_chamadas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_conector_chamadas_upd AFTER UPDATE ON conector_chamadas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_conector_chamadas_del AFTER DELETE ON conector_chamadas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_conectores_ins AFTER INSERT ON conectores BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_conectores_upd AFTER UPDATE ON conectores BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_conectores_del AFTER DELETE ON conectores BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_conectores_func_ins AFTER INSERT ON conectores_funcionario BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_conectores_func_upd AFTER UPDATE ON conectores_funcionario BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_conectores_func_del AFTER DELETE ON conectores_funcionario BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'orq';
END;

-- Dependências de gasto (`escopo = 'gasto'`): ignoram heartbeats em `servico_nos` e streaming sem mudança de gasto.

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_sessoes_filhas_ins AFTER INSERT ON servico_sessoes_filhas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'gasto';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_sessoes_filhas_upd AFTER UPDATE ON servico_sessoes_filhas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'gasto';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_sessoes_filhas_del AFTER DELETE ON servico_sessoes_filhas BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'gasto';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_benchmarks_ins AFTER INSERT ON benchmarks BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'gasto';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_benchmarks_upd AFTER UPDATE ON benchmarks BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'gasto';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_benchmarks_del AFTER DELETE ON benchmarks BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'gasto';
END;

-- `servico_meta` recebe escritas frequentes de cursores operacionais (`ultimo_evento_id`,
-- `eventos_registro_cursor`); apenas as chaves de calibração de gasto semanal afetam `/api/orq/estado`.
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_servico_meta_ins AFTER INSERT ON servico_meta
WHEN NEW.chave IN ('gasto_semanal_20x', 'gasto_turno_fim_em_desde')
BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'gasto';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_servico_meta_upd AFTER UPDATE ON servico_meta
WHEN (NEW.chave IN ('gasto_semanal_20x', 'gasto_turno_fim_em_desde')
      OR OLD.chave IN ('gasto_semanal_20x', 'gasto_turno_fim_em_desde'))
  AND (NEW.chave != OLD.chave OR NEW.valor_json != OLD.valor_json)
BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'gasto';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_servico_meta_del AFTER DELETE ON servico_meta
WHEN OLD.chave IN ('gasto_semanal_20x', 'gasto_turno_fim_em_desde')
BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'gasto';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_servico_nos_ins AFTER INSERT ON servico_nos BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'gasto';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_servico_nos_del AFTER DELETE ON servico_nos BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'gasto';
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_servico_nos_upd AFTER UPDATE ON servico_nos
WHEN NEW.dono != OLD.dono
  OR json_extract(NEW.dados_json, '$.autorizados') IS NOT json_extract(OLD.dados_json, '$.autorizados')
BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'gasto';
END;

CREATE TRIGGER IF NOT EXISTS trg_orq_rev_servico_sessoes_ins AFTER INSERT ON servico_sessoes BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'gasto';
    INSERT INTO servico_sessoes_gasto_rev (sessao_id, rev)
    VALUES (NEW.sessao_id, (SELECT rev FROM orq_estado_rev WHERE escopo = 'gasto'))
    ON CONFLICT(sessao_id) DO UPDATE SET rev = excluded.rev;
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_servico_sessoes_del AFTER DELETE ON servico_sessoes BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'gasto';
    DELETE FROM servico_sessoes_gasto_rev WHERE sessao_id = OLD.sessao_id;
END;
CREATE TRIGGER IF NOT EXISTS trg_orq_rev_servico_sessoes_upd AFTER UPDATE ON servico_sessoes
WHEN NEW.dono_sessao != OLD.dono_sessao
  OR NEW.no_id != OLD.no_id
  OR NEW.area_id != OLD.area_id
  OR json_extract(NEW.dados_json, '$.dono_sessao') IS NOT json_extract(OLD.dados_json, '$.dono_sessao')
  OR json_extract(NEW.dados_json, '$.no') IS NOT json_extract(OLD.dados_json, '$.no')
  OR json_extract(NEW.dados_json, '$.gasto_estado') IS NOT json_extract(OLD.dados_json, '$.gasto_estado')
  OR json_extract(NEW.dados_json, '$.sessao_mae') IS NOT json_extract(OLD.dados_json, '$.sessao_mae')
  OR json_extract(NEW.dados_json, '$.area') IS NOT json_extract(OLD.dados_json, '$.area')
  OR json_extract(NEW.dados_json, '$.pasta') IS NOT json_extract(OLD.dados_json, '$.pasta')
  OR json_extract(NEW.dados_json, '$.tarefa_id') IS NOT json_extract(OLD.dados_json, '$.tarefa_id')
  OR (json_extract(NEW.dados_json, '$.gasto_estado') IS NULL
      AND json_extract(NEW.dados_json, '$.ultimo_turno_fim') IS NOT json_extract(OLD.dados_json, '$.ultimo_turno_fim'))
BEGIN
    UPDATE orq_estado_rev SET rev = rev + 1 WHERE escopo = 'gasto';
    INSERT INTO servico_sessoes_gasto_rev (sessao_id, rev)
    VALUES (NEW.sessao_id, (SELECT rev FROM orq_estado_rev WHERE escopo = 'gasto'))
    ON CONFLICT(sessao_id) DO UPDATE SET rev = excluded.rev;
END;
