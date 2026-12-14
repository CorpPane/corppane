-- Migração 011 de eventos.db: trilha append-only da atualização, do instalador, das receitas, da troca
-- de endereço, das CLIs pinadas e do diagnóstico, e as sondas de saúde pós-troca (CADERNO-8 v1.6 §7.2,
-- C8-26; fatia B3 da onda das ações).
-- É a `006-atualizacao-auditoria-sondas.sql` reservada pelo P11 (`nucleo-redesenho`, `SQL_MIGRACAO_006`):
-- a 006 oficial já é a da retenção do C5. Entram as 2 tabelas, os 4 índices e os 2 gatilhos append-only.
-- **Fica de fora** a seção 3 do P11 (`trg_registro_bloqueia_segredo_c8_ins/_upd`, gatilhos novos sobre
-- `registro`, a trilha de todos os módulos): eles abortam qualquer gravação em `registro` cujo `alvo` ou
-- `detalhe` contenha `mst_`, `bb_` ou `bu_` em qualquer ponto, e esses textos levam nome escolhido pela
-- pessoa (slug, arquivo), então derrubariam mutação de outro módulo. `registro` segue com a guarda de
-- segredos da 005 (`trg_registro_bloqueia_segredo_chrome_*`). Decisão pendente com o Leo.
-- Número: 011, depois da 010 (a 007 é buraco permanente). Roda numa transação só, sob a guarda de
-- forma do C3-40.1. Só cria objetos.

-- 1. Trilha estritamente append-only de atualizações, receitas, trocas de endereço, CLIs e diagnóstico
CREATE TABLE IF NOT EXISTS atualizacao_auditoria_ext (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    subsistema      TEXT NOT NULL CHECK (subsistema IN (
                        'atualizacao', 'rollback_30s', 'instalador', 'receita',
                        'troca_endereco', 'cli_pinada', 'diagnostico'
                    )),
    acao            TEXT NOT NULL CHECK (length(acao) BETWEEN 1 AND 80),
    ator            TEXT NOT NULL CHECK (length(ator) BETWEEN 1 AND 128),
    alvo            TEXT NOT NULL DEFAULT ''
                    CHECK (
                        length(CAST(alvo AS BLOB)) <= 160
                        AND instr(lower(alvo), 'orq_at_') = 0
                        AND instr(lower(alvo), 'orq_rt_') = 0
                        AND instr(lower(alvo), 'orqchrome:') = 0
                        AND instr(lower(alvo), 'mst_') = 0
                        AND instr(lower(alvo), 'bb_') = 0
                        AND instr(lower(alvo), 'bu_') = 0
                        AND instr(lower(alvo), '__host-') = 0
                        AND NOT (upper(alvo) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*')
                        AND NOT (alvo GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*')
                        AND instr(upper(alvo), '-----BEGIN ') = 0
                        AND instr(alvo, 'sk-ant-') = 0
                        AND instr(alvo, 'ghp_') = 0
                        AND instr(alvo, 'github_pat_') = 0
                        AND instr(alvo, 'AKIA') = 0
                    ),
    resultado       TEXT NOT NULL CHECK (resultado IN ('ok', 'recusado', 'revertido', 'bloqueado_seguranca', 'erro')),
    detalhe         TEXT NOT NULL DEFAULT ''
                    CHECK (
                        length(CAST(detalhe AS BLOB)) <= 400
                        AND instr(lower(detalhe), 'orq_at_') = 0
                        AND instr(lower(detalhe), 'orq_rt_') = 0
                        AND instr(lower(detalhe), 'orqchrome:') = 0
                        AND instr(lower(detalhe), 'mst_') = 0
                        AND instr(lower(detalhe), 'bb_') = 0
                        AND instr(lower(detalhe), 'bu_') = 0
                        AND instr(lower(detalhe), '__host-') = 0
                        AND NOT (upper(detalhe) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*')
                        AND NOT (detalhe GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*')
                        AND instr(upper(detalhe), '-----BEGIN ') = 0
                        AND instr(detalhe, 'sk-ant-') = 0
                        AND instr(detalhe, 'ghp_') = 0
                        AND instr(detalhe, 'github_pat_') = 0
                        AND instr(detalhe, 'AKIA') = 0
                    ),
    em              INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_atu_aud_sub_em ON atualizacao_auditoria_ext(subsistema, em DESC);
CREATE INDEX IF NOT EXISTS idx_atu_aud_em     ON atualizacao_auditoria_ext(em DESC);

CREATE TRIGGER IF NOT EXISTS trg_atu_aud_ext_append_only_upd
BEFORE UPDATE ON atualizacao_auditoria_ext
BEGIN
    SELECT RAISE(ABORT, 'auditoria.append_only');
END;

CREATE TRIGGER IF NOT EXISTS trg_atu_aud_ext_append_only_del
BEFORE DELETE ON atualizacao_auditoria_ext
BEGIN
    SELECT RAISE(ABORT, 'auditoria.append_only');
END;

-- 2. Histórico de sondas pós-troca dentro da janela de <= 30 s (P11, retenção 90 dias)
CREATE TABLE IF NOT EXISTS atualizacao_sondas_saude (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    atualizacao_id      TEXT NOT NULL CHECK (length(atualizacao_id) BETWEEN 16 AND 64),
    versao_alvo         TEXT NOT NULL CHECK (length(versao_alvo) BETWEEN 5 AND 64),
    tentativa_num       INTEGER NOT NULL CHECK (tentativa_num >= 1),
    decorrido_ms        INTEGER NOT NULL CHECK (decorrido_ms >= 0),
    http_status         INTEGER CHECK (http_status IS NULL OR http_status BETWEEN 100 AND 599),
    sqlite_ok           INTEGER NOT NULL CHECK (sqlite_ok IN (0, 1)),
    motor_canal_ok      INTEGER NOT NULL CHECK (motor_canal_ok IN (0, 1)),
    saudavel            INTEGER NOT NULL CHECK (saudavel IN (0, 1)),
    erro_sanitizado     TEXT NOT NULL DEFAULT ''
                        CHECK (
                            length(CAST(erro_sanitizado AS BLOB)) <= 300
                            AND instr(lower(erro_sanitizado), 'orq_at_') = 0
                            AND instr(lower(erro_sanitizado), 'orq_rt_') = 0
                            AND instr(lower(erro_sanitizado), 'orqchrome:') = 0
                            AND instr(lower(erro_sanitizado), 'mst_') = 0
                            AND instr(lower(erro_sanitizado), 'bb_') = 0
                            AND instr(lower(erro_sanitizado), 'bu_') = 0
                            AND instr(lower(erro_sanitizado), '__host-') = 0
                            AND NOT (upper(erro_sanitizado) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*')
                            AND NOT (erro_sanitizado GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*')
                            AND instr(upper(erro_sanitizado), '-----BEGIN ') = 0
                            AND instr(erro_sanitizado, 'sk-ant-') = 0
                            AND instr(erro_sanitizado, 'ghp_') = 0
                            AND instr(erro_sanitizado, 'github_pat_') = 0
                            AND instr(erro_sanitizado, 'AKIA') = 0
                        ),
    em                  INTEGER NOT NULL,
    CHECK (saudavel = 0 OR (http_status = 200 AND sqlite_ok = 1 AND motor_canal_ok = 1 AND decorrido_ms <= 30000))
);
CREATE INDEX IF NOT EXISTS idx_atu_sondas_id ON atualizacao_sondas_saude(atualizacao_id, tentativa_num);
CREATE INDEX IF NOT EXISTS idx_atu_sondas_em ON atualizacao_sondas_saude(em DESC);
