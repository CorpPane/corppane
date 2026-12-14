-- Migração consolidada dos cadernos de backend em eventos.db (Onda de Integração I-1).
-- Cria as trilhas append-only próprias de CADERNO-3, 6, 11, 7 e 5 que ainda não existiam em 001..004.
-- Gerada a partir do DDL embutido de cada repositório; os testes cN_esquema_oficial.rs conferem a
-- igualdade estrutural. Mesma guarda de forma da migração do núcleo.

-- =============================================================================
-- CADERNO-3 (login, áreas, ajudante) · fonte: crates/equipe/src/c3/repositorio.rs
-- =============================================================================

CREATE TRIGGER IF NOT EXISTS trg_registro_imutavel_upd
BEFORE UPDATE ON registro
BEGIN
    SELECT RAISE(ABORT, 'auditoria.registro_somente_acrescimo');
END;

-- =============================================================================
-- CADERNO-4 (hospedagem, apps, publicados) · fonte: crates/subir/src/c4/repositorio.rs
-- =============================================================================

CREATE INDEX IF NOT EXISTS idx_registro_acao_em ON registro (acao, em);

-- =============================================================================
-- CADERNO-6 (rotinas, scripts, esperas) · fonte: crates/agenda/src/c6/repositorio.rs
-- =============================================================================

CREATE TABLE IF NOT EXISTS agenda_execucoes_log (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    execucao_id             TEXT NOT NULL UNIQUE CHECK (length(execucao_id) BETWEEN 8 AND 64),
    item_id                 TEXT NOT NULL,
    pessoa                  TEXT NOT NULL,
    fencing_token           INTEGER NOT NULL CHECK (fencing_token >= 1),
    stdout_stderr_redigido  TEXT NOT NULL DEFAULT '' CHECK (length(CAST(stdout_stderr_redigido AS BLOB)) <= 262144),
    bytes_totais            INTEGER NOT NULL DEFAULT 0 CHECK (bytes_totais >= 0),
    truncado                INTEGER NOT NULL DEFAULT 0 CHECK (truncado IN (0, 1)),
    segredos_redigidos_qtd  INTEGER NOT NULL DEFAULT 0 CHECK (segredos_redigidos_qtd >= 0),
    sinais_texto_json       TEXT NOT NULL DEFAULT '[]',
    gravado_em              INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agenda_log_item_em ON agenda_execucoes_log(item_id, gravado_em DESC);

CREATE INDEX IF NOT EXISTS idx_agenda_log_em      ON agenda_execucoes_log(gravado_em);

CREATE TABLE IF NOT EXISTS agenda_wrappers_telemetria (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    wrapper_tipo    TEXT NOT NULL CHECK (wrapper_tipo IN ('cron', 'aviso', 'dreno_aviso_arquivo')),
    chamador_resumo TEXT NOT NULL DEFAULT '' CHECK (length(chamador_resumo) <= 160),
    pessoa          TEXT NOT NULL,
    em              INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agenda_wrap_tipo_em ON agenda_wrappers_telemetria(wrapper_tipo, em DESC);

-- =============================================================================
-- CADERNO-11 (rede e tráfego) · fonte: crates/regras/src/c11/repositorio.rs
-- =============================================================================

-- 10.2 Amostras de tráfego e histórico de exposição
CREATE TABLE IF NOT EXISTS rede_amostras_minuto (
    inicio         INTEGER NOT NULL CHECK (inicio >= 0 AND inicio % 60 = 0),
    entidade_tipo  TEXT NOT NULL CHECK (entidade_tipo IN ('interface', 'unidade', 'app', 'publicado',
                                                          'conteiner', 'pessoa', 'classe', 'outros')),
    entidade_ref   TEXT NOT NULL CHECK (length(entidade_ref) BETWEEN 1 AND 160),
    bytes_entrada  INTEGER NOT NULL DEFAULT 0 CHECK (bytes_entrada >= 0),
    bytes_saida    INTEGER NOT NULL DEFAULT 0 CHECK (bytes_saida >= 0),
    inclui_laco    INTEGER NOT NULL DEFAULT 0 CHECK (inclui_laco IN (0, 1)),
    PRIMARY KEY (inicio, entidade_tipo, entidade_ref)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS rede_amostras_hora (
    inicio         INTEGER NOT NULL CHECK (inicio >= 0 AND inicio % 3600 = 0),
    entidade_tipo  TEXT NOT NULL CHECK (entidade_tipo IN ('interface', 'unidade', 'app', 'publicado',
                                                          'conteiner', 'pessoa', 'classe', 'outros')),
    entidade_ref   TEXT NOT NULL CHECK (length(entidade_ref) BETWEEN 1 AND 160),
    bytes_entrada  INTEGER NOT NULL DEFAULT 0 CHECK (bytes_entrada >= 0),
    bytes_saida    INTEGER NOT NULL DEFAULT 0 CHECK (bytes_saida >= 0),
    inclui_laco    INTEGER NOT NULL DEFAULT 0 CHECK (inclui_laco IN (0, 1)),
    PRIMARY KEY (inicio, entidade_tipo, entidade_ref)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_rede_amostras_hora_entidade ON rede_amostras_hora(entidade_tipo, entidade_ref, inicio);

CREATE TABLE IF NOT EXISTS rede_amostras_dia (
    inicio         INTEGER NOT NULL CHECK (inicio >= 0 AND inicio % 86400 = 0),
    entidade_tipo  TEXT NOT NULL CHECK (entidade_tipo IN ('interface', 'unidade', 'app', 'publicado',
                                                          'conteiner', 'pessoa', 'classe', 'outros')),
    entidade_ref   TEXT NOT NULL CHECK (length(entidade_ref) BETWEEN 1 AND 160),
    bytes_entrada  INTEGER NOT NULL DEFAULT 0 CHECK (bytes_entrada >= 0),
    bytes_saida    INTEGER NOT NULL DEFAULT 0 CHECK (bytes_saida >= 0),
    inclui_laco    INTEGER NOT NULL DEFAULT 0 CHECK (inclui_laco IN (0, 1)),
    PRIMARY KEY (inicio, entidade_tipo, entidade_ref)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_rede_amostras_dia_entidade ON rede_amostras_dia(entidade_tipo, entidade_ref, inicio);

CREATE TABLE IF NOT EXISTS rede_exposicao_hist (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    verificado_em  INTEGER NOT NULL,
    item_chave     TEXT NOT NULL CHECK (length(item_chave) BETWEEN 3 AND 200),
    situacao       TEXT NOT NULL CHECK (situacao IN ('exposto', 'exposto_por_conteiner', 'filtrado', 'so_laco')),
    novo           INTEGER NOT NULL CHECK (novo IN (0, 1))
);

CREATE INDEX IF NOT EXISTS idx_rede_exposicao_hist_quando ON rede_exposicao_hist(verificado_em);

-- =============================================================================
-- CADERNO-7 (navegador, CDP, WARP, extensão) · fonte: crates/navegadores/src/c7/repositorio.rs
-- =============================================================================

-- 1. Auditoria append-only de operações de navegador CDP, proxy PC e extensão
CREATE TABLE IF NOT EXISTS navegador_auditoria_ext (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    pessoa          TEXT NOT NULL,
    subsistema      TEXT NOT NULL CHECK (subsistema IN (
                        'cdp_ao_vivo', 'obscura', 'proxy_warp', 'proxy_pc', 'chrome_pc', 'extensao_v3', 'nuvem'
                    )),
    acao            TEXT NOT NULL CHECK (length(acao) BETWEEN 1 AND 80),
    alvo_id         TEXT NOT NULL DEFAULT '' CHECK (length(alvo_id) <= 128),
    host_alvo       TEXT NOT NULL DEFAULT ''
                    CHECK (
                        length(host_alvo) <= 253
                        AND instr(host_alvo, '?') = 0
                        AND instr(host_alvo, '#') = 0
                        AND instr(host_alvo, '://') = 0
                    ),
    resultado       TEXT NOT NULL CHECK (resultado IN ('ok', 'negado', 'bloqueado_ssrf', 'erro')),
    detalhe         TEXT NOT NULL DEFAULT ''
                    CHECK (
                        length(CAST(detalhe AS BLOB)) <= 400
                        AND instr(lower(detalhe), 'orqchrome:') = 0
                        AND NOT (upper(detalhe) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*')
                        AND NOT (detalhe GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*')
                        AND instr(lower(detalhe), 'localstorage') = 0
                    ),
    em              INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_nav_aud_pessoa_em ON navegador_auditoria_ext(pessoa, em DESC);

CREATE INDEX IF NOT EXISTS idx_nav_aud_sub_em    ON navegador_auditoria_ext(subsistema, em DESC);

-- 2. Histórico de sondas de saúde e verificação de IP do proxy WARP (retenção 14 dias)
CREATE TABLE IF NOT EXISTS proxy_sondas_hist (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    estado              TEXT NOT NULL CHECK (estado IN ('saudavel', 'degradado', 'vazamento_ip', 'indisponivel')),
    ip_saida            TEXT NOT NULL DEFAULT '' CHECK (length(ip_saida) <= 64),
    ip_direto_host      TEXT NOT NULL DEFAULT '' CHECK (length(ip_direto_host) <= 64),
    vazamento_detectado INTEGER NOT NULL DEFAULT 0 CHECK (vazamento_detectado IN (0, 1)),
    latencia_ms         INTEGER CHECK (latencia_ms IS NULL OR latencia_ms >= 0),
    acao_recuperacao    TEXT NOT NULL DEFAULT 'nenhuma'
                        CHECK (acao_recuperacao IN ('nenhuma', 'reiniciar', 'recadastrar', 'alarme')),
    erro_sanitizado     TEXT NOT NULL DEFAULT '' CHECK (length(CAST(erro_sanitizado AS BLOB)) <= 300),
    em                  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_proxy_sondas_em ON proxy_sondas_hist(em DESC);

-- 3. Trilha leve de execuções do motor headless Obscura
CREATE TABLE IF NOT EXISTS obscura_execucoes_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    pessoa          TEXT NOT NULL,
    sessao_id       TEXT NOT NULL DEFAULT '' CHECK (length(sessao_id) <= 128),
    host_alvo       TEXT NOT NULL DEFAULT ''
                    CHECK (length(host_alvo) <= 253 AND instr(host_alvo, '?') = 0 AND instr(host_alvo, '://') = 0),
    acao            TEXT NOT NULL CHECK (length(acao) BETWEEN 1 AND 64),
    duracao_ms      INTEGER NOT NULL DEFAULT 0 CHECK (duracao_ms >= 0),
    rss_pico_kib    INTEGER NOT NULL DEFAULT 0 CHECK (rss_pico_kib >= 0),
    bloqueado_ssrf  INTEGER NOT NULL DEFAULT 0 CHECK (bloqueado_ssrf IN (0, 1)),
    em              INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_obscura_log_pessoa_em ON obscura_execucoes_log(pessoa, em DESC);

-- 4. Guarda anti-vazamento em `registro` (001)
CREATE TRIGGER IF NOT EXISTS trg_registro_bloqueia_segredo_chrome_ins
BEFORE INSERT ON registro
WHEN instr(lower(NEW.detalhe), 'orqchrome:') > 0
  OR instr(lower(NEW.alvo), 'orqchrome:') > 0
  OR upper(NEW.detalhe) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*'
  OR upper(NEW.alvo) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*'
  OR NEW.detalhe GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*'
  OR NEW.alvo GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*'
BEGIN
    SELECT RAISE(ABORT, 'auditoria.segredo_chrome_proibido');
END;

CREATE TRIGGER IF NOT EXISTS trg_registro_bloqueia_segredo_chrome_upd
BEFORE UPDATE OF detalhe, alvo ON registro
WHEN instr(lower(NEW.detalhe), 'orqchrome:') > 0
  OR instr(lower(NEW.alvo), 'orqchrome:') > 0
  OR upper(NEW.detalhe) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*'
  OR upper(NEW.alvo) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*'
  OR NEW.detalhe GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*'
  OR NEW.alvo GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*'
BEGIN
    SELECT RAISE(ABORT, 'auditoria.segredo_chrome_proibido');
END;

-- 5. Projeção automática de `registro` (`via GLOB 'c7:*'`) para `navegador_auditoria_ext`:
-- garante projeção única independentemente de qual drenador (`servico`, `c11` ou `c7`)
-- copiou a linha de `servico_auditoria_outbox` para `eventos.db::registro`.
CREATE TRIGGER IF NOT EXISTS trg_registro_projeta_nav_aud_ext
AFTER INSERT ON registro
WHEN NEW.via GLOB 'c7:*'
 AND substr(NEW.via, 4) IN (
     'cdp_ao_vivo', 'obscura', 'proxy_warp', 'proxy_pc', 'chrome_pc', 'extensao_v3', 'nuvem'
 )
BEGIN
    INSERT INTO navegador_auditoria_ext
        (pessoa, subsistema, acao, alvo_id, host_alvo, resultado, detalhe, em)
    VALUES (
        NEW.email,
        substr(NEW.via, 4),
        CASE WHEN length(NEW.acao) = 0 THEN 'desconhecida' ELSE substr(NEW.acao, 1, 80) END,
        substr(COALESCE(NEW.alvo, ''), 1, 128),
        CASE
            WHEN json_valid(NEW.detalhe)
             AND json_type(NEW.detalhe, '$.h') = 'text'
             AND length(json_extract(NEW.detalhe, '$.h')) <= 253
             AND instr(json_extract(NEW.detalhe, '$.h'), '?') = 0
             AND instr(json_extract(NEW.detalhe, '$.h'), '#') = 0
             AND instr(json_extract(NEW.detalhe, '$.h'), '://') = 0
             AND instr(lower(json_extract(NEW.detalhe, '$.h')), 'localstorage') = 0
             AND instr(lower(json_extract(NEW.detalhe, '$.h')), 'orqchrome:') = 0
             AND NOT (upper(json_extract(NEW.detalhe, '$.h')) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*')
             AND NOT (json_extract(NEW.detalhe, '$.h') GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*')
            THEN json_extract(NEW.detalhe, '$.h')
            ELSE ''
        END,
        CASE
            WHEN json_valid(NEW.detalhe)
             AND json_extract(NEW.detalhe, '$.r') IN ('ok', 'negado', 'bloqueado_ssrf', 'erro')
            THEN json_extract(NEW.detalhe, '$.r')
            ELSE 'ok'
        END,
        CASE
            WHEN json_valid(NEW.detalhe) AND json_type(NEW.detalhe, '$.d') = 'text' THEN
                CASE
                    WHEN instr(lower(json_extract(NEW.detalhe, '$.d')), 'localstorage') > 0
                      OR instr(lower(json_extract(NEW.detalhe, '$.d')), 'orqchrome:') > 0
                      OR upper(json_extract(NEW.detalhe, '$.d')) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*'
                      OR json_extract(NEW.detalhe, '$.d') GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*'
                    THEN '[redigido]'
                    WHEN length(CAST(json_extract(NEW.detalhe, '$.d') AS BLOB)) <= 400 THEN json_extract(NEW.detalhe, '$.d')
                    ELSE substr(json_extract(NEW.detalhe, '$.d'), 1, 100)
                END
            ELSE
                CASE
                    WHEN instr(lower(NEW.detalhe), 'localstorage') > 0
                      OR instr(lower(NEW.detalhe), 'orqchrome:') > 0
                      OR upper(NEW.detalhe) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*'
                      OR NEW.detalhe GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*'
                      OR (
                          json_valid(NEW.detalhe)
                          AND EXISTS (
                              SELECT 1 FROM json_tree(NEW.detalhe) AS jt
                              WHERE (
                                  jt.type = 'text'
                                  AND (
                                      instr(lower(jt.value), 'localstorage') > 0
                                      OR instr(lower(jt.value), 'orqchrome:') > 0
                                      OR upper(jt.value) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*'
                                      OR jt.value GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*'
                                  )
                              )
                              OR (
                                  jt.key IS NOT NULL
                                  AND (
                                      instr(lower(jt.key), 'localstorage') > 0
                                      OR instr(lower(jt.key), 'orqchrome:') > 0
                                      OR upper(jt.key) GLOB '*CHR-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]*'
                                      OR jt.key GLOB '*ORQ-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]-[0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z][0-9A-HJKMNP-TV-Z]*'
                                  )
                              )
                          )
                      )
                    THEN '[redigido]'
                    WHEN length(CAST(NEW.detalhe AS BLOB)) <= 400 THEN NEW.detalhe
                    ELSE substr(NEW.detalhe, 1, 100)
                END
        END,
        CASE
            WHEN json_valid(NEW.detalhe) AND json_type(NEW.detalhe, '$.e') = 'integer'
            THEN CAST(json_extract(NEW.detalhe, '$.e') AS INTEGER)
            WHEN NEW.em >= 100000000000 THEN NEW.em / 1000
            ELSE NEW.em
        END
    );
END;

-- =============================================================================
-- CADERNO-5 (arquivos, versões, terminal, habilidades) · fonte: crates/arquivos-eventos/src/c5/repositorio.rs
-- =============================================================================

-- Garantia em banco de C5-17.3 / §8.2: eventos efêmeros NUNCA entram em eventos_consumo.
CREATE TRIGGER IF NOT EXISTS trg_ev_consumo_bloqueia_efemeros
BEFORE INSERT ON eventos_consumo
WHEN NEW.nome IN ('tela.abrir_arquivo', 'tela.abrir_pasta')
BEGIN
    SELECT RAISE(ABORT, 'evento.efemero_proibido');
END;

-- Auditoria append-only do Caderno 5 (C5-07.3, C5-18..24, C5-29.4, C5-34, C5-42, C5-44; retenção 365 d).
-- NUNCA armazena conteúdo de arquivo, teclas/saída de terminal ou valores secretos em claro.
CREATE TABLE IF NOT EXISTS auditoria_c5 (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    categoria       TEXT NOT NULL CHECK (categoria IN (
                        'caminho_trancado',
                        'execucao_automatica',
                        'historico_protegido',
                        'git_seg12',
                        'git_lock_orfao',
                        'terminal',
                        'habilidade',
                        'cofre',
                        'chave',
                        'ditado',
                        'upload',
                        'wrapper_transitorio'
                    )),
    acao            TEXT NOT NULL CHECK (length(acao) BETWEEN 1 AND 80),
    pessoa          TEXT NOT NULL DEFAULT '',
    area_id         TEXT NOT NULL DEFAULT '',
    alvo            TEXT NOT NULL DEFAULT '',
    motivo          TEXT NOT NULL DEFAULT '',
    resultado       TEXT NOT NULL DEFAULT '',
    detalhes_json   TEXT NOT NULL DEFAULT '{}',
    criado_em       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auditoria_c5_criado   ON auditoria_c5(criado_em);

CREATE INDEX IF NOT EXISTS idx_auditoria_c5_pessoa   ON auditoria_c5(pessoa, criado_em);

CREATE INDEX IF NOT EXISTS idx_auditoria_c5_cat_area ON auditoria_c5(categoria, area_id, criado_em);

CREATE TRIGGER IF NOT EXISTS trg_auditoria_c5_imutavel_upd
BEFORE UPDATE ON auditoria_c5
BEGIN
    SELECT RAISE(ABORT, 'auditoria_c5.somente_acrescimo');
END;

CREATE TRIGGER IF NOT EXISTS trg_auditoria_c5_imutavel_del
BEFORE DELETE ON auditoria_c5
BEGIN
    SELECT RAISE(ABORT, 'auditoria_c5.somente_acrescimo');
END;
