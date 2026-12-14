-- Migração 008 em eventos.db: trilhas append-only dos Servidores Remotos SSH (CADERNO-13 v1.1, C13-17,
-- C13-28, C13-33): servidores_ssh_sondas_hist (retenção 30 dias) e servidores_ssh_auditoria (365 dias,
-- somente acréscimo e sem cabeçalho de chave privada nem token conhecido).
-- Promovida na fatia S2-WIRE a partir de SQL_MIGRACAO_008 de crates/servidores/src/dominio/migracoes_sql.rs.
-- Número pela ordem de pouso: a 007 é da M1-WIRE (clientes nativos); se mudar de novo, renomear e
-- trocar só o bloco arquivo_migracao_servidores_eventos! em esquema.rs.

CREATE TABLE IF NOT EXISTS servidores_ssh_sondas_hist (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    servidor_id             TEXT NOT NULL CHECK (servidor_id LIKE 'srv_%'),
    estado_conexao          TEXT NOT NULL
                            CHECK (estado_conexao IN (
                                'online', 'degradado', 'offline',
                                'aguardando_host_key', 'chave_alterada', 'pausado'
                            )),
    rtt_ms                  INTEGER CHECK (rtt_ms IS NULL OR rtt_ms >= 0),
    so_kernel               TEXT NOT NULL DEFAULT '',
    uptime_s                INTEGER CHECK (uptime_s IS NULL OR uptime_s >= 0),
    load1                   REAL,
    load5                   REAL,
    load15                  REAL,
    cpu_pct                 REAL CHECK (cpu_pct IS NULL OR (cpu_pct >= 0.0 AND cpu_pct <= 100.0)),
    ram_usada_mib           INTEGER CHECK (ram_usada_mib IS NULL OR ram_usada_mib >= 0),
    ram_total_mib           INTEGER CHECK (ram_total_mib IS NULL OR ram_total_mib >= 0),
    disco_raiz_pct          REAL CHECK (disco_raiz_pct IS NULL OR (disco_raiz_pct >= 0.0 AND disco_raiz_pct <= 100.0)),
    servicos_resumo_json    TEXT NOT NULL DEFAULT '[]',
    erro_sanitizado         TEXT,
    medido_em               INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_srv_sondas_srv_medido ON servidores_ssh_sondas_hist(servidor_id, medido_em);
CREATE INDEX IF NOT EXISTS idx_srv_sondas_medido     ON servidores_ssh_sondas_hist(medido_em);

CREATE TABLE IF NOT EXISTS servidores_ssh_auditoria (
    id                          INTEGER PRIMARY KEY AUTOINCREMENT,
    servidor_id                 TEXT NOT NULL DEFAULT '',
    pessoa                      TEXT NOT NULL,
    funcionario_id              INTEGER,
    sessao_id                   TEXT NOT NULL DEFAULT '',
    tipo_ator                   TEXT NOT NULL CHECK (tipo_ator IN ('pessoa', 'servico')),
    operacao                    TEXT NOT NULL CHECK (operacao IN (
                                    'cadastro', 'alteracao', 'remocao',
                                    'testar_chave', 'chave_confirmada', 'chave_alterada',
                                    'permissoes', 'importar_config', 'sonda',
                                    'exec', 'tarefa_iniciar', 'tarefa_ver', 'tarefa_parar',
                                    'sftp_listar', 'sftp_ler', 'sftp_stat', 'sftp_escrever',
                                    'sftp_enviar', 'sftp_baixar',
                                    'terminal_abrir', 'terminal_fechar',
                                    'tunel_abrir', 'tunel_fechar', 'tunel_expirar',
                                    'pedido_s24_decidido', 'recusa_seguranca'
                                )),
    alvo_resumo                 TEXT NOT NULL DEFAULT '' CHECK (length(alvo_resumo) <= 512),
    comando_ou_caminho_sha256   TEXT NOT NULL DEFAULT '' CHECK (
                                    comando_ou_caminho_sha256 = '' OR length(comando_ou_caminho_sha256) = 64
                                ),
    exigiu_s24                  INTEGER NOT NULL DEFAULT 0 CHECK (exigiu_s24 IN (0, 1)),
    exigiu_nivel3               INTEGER NOT NULL DEFAULT 0 CHECK (exigiu_nivel3 IN (0, 1)),
    contaminado_a4              INTEGER NOT NULL DEFAULT 0 CHECK (contaminado_a4 IN (0, 1)),
    resultado                   TEXT NOT NULL CHECK (resultado IN ('ok', 'negado', 'erro', 'bloqueado_seguranca')),
    duracao_ms                  INTEGER NOT NULL DEFAULT 0 CHECK (duracao_ms >= 0),
    bytes_transferidos          INTEGER NOT NULL DEFAULT 0 CHECK (bytes_transferidos >= 0),
    detalhe_sanitizado          TEXT NOT NULL DEFAULT '' CHECK (length(detalhe_sanitizado) <= 1024),
    em                          INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_srv_aud_srv_em   ON servidores_ssh_auditoria(servidor_id, em);
CREATE INDEX IF NOT EXISTS idx_srv_aud_em       ON servidores_ssh_auditoria(em);
CREATE INDEX IF NOT EXISTS idx_srv_aud_pessoa   ON servidores_ssh_auditoria(pessoa, em);

CREATE TRIGGER IF NOT EXISTS trg_srv_auditoria_imutavel_upd
BEFORE UPDATE ON servidores_ssh_auditoria
BEGIN
    SELECT RAISE(ABORT, 'servidor.auditoria_somente_acrescimo');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_auditoria_bloqueia_segredo
BEFORE INSERT ON servidores_ssh_auditoria
WHEN instr(upper(NEW.alvo_resumo), 'PRIVATE KEY-----') > 0
  OR instr(upper(NEW.detalhe_sanitizado), 'PRIVATE KEY-----') > 0
  OR instr(NEW.alvo_resumo, 'orq_at_') > 0
  OR instr(NEW.detalhe_sanitizado, 'orq_at_') > 0
  OR instr(NEW.alvo_resumo, 'orq_rt_') > 0
  OR instr(NEW.detalhe_sanitizado, 'orq_rt_') > 0
  OR instr(NEW.detalhe_sanitizado, '__Host-motor_web') > 0
BEGIN
    SELECT RAISE(ABORT, 'servidor.segredo_bloqueado_auditoria');
END;
