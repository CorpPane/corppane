-- Migração 059 em nucleo.db: instalação, atualização assinada (P11), receitas, troca de endereço, CLIs
-- pinadas e diagnóstico (CADERNO-8 v1.6 §7.1.B, C8-26; fatia B3 da onda das ações).
-- É a `053-instalacao-atualizacao-p11.sql` reservada pelo P11 (`nucleo-redesenho`, `SQL_MIGRACAO_053`),
-- que nunca entrou na lista oficial: 10 tabelas, 33 gatilhos e os índices, DDL igual ao do domínio
-- `atualizacao_p11`. Os 7 pré-requisitos (`auth_contas`, `auth_desafios`, `nos_usuarios_so`,
-- `ajudante_operacoes`, `backup_execucoes`, `hospedagem_config`, `publicados`) já existem desde a 049/051.
-- Gatilhos em tabela que já existe: só os dois de `publicados` (colisão de domínio com troca de
-- endereço aberta), que não disparam enquanto `endereco_trocas` não tem linha `aguardando_confirmacao`.
-- Número: 059, depois da 058 (o executor só aplica versão > user_version; 053 é buraco permanente).
-- Executa com PRAGMA foreign_keys = ON e recursive_triggers = ON, numa transação só, sob a guarda de
-- forma do C3-40.1. Só cria objetos; nenhuma tabela existente muda de forma. Sem INSERT OR REPLACE.

-- 1. Estado da instalação local (singleton id = 1; modos sozinho / base / no + D7)
CREATE TABLE IF NOT EXISTS instalacao_estado (
    id                          INTEGER PRIMARY KEY CHECK (id = 1),
    instalacao_id               TEXT NOT NULL UNIQUE CHECK (length(instalacao_id) BETWEEN 16 AND 64),
    modo                        TEXT NOT NULL CHECK (modo IN ('sozinho', 'base', 'no')),
    plataforma_so               TEXT NOT NULL CHECK (plataforma_so IN ('linux', 'windows', 'macos')),
    arquitetura                 TEXT NOT NULL CHECK (arquitetura IN ('x86_64', 'aarch64')),
    sac_windows_estado          INTEGER CHECK (sac_windows_estado IS NULL OR sac_windows_estado IN (0, 1, 2)),
    webview2_versao             TEXT NOT NULL DEFAULT '' CHECK (length(webview2_versao) <= 64),
    ca_interna_ativa            INTEGER NOT NULL DEFAULT 0 CHECK (ca_interna_ativa IN (0, 1)),
    ca_interna_eku_validado     INTEGER NOT NULL DEFAULT 0 CHECK (ca_interna_eku_validado IN (0, 1)),
    instalado_em                INTEGER NOT NULL,
    atualizado_em               INTEGER NOT NULL,
    etag                        TEXT NOT NULL DEFAULT '',
    CHECK (plataforma_so = 'windows' OR sac_windows_estado IS NULL),
    CHECK (ca_interna_ativa = 0 OR ca_interna_eku_validado = 1)
);

CREATE TRIGGER IF NOT EXISTS trg_instalacao_estado_bloqueia_del
BEFORE DELETE ON instalacao_estado
BEGIN
    SELECT RAISE(ABORT, 'instalacao.estado_singleton_protegido');
END;

-- 2. Estado de atualização assinada e marca d'água anti-downgrade (singleton id = 1, P11)
CREATE TABLE IF NOT EXISTS atualizacao_estado (
    id                              INTEGER PRIMARY KEY CHECK (id = 1),
    canal                           TEXT NOT NULL DEFAULT 'estavel' CHECK (canal IN ('estavel', 'previa')),
    feed_url                        TEXT NOT NULL
                                    CHECK (feed_url LIKE 'https://%' AND instr(feed_url, '@') = 0 AND length(feed_url) <= 512),
    versao_atual                    TEXT NOT NULL CHECK (length(versao_atual) BETWEEN 5 AND 64),
    versao_seq_atual                INTEGER NOT NULL CHECK (versao_seq_atual >= 1),
    maior_versao_seq_vista          INTEGER NOT NULL CHECK (maior_versao_seq_vista >= versao_seq_atual),
    versao_anterior                 TEXT CHECK (versao_anterior IS NULL OR length(versao_anterior) BETWEEN 5 AND 64),
    versao_seq_anterior             INTEGER CHECK (versao_seq_anterior IS NULL OR (versao_seq_anterior >= 1 AND versao_seq_anterior < versao_seq_atual)),
    versao_disponivel               TEXT CHECK (versao_disponivel IS NULL OR length(versao_disponivel) BETWEEN 5 AND 64),
    versao_seq_disponivel           INTEGER CHECK (versao_seq_disponivel IS NULL OR versao_seq_disponivel >= 1),
    changelog_disponivel_sanitizado TEXT NOT NULL DEFAULT '' CHECK (length(CAST(changelog_disponivel_sanitizado AS BLOB)) <= 16384),
    rollback_disponivel             INTEGER NOT NULL DEFAULT 0 CHECK (rollback_disponivel IN (0, 1)),
    estado_ciclo                    TEXT NOT NULL DEFAULT 'estavel'
                                    CHECK (estado_ciclo IN (
                                        'estavel', 'verificando', 'baixando', 'verificado',
                                        'drenando', 'aplicando', 'validando_saude', 'revertendo', 'erro_quarentena'
                                    )),
    ultima_verificacao_em           INTEGER,
    ultima_troca_em                 INTEGER,
    atualizado_em                   INTEGER NOT NULL,
    etag                            TEXT NOT NULL DEFAULT '',
    CHECK (rollback_disponivel = 0 OR (versao_anterior IS NOT NULL AND versao_seq_anterior IS NOT NULL))
);

CREATE TRIGGER IF NOT EXISTS trg_atualizacao_estado_seq_monotonica
BEFORE UPDATE OF maior_versao_seq_vista ON atualizacao_estado
WHEN NEW.maior_versao_seq_vista < OLD.maior_versao_seq_vista
BEGIN
    SELECT RAISE(ABORT, 'atualizacao.maior_seq_nao_pode_regredir');
END;

CREATE TRIGGER IF NOT EXISTS trg_atualizacao_estado_sem_downgrade_direto
BEFORE UPDATE OF versao_seq_atual ON atualizacao_estado
WHEN NEW.versao_seq_atual < OLD.versao_seq_atual
  AND NEW.estado_ciclo != 'revertendo'
BEGIN
    SELECT RAISE(ABORT, 'atualizacao.downgrade_recusado');
END;

CREATE TRIGGER IF NOT EXISTS trg_atualizacao_estado_bloqueia_del
BEFORE DELETE ON atualizacao_estado
BEGIN
    SELECT RAISE(ABORT, 'atualizacao.estado_singleton_protegido');
END;

-- 3. Lista irreversível de chaves públicas Minisign Ed25519 revogadas (P11)
CREATE TABLE IF NOT EXISTS atualizacao_chaves_revogadas (
    key_id              TEXT PRIMARY KEY CHECK (length(key_id) = 16 AND key_id NOT GLOB '*[^0-9a-fA-F]*'),
    motivo              TEXT NOT NULL CHECK (length(CAST(motivo AS BLOB)) BETWEEN 1 AND 240),
    origem              TEXT NOT NULL CHECK (origem IN ('manifesto', 'admin_manual', 'embutida')),
    revogada_em         INTEGER NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_atualizacao_chaves_revogadas_imutavel_del
BEFORE DELETE ON atualizacao_chaves_revogadas
BEGIN
    SELECT RAISE(ABORT, 'atualizacao.chave_revogada_irreversivel');
END;

-- 4. Quarentena automática de versões que falharam na sonda de saúde 30 s (P11)
CREATE TABLE IF NOT EXISTS atualizacao_quarentena (
    versao                      TEXT PRIMARY KEY CHECK (length(versao) BETWEEN 5 AND 64),
    versao_seq                  INTEGER NOT NULL CHECK (versao_seq >= 1),
    motivo                      TEXT NOT NULL CHECK (motivo IN (
                                    'saude_falhou_30s', 'crash_partida', 'migracao_falhou',
                                    'checksum_pos_extracao', 'bloqueio_manual'
                                )),
    erro_sanitizado             TEXT NOT NULL DEFAULT '' CHECK (length(CAST(erro_sanitizado AS BLOB)) <= 400),
    ativa                       INTEGER NOT NULL DEFAULT 1 CHECK (ativa IN (0, 1)),
    bloqueada_em                INTEGER NOT NULL,
    liberada_em                 INTEGER,
    liberada_por                TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    desafio_n3_liberacao_id     TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    desafio_n3_liberacao_hash   TEXT CHECK (desafio_n3_liberacao_hash IS NULL OR length(desafio_n3_liberacao_hash) = 64),
    CHECK (ativa = 1 OR (liberada_em IS NOT NULL AND liberada_por IS NOT NULL AND desafio_n3_liberacao_hash IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_atu_quar_ativa ON atualizacao_quarentena(ativa, versao_seq DESC);

CREATE TRIGGER IF NOT EXISTS trg_atualizacao_quar_ins_so_admin
BEFORE INSERT ON atualizacao_quarentena
WHEN NEW.ativa = 0
 AND NOT EXISTS (
     SELECT 1 FROM auth_contas
      WHERE pessoa = NEW.liberada_por
        AND papel = 'administrador'
        AND escopo_acesso = 'completo'
        AND estado = 'ativa'
 )
BEGIN
    SELECT RAISE(ABORT, 'atualizacao.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_atualizacao_quar_liberacao_so_admin
BEFORE UPDATE OF ativa, liberada_por ON atualizacao_quarentena
WHEN NEW.ativa = 0
 AND NOT EXISTS (
     SELECT 1 FROM auth_contas
      WHERE pessoa = NEW.liberada_por
        AND papel = 'administrador'
        AND escopo_acesso = 'completo'
        AND estado = 'ativa'
 )
BEGIN
    SELECT RAISE(ABORT, 'atualizacao.requer_administrador');
END;

-- 5. Histórico transacional de atualizações e rollbacks (P11 + C3-29.3.7)
CREATE TABLE IF NOT EXISTS atualizacao_historico (
    id                      TEXT PRIMARY KEY CHECK (length(id) BETWEEN 16 AND 64),
    modo                    TEXT NOT NULL CHECK (modo IN ('atualizar', 'rollback_auto_30s', 'rollback_manual')),
    versao_origem           TEXT NOT NULL CHECK (length(versao_origem) BETWEEN 5 AND 64),
    versao_seq_origem       INTEGER NOT NULL CHECK (versao_seq_origem >= 1),
    versao_alvo             TEXT NOT NULL CHECK (length(versao_alvo) BETWEEN 5 AND 64),
    versao_seq_alvo         INTEGER NOT NULL CHECK (versao_seq_alvo >= 1),
    manifesto_sha256        TEXT NOT NULL CHECK (length(manifesto_sha256) = 64),
    minisign_key_id         TEXT NOT NULL CHECK (length(minisign_key_id) = 16 AND minisign_key_id NOT GLOB '*[^0-9a-fA-F]*'),
    artefato_sha256         TEXT NOT NULL CHECK (length(artefato_sha256) = 64),
    estado                  TEXT NOT NULL DEFAULT 'iniciada'
                            CHECK (estado IN (
                                'iniciada', 'baixada', 'verificada', 'drenando',
                                'aplicando', 'validando_saude', 'concluida', 'revertida_auto', 'falhou'
                            )),
    sondas_saude_ok         INTEGER NOT NULL DEFAULT 0 CHECK (sondas_saude_ok BETWEEN 0 AND 100),
    tempo_saude_ms          INTEGER CHECK (tempo_saude_ms IS NULL OR tempo_saude_ms >= 0),
    backup_pre_id           TEXT REFERENCES backup_execucoes(backup_id) ON DELETE SET NULL,
    ajudante_operacao_id    TEXT REFERENCES ajudante_operacoes(id_operacao) ON DELETE SET NULL,
    solicitante_pessoa      TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    desafio_n3_id           TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    desafio_n3_hash         TEXT CHECK (desafio_n3_hash IS NULL OR length(desafio_n3_hash) = 64),
    erro_sanitizado         TEXT NOT NULL DEFAULT '' CHECK (length(CAST(erro_sanitizado AS BLOB)) <= 400),
    iniciada_em             INTEGER NOT NULL,
    concluida_em            INTEGER,
    CHECK (modo = 'rollback_auto_30s' OR (solicitante_pessoa IS NOT NULL AND desafio_n3_hash IS NOT NULL)),
    CHECK (modo != 'atualizar' OR versao_seq_alvo > versao_seq_origem),
    CHECK (modo = 'atualizar' OR versao_seq_alvo < versao_seq_origem)
);
CREATE INDEX IF NOT EXISTS idx_atu_hist_iniciada ON atualizacao_historico(iniciada_em DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_atu_hist_unica_ativa
    ON atualizacao_historico(1)
    WHERE estado IN ('iniciada', 'baixada', 'verificada', 'drenando', 'aplicando', 'validando_saude');

CREATE TRIGGER IF NOT EXISTS trg_atualizacao_hist_bloqueia_quarentena
BEFORE INSERT ON atualizacao_historico
WHEN NEW.modo = 'atualizar'
 AND EXISTS (SELECT 1 FROM atualizacao_quarentena WHERE versao = NEW.versao_alvo AND ativa = 1)
BEGIN
    SELECT RAISE(ABORT, 'atualizacao.versao_em_quarentena');
END;

CREATE TRIGGER IF NOT EXISTS trg_atualizacao_hist_bloqueia_chave_revogada
BEFORE INSERT ON atualizacao_historico
WHEN EXISTS (SELECT 1 FROM atualizacao_chaves_revogadas WHERE key_id = NEW.minisign_key_id)
BEGIN
    SELECT RAISE(ABORT, 'atualizacao.chave_revogada');
END;

CREATE TRIGGER IF NOT EXISTS trg_atualizacao_hist_bloqueia_downgrade
BEFORE INSERT ON atualizacao_historico
WHEN NEW.modo = 'atualizar'
 AND EXISTS (
     SELECT 1 FROM atualizacao_estado
      WHERE id = 1
        AND (NEW.versao_seq_alvo <= versao_seq_atual OR NEW.versao_seq_alvo < maior_versao_seq_vista)
 )
BEGIN
    SELECT RAISE(ABORT, 'atualizacao.downgrade_recusado');
END;

CREATE TRIGGER IF NOT EXISTS trg_atualizacao_hist_so_admin
BEFORE INSERT ON atualizacao_historico
WHEN NEW.solicitante_pessoa IS NOT NULL
 AND NOT EXISTS (
     SELECT 1 FROM auth_contas
      WHERE pessoa = NEW.solicitante_pessoa
        AND papel = 'administrador'
        AND escopo_acesso = 'completo'
        AND estado = 'ativa'
 )
BEGIN
    SELECT RAISE(ABORT, 'atualizacao.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_atualizacao_hist_so_admin_upd
BEFORE UPDATE OF solicitante_pessoa ON atualizacao_historico
WHEN NEW.solicitante_pessoa IS NOT NULL
 AND NOT EXISTS (
     SELECT 1 FROM auth_contas
      WHERE pessoa = NEW.solicitante_pessoa
        AND papel = 'administrador'
        AND escopo_acesso = 'completo'
        AND estado = 'ativa'
 )
BEGIN
    SELECT RAISE(ABORT, 'atualizacao.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_atualizacao_hist_campos_imutaveis
BEFORE UPDATE OF modo, versao_origem, versao_seq_origem, versao_alvo, versao_seq_alvo,
                 manifesto_sha256, minisign_key_id, artefato_sha256,
                 solicitante_pessoa, desafio_n3_hash ON atualizacao_historico
WHEN NEW.modo != OLD.modo
  OR NEW.versao_origem != OLD.versao_origem
  OR NEW.versao_seq_origem != OLD.versao_seq_origem
  OR NEW.versao_alvo != OLD.versao_alvo
  OR NEW.versao_seq_alvo != OLD.versao_seq_alvo
  OR NEW.manifesto_sha256 != OLD.manifesto_sha256
  OR NEW.minisign_key_id != OLD.minisign_key_id
  OR NEW.artefato_sha256 != OLD.artefato_sha256
  OR COALESCE(NEW.solicitante_pessoa, '') != COALESCE(OLD.solicitante_pessoa, '')
  OR COALESCE(NEW.desafio_n3_hash, '') != COALESCE(OLD.desafio_n3_hash, '')
BEGIN
    SELECT RAISE(ABORT, 'atualizacao.historico_campos_imutaveis');
END;

CREATE TRIGGER IF NOT EXISTS trg_atualizacao_hist_terminal
BEFORE UPDATE OF estado, sondas_saude_ok, tempo_saude_ms, erro_sanitizado, concluida_em ON atualizacao_historico
WHEN OLD.estado IN ('concluida', 'revertida_auto', 'falhou')
BEGIN
    SELECT RAISE(ABORT, 'atualizacao.historico_terminal');
END;

-- 6. Estado de drenagem/continuidade de componentes por máquina e usuário (ADM-07)
CREATE TABLE IF NOT EXISTS atualizacao_componentes_estado (
    componente_chave    TEXT PRIMARY KEY CHECK (length(componente_chave) BETWEEN 3 AND 160),
    papel_binario       TEXT NOT NULL CHECK (papel_binario IN ('servico', 'motor', 'executor', 'janela', 'ajudante')),
    no_id               TEXT REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    usuario_so          TEXT NOT NULL DEFAULT '' CHECK (length(usuario_so) <= 64),
    versao_rodando      TEXT NOT NULL CHECK (length(versao_rodando) BETWEEN 5 AND 64),
    versao_seq_rodando  INTEGER NOT NULL CHECK (versao_seq_rodando >= 1),
    reinicio_pendente   INTEGER NOT NULL DEFAULT 0 CHECK (reinicio_pendente IN (0, 1)),
    turnos_ativos       INTEGER NOT NULL DEFAULT 0 CHECK (turnos_ativos >= 0),
    terminais_abertos   INTEGER NOT NULL DEFAULT 0 CHECK (terminais_abertos >= 0),
    scripts_ativos      INTEGER NOT NULL DEFAULT 0 CHECK (scripts_ativos >= 0),
    prazo_drenagem_em   INTEGER,
    atualizado_em       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_atu_comp_pendente ON atualizacao_componentes_estado(reinicio_pendente, prazo_drenagem_em);
CREATE INDEX IF NOT EXISTS idx_atu_comp_no       ON atualizacao_componentes_estado(no_id) WHERE no_id IS NOT NULL;

-- 7. Execuções das 6 receitas idempotentes de infraestrutura (ADM-12, EP11-04)
CREATE TABLE IF NOT EXISTS infra_receitas_execucoes (
    id                          TEXT PRIMARY KEY CHECK (length(id) BETWEEN 16 AND 64),
    receita_id                  TEXT NOT NULL CHECK (receita_id IN (
                                    'playwright_chrome_compartilhado',
                                    'proxy_warp_local',
                                    'borda_tls_tunel',
                                    'systemd_hardening',
                                    'ditado_local_modelo',
                                    'firewall_base'
                                )),
    modo                        TEXT NOT NULL CHECK (modo IN ('verificar', 'aplicar')),
    estado                      TEXT NOT NULL DEFAULT 'executando'
                                CHECK (estado IN ('executando', 'ja_conforme', 'aplicada', 'falhou', 'revertida')),
    parametros_sanitizados_json TEXT NOT NULL DEFAULT '{}',
    pos_verificacao_ok          INTEGER NOT NULL DEFAULT 0 CHECK (pos_verificacao_ok IN (0, 1)),
    ajudante_operacao_id        TEXT REFERENCES ajudante_operacoes(id_operacao) ON DELETE SET NULL,
    solicitante_pessoa          TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    desafio_n3_id               TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    desafio_n3_hash             TEXT CHECK (desafio_n3_hash IS NULL OR length(desafio_n3_hash) = 64),
    resumo_sanitizado           TEXT NOT NULL DEFAULT '' CHECK (length(CAST(resumo_sanitizado AS BLOB)) <= 400),
    duracao_ms                  INTEGER CHECK (duracao_ms IS NULL OR duracao_ms >= 0),
    iniciada_em                 INTEGER NOT NULL,
    concluida_em                INTEGER,
    CHECK (modo = 'verificar' OR desafio_n3_hash IS NOT NULL),
    CHECK (estado != 'aplicada' OR pos_verificacao_ok = 1)
);
CREATE INDEX IF NOT EXISTS idx_infra_rec_id_inicio ON infra_receitas_execucoes(receita_id, iniciada_em DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_infra_rec_unica_exec
    ON infra_receitas_execucoes(receita_id)
    WHERE estado = 'executando';

CREATE TRIGGER IF NOT EXISTS trg_infra_receitas_so_admin
BEFORE INSERT ON infra_receitas_execucoes
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.solicitante_pessoa
       AND papel = 'administrador'
       AND escopo_acesso = 'completo'
       AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'receita.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_infra_receitas_so_admin_upd
BEFORE UPDATE OF solicitante_pessoa ON infra_receitas_execucoes
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.solicitante_pessoa
       AND papel = 'administrador'
       AND escopo_acesso = 'completo'
       AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'receita.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_infra_receitas_campos_imutaveis
BEFORE UPDATE OF receita_id, modo, solicitante_pessoa, desafio_n3_hash, iniciada_em ON infra_receitas_execucoes
WHEN NEW.receita_id != OLD.receita_id
  OR NEW.modo != OLD.modo
  OR NEW.solicitante_pessoa != OLD.solicitante_pessoa
  OR COALESCE(NEW.desafio_n3_hash, '') != COALESCE(OLD.desafio_n3_hash, '')
  OR NEW.iniciada_em != OLD.iniciada_em
BEGIN
    SELECT RAISE(ABORT, 'receita.campos_imutaveis');
END;

CREATE TRIGGER IF NOT EXISTS trg_infra_receitas_terminal
BEFORE UPDATE OF estado, pos_verificacao_ok, resumo_sanitizado, duracao_ms, concluida_em ON infra_receitas_execucoes
WHEN OLD.estado IN ('ja_conforme', 'aplicada', 'falhou', 'revertida')
BEGIN
    SELECT RAISE(ABORT, 'receita.execucao_terminal');
END;

-- 8. Troca coordenada de endereço/domínios PSL-distintos com rollback <= 180 s (ADM-13)
CREATE TABLE IF NOT EXISTS endereco_trocas (
    id                      TEXT PRIMARY KEY CHECK (length(id) BETWEEN 16 AND 64),
    anterior_portal         TEXT NOT NULL CHECK (length(anterior_portal) BETWEEN 3 AND 253 AND anterior_portal = lower(anterior_portal)),
    anterior_apps           TEXT NOT NULL DEFAULT '' CHECK (anterior_apps = lower(anterior_apps)),
    anterior_publicados     TEXT NOT NULL DEFAULT '' CHECK (anterior_publicados = lower(anterior_publicados)),
    novo_portal             TEXT NOT NULL CHECK (length(novo_portal) BETWEEN 3 AND 253 AND novo_portal = lower(novo_portal)),
    novo_apps               TEXT NOT NULL DEFAULT '' CHECK (novo_apps = lower(novo_apps)),
    novo_publicados         TEXT NOT NULL DEFAULT '' CHECK (novo_publicados = lower(novo_publicados)),
    ensaio_tls_ok           INTEGER NOT NULL CHECK (ensaio_tls_ok IN (0, 1)),
    ensaio_psl_distinto_ok  INTEGER NOT NULL CHECK (ensaio_psl_distinto_ok IN (0, 1)),
    token_confirmacao_hash  TEXT NOT NULL UNIQUE CHECK (length(token_confirmacao_hash) = 64),
    estado                  TEXT NOT NULL DEFAULT 'aguardando_confirmacao'
                            CHECK (estado IN ('aguardando_confirmacao', 'confirmada', 'revertida_timeout', 'cancelada', 'falhou')),
    ajudante_operacao_id    TEXT REFERENCES ajudante_operacoes(id_operacao) ON DELETE SET NULL,
    solicitante_pessoa      TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    desafio_n3_id           TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    desafio_n3_hash         TEXT NOT NULL CHECK (length(desafio_n3_hash) = 64),
    iniciada_em             INTEGER NOT NULL,
    confirma_ate            INTEGER NOT NULL,
    concluida_em            INTEGER,
    erro_sanitizado         TEXT NOT NULL DEFAULT '' CHECK (length(CAST(erro_sanitizado AS BLOB)) <= 400),
    CHECK (ensaio_tls_ok = 1 AND ensaio_psl_distinto_ok = 1),
    CHECK (confirma_ate > iniciada_em AND confirma_ate <= iniciada_em + 180),
    CHECK (novo_apps = '' OR (
        novo_apps != novo_portal
        AND novo_apps NOT LIKE '%.' || novo_portal
        AND novo_portal NOT LIKE '%.' || novo_apps
    )),
    CHECK (novo_publicados = '' OR (
        novo_publicados != novo_portal
        AND novo_publicados NOT LIKE '%.' || novo_portal
        AND novo_portal NOT LIKE '%.' || novo_publicados
    )),
    CHECK (novo_apps = '' OR novo_publicados = '' OR (
        novo_apps != novo_publicados
        AND novo_apps NOT LIKE '%.' || novo_publicados
        AND novo_publicados NOT LIKE '%.' || novo_apps
    ))
);
CREATE INDEX IF NOT EXISTS idx_endereco_trocas_inicio ON endereco_trocas(iniciada_em DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_endereco_trocas_unica_ativa
    ON endereco_trocas(1)
    WHERE estado = 'aguardando_confirmacao';

CREATE TRIGGER IF NOT EXISTS trg_endereco_trocas_so_admin
BEFORE INSERT ON endereco_trocas
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.solicitante_pessoa
       AND papel = 'administrador'
       AND escopo_acesso = 'completo'
       AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'endereco.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_endereco_trocas_so_admin_upd
BEFORE UPDATE OF solicitante_pessoa ON endereco_trocas
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.solicitante_pessoa
       AND papel = 'administrador'
       AND escopo_acesso = 'completo'
       AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'endereco.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_endereco_trocas_sem_colisao_pub_ins
BEFORE INSERT ON endereco_trocas
WHEN EXISTS (
    SELECT 1 FROM publicados p
     WHERE p.dominio_proprio IS NOT NULL
       AND (
           p.dominio_proprio = NEW.novo_portal
           OR p.dominio_proprio LIKE '%.' || NEW.novo_portal
           OR NEW.novo_portal LIKE '%.' || p.dominio_proprio
           OR (NEW.novo_apps != '' AND (
               p.dominio_proprio = NEW.novo_apps
               OR p.dominio_proprio LIKE '%.' || NEW.novo_apps
               OR NEW.novo_apps LIKE '%.' || p.dominio_proprio
           ))
           OR (NEW.novo_publicados != '' AND (
               p.dominio_proprio = NEW.novo_publicados
               OR p.dominio_proprio LIKE '%.' || NEW.novo_publicados
               OR NEW.novo_publicados LIKE '%.' || p.dominio_proprio
           ))
       )
)
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_dominio_publicado');
END;

CREATE TRIGGER IF NOT EXISTS trg_endereco_trocas_sem_colisao_pub_upd
BEFORE UPDATE OF novo_portal, novo_apps, novo_publicados ON endereco_trocas
WHEN EXISTS (
    SELECT 1 FROM publicados p
     WHERE p.dominio_proprio IS NOT NULL
       AND (
           p.dominio_proprio = NEW.novo_portal
           OR p.dominio_proprio LIKE '%.' || NEW.novo_portal
           OR NEW.novo_portal LIKE '%.' || p.dominio_proprio
           OR (NEW.novo_apps != '' AND (
               p.dominio_proprio = NEW.novo_apps
               OR p.dominio_proprio LIKE '%.' || NEW.novo_apps
               OR NEW.novo_apps LIKE '%.' || p.dominio_proprio
           ))
           OR (NEW.novo_publicados != '' AND (
               p.dominio_proprio = NEW.novo_publicados
               OR p.dominio_proprio LIKE '%.' || NEW.novo_publicados
               OR NEW.novo_publicados LIKE '%.' || p.dominio_proprio
           ))
       )
)
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_dominio_publicado');
END;

CREATE TRIGGER IF NOT EXISTS trg_endereco_trocas_campos_imutaveis
BEFORE UPDATE OF anterior_portal, anterior_apps, anterior_publicados,
                 novo_portal, novo_apps, novo_publicados,
                 ensaio_tls_ok, ensaio_psl_distinto_ok, token_confirmacao_hash,
                 solicitante_pessoa, desafio_n3_hash, iniciada_em, confirma_ate ON endereco_trocas
WHEN NEW.anterior_portal != OLD.anterior_portal
  OR NEW.anterior_apps != OLD.anterior_apps
  OR NEW.anterior_publicados != OLD.anterior_publicados
  OR NEW.novo_portal != OLD.novo_portal
  OR NEW.novo_apps != OLD.novo_apps
  OR NEW.novo_publicados != OLD.novo_publicados
  OR NEW.ensaio_tls_ok != OLD.ensaio_tls_ok
  OR NEW.ensaio_psl_distinto_ok != OLD.ensaio_psl_distinto_ok
  OR NEW.token_confirmacao_hash != OLD.token_confirmacao_hash
  OR NEW.solicitante_pessoa != OLD.solicitante_pessoa
  OR NEW.desafio_n3_hash != OLD.desafio_n3_hash
  OR NEW.iniciada_em != OLD.iniciada_em
  OR NEW.confirma_ate != OLD.confirma_ate
BEGIN
    SELECT RAISE(ABORT, 'endereco.campos_imutaveis');
END;

CREATE TRIGGER IF NOT EXISTS trg_endereco_trocas_terminal
BEFORE UPDATE OF estado, concluida_em, erro_sanitizado ON endereco_trocas
WHEN OLD.estado IN ('confirmada', 'revertida_timeout', 'cancelada', 'falhou')
BEGIN
    SELECT RAISE(ABORT, 'endereco.troca_terminal');
END;

CREATE TRIGGER IF NOT EXISTS trg_publicados_sem_colisao_troca_ativa_ins
BEFORE INSERT ON publicados
WHEN NEW.dominio_proprio IS NOT NULL
 AND EXISTS (
     SELECT 1 FROM endereco_trocas t
      WHERE t.estado = 'aguardando_confirmacao'
        AND (
            NEW.dominio_proprio = t.novo_portal
            OR NEW.dominio_proprio LIKE '%.' || t.novo_portal
            OR t.novo_portal LIKE '%.' || NEW.dominio_proprio
            OR (t.novo_apps != '' AND (
                NEW.dominio_proprio = t.novo_apps
                OR NEW.dominio_proprio LIKE '%.' || t.novo_apps
                OR t.novo_apps LIKE '%.' || NEW.dominio_proprio
            ))
            OR (t.novo_publicados != '' AND (
                NEW.dominio_proprio = t.novo_publicados
                OR NEW.dominio_proprio LIKE '%.' || t.novo_publicados
                OR t.novo_publicados LIKE '%.' || NEW.dominio_proprio
            ))
        )
 )
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_dominio_publicado');
END;

CREATE TRIGGER IF NOT EXISTS trg_publicados_sem_colisao_troca_ativa_upd
BEFORE UPDATE OF dominio_proprio ON publicados
WHEN NEW.dominio_proprio IS NOT NULL
 AND EXISTS (
     SELECT 1 FROM endereco_trocas t
      WHERE t.estado = 'aguardando_confirmacao'
        AND (
            NEW.dominio_proprio = t.novo_portal
            OR NEW.dominio_proprio LIKE '%.' || t.novo_portal
            OR t.novo_portal LIKE '%.' || NEW.dominio_proprio
            OR (t.novo_apps != '' AND (
                NEW.dominio_proprio = t.novo_apps
                OR NEW.dominio_proprio LIKE '%.' || t.novo_apps
                OR t.novo_apps LIKE '%.' || NEW.dominio_proprio
            ))
            OR (t.novo_publicados != '' AND (
                NEW.dominio_proprio = t.novo_publicados
                OR NEW.dominio_proprio LIKE '%.' || t.novo_publicados
                OR t.novo_publicados LIKE '%.' || NEW.dominio_proprio
            ))
        )
 )
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_dominio_publicado');
END;

-- 9. CLIs oficiais pinadas de agentes (AGT-08, M-63, SemVer estrito + endurecimento B-1 em origem_url)
CREATE TABLE IF NOT EXISTS clis_instaladas (
    id                      TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 128),
    cli_id                  TEXT NOT NULL CHECK (cli_id IN (
                                'claude', 'claude-agent-acp', 'gemini', 'antigravity', 'opencode', 'codex', 'grok', 'node-lts'
                            )),
    no_id                   TEXT REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    alvo_plataforma         TEXT NOT NULL CHECK (alvo_plataforma IN (
                                'linux-x86_64', 'linux-aarch64', 'windows-x86_64', 'macos-aarch64'
                            )),
    versao_exata            TEXT NOT NULL
                            CHECK (
                                length(versao_exata) BETWEEN 3 AND 64
                                AND versao_exata GLOB '[0-9]*.*.*'
                                AND versao_exata NOT GLOB '*[^0-9A-Za-z._+-]*'
                                AND instr(versao_exata, '..') = 0
                                AND instr(versao_exata, '*') = 0
                                AND instr(versao_exata, '^') = 0
                                AND instr(versao_exata, '~') = 0
                                AND lower(versao_exata) != 'latest'
                            ),
    origem_url              TEXT NOT NULL CHECK (
                                substr(origem_url, 1, 8) = 'https://'
                                AND instr(substr(origem_url, 9), '/') > 1
                                AND instr(substr(origem_url, 9, instr(substr(origem_url, 9), '/') - 1), '@') = 0
                                AND instr(substr(origem_url, 9, instr(substr(origem_url, 9), '/') - 1), '?') = 0
                                AND instr(substr(origem_url, 9, instr(substr(origem_url, 9), '/') - 1), '#') = 0
                                AND instr(substr(origem_url, 9, instr(substr(origem_url, 9), '/') - 1), '\') = 0
                                AND instr(origem_url, char(0)) = 0
                                AND instr(origem_url, ' ') = 0
                                AND instr(origem_url, char(9)) = 0
                                AND instr(origem_url, char(10)) = 0
                                AND instr(origem_url, char(13)) = 0
                                AND origem_url NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
                            ),
    sha256_artefato         TEXT NOT NULL CHECK (length(sha256_artefato) = 64),
    sha256_binario_final    TEXT NOT NULL CHECK (length(sha256_binario_final) = 64),
    caminho_rel             TEXT NOT NULL
                            CHECK (
                                caminho_rel != ''
                                AND substr(caminho_rel, 1, 1) != '/'
                                AND instr(caminho_rel, '..') = 0
                                AND instr(caminho_rel, '\') = 0
                            ),
    autoupdate_desligado    INTEGER NOT NULL DEFAULT 1 CHECK (autoupdate_desligado = 1),
    somente_leitura_ok      INTEGER NOT NULL DEFAULT 1 CHECK (somente_leitura_ok IN (0, 1)),
    ativa                   INTEGER NOT NULL DEFAULT 0 CHECK (ativa IN (0, 1)),
    estado                  TEXT NOT NULL DEFAULT 'instalada'
                            CHECK (estado IN ('instalando', 'instalada', 'corrompida', 'removida')),
    instalada_por           TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    desafio_n3_id           TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    desafio_n3_hash         TEXT NOT NULL CHECK (length(desafio_n3_hash) = 64),
    instalada_em            INTEGER NOT NULL,
    verificada_em           INTEGER NOT NULL,
    CHECK (ativa = 0 OR (estado = 'instalada' AND somente_leitura_ok = 1))
);
CREATE INDEX IF NOT EXISTS idx_clis_inst_cli_no ON clis_instaladas(cli_id, no_id, estado);
CREATE UNIQUE INDEX IF NOT EXISTS idx_clis_unica_ativa
    ON clis_instaladas(cli_id, COALESCE(no_id, '__base__'))
    WHERE ativa = 1;

CREATE TRIGGER IF NOT EXISTS trg_clis_instaladas_so_admin
BEFORE INSERT ON clis_instaladas
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.instalada_por
       AND papel = 'administrador'
       AND escopo_acesso = 'completo'
       AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'cli.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_clis_instaladas_so_admin_upd
BEFORE UPDATE OF instalada_por ON clis_instaladas
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.instalada_por
       AND papel = 'administrador'
       AND escopo_acesso = 'completo'
       AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'cli.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_clis_instaladas_campos_imutaveis
BEFORE UPDATE OF cli_id, no_id, alvo_plataforma, versao_exata, origem_url,
                 sha256_artefato, sha256_binario_final, caminho_rel,
                 instalada_por, desafio_n3_hash, instalada_em ON clis_instaladas
WHEN NEW.cli_id != OLD.cli_id
  OR COALESCE(NEW.no_id, '') != COALESCE(OLD.no_id, '')
  OR NEW.alvo_plataforma != OLD.alvo_plataforma
  OR NEW.versao_exata != OLD.versao_exata
  OR NEW.origem_url != OLD.origem_url
  OR NEW.sha256_artefato != OLD.sha256_artefato
  OR NEW.sha256_binario_final != OLD.sha256_binario_final
  OR NEW.caminho_rel != OLD.caminho_rel
  OR NEW.instalada_por != OLD.instalada_por
  OR NEW.desafio_n3_hash != OLD.desafio_n3_hash
  OR NEW.instalada_em != OLD.instalada_em
BEGIN
    SELECT RAISE(ABORT, 'cli.campos_imutaveis');
END;

-- 10. Exportações efêmeras de diagnóstico local sem segredo (F20, TTL <= 1 h, <= 16 MiB)
CREATE TABLE IF NOT EXISTS diagnostico_exportacoes (
    id                          TEXT PRIMARY KEY CHECK (length(id) >= 32),
    criado_por                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    formato                     TEXT NOT NULL CHECK (formato IN ('tar.gz', 'zip')),
    estado                      TEXT NOT NULL DEFAULT 'gerando'
                                CHECK (estado IN ('gerando', 'pronto', 'bloqueado_vazamento', 'expirado', 'apagado', 'falhou')),
    caminho_rel                 TEXT NOT NULL
                                CHECK (
                                    caminho_rel != ''
                                    AND substr(caminho_rel, 1, 1) != '/'
                                    AND instr(caminho_rel, '..') = 0
                                    AND instr(caminho_rel, '\') = 0
                                ),
    tamanho_bytes               INTEGER NOT NULL DEFAULT 0 CHECK (tamanho_bytes BETWEEN 0 AND 16777216),
    sha256_arquivo              TEXT CHECK (sha256_arquivo IS NULL OR length(sha256_arquivo) = 64),
    total_redacoes              INTEGER NOT NULL DEFAULT 0 CHECK (total_redacoes >= 0),
    passagem2_zero_vazamentos   INTEGER NOT NULL DEFAULT 0 CHECK (passagem2_zero_vazamentos IN (0, 1)),
    criado_em                   INTEGER NOT NULL,
    expira_em                   INTEGER NOT NULL,
    baixado_em                  INTEGER,
    apagado_em                  INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 3600),
    CHECK (estado != 'pronto' OR (passagem2_zero_vazamentos = 1 AND sha256_arquivo IS NOT NULL AND tamanho_bytes > 0))
);
CREATE INDEX IF NOT EXISTS idx_diag_exp_criador ON diagnostico_exportacoes(criado_por, criado_em DESC);
CREATE INDEX IF NOT EXISTS idx_diag_exp_expira  ON diagnostico_exportacoes(expira_em) WHERE estado = 'pronto';

CREATE TRIGGER IF NOT EXISTS trg_diagnostico_so_admin
BEFORE INSERT ON diagnostico_exportacoes
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.criado_por
       AND papel = 'administrador'
       AND escopo_acesso = 'completo'
       AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'diagnostico.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_diagnostico_so_admin_upd
BEFORE UPDATE OF criado_por ON diagnostico_exportacoes
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.criado_por
       AND papel = 'administrador'
       AND escopo_acesso = 'completo'
       AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'diagnostico.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_diagnostico_transicao_estado
BEFORE UPDATE OF estado ON diagnostico_exportacoes
WHEN NEW.estado != OLD.estado
 AND (
     OLD.estado IN ('bloqueado_vazamento', 'expirado', 'apagado', 'falhou')
     OR (OLD.estado = 'pronto' AND NEW.estado NOT IN ('expirado', 'apagado'))
 )
BEGIN
    SELECT RAISE(ABORT, 'diagnostico.transicao_estado_invalida');
END;

CREATE TRIGGER IF NOT EXISTS trg_diagnostico_campos_imutaveis
BEFORE UPDATE OF criado_por, formato, caminho_rel, criado_em, expira_em,
                 tamanho_bytes, sha256_arquivo, total_redacoes, passagem2_zero_vazamentos ON diagnostico_exportacoes
WHEN NEW.criado_por != OLD.criado_por
  OR NEW.formato != OLD.formato
  OR NEW.caminho_rel != OLD.caminho_rel
  OR NEW.criado_em != OLD.criado_em
  OR NEW.expira_em != OLD.expira_em
  OR (
      OLD.estado != 'gerando'
      AND (
          NEW.tamanho_bytes != OLD.tamanho_bytes
          OR COALESCE(NEW.sha256_arquivo, '') != COALESCE(OLD.sha256_arquivo, '')
          OR NEW.total_redacoes != OLD.total_redacoes
          OR NEW.passagem2_zero_vazamentos != OLD.passagem2_zero_vazamentos
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'diagnostico.campos_imutaveis');
END;
