-- =============================================================================
-- Migração 050 (N2d C1 + C2): contas de agentes, login conduzido, cofres/chaves
-- pré-requisito (CADERNO-5 §8.1), cotas/esperas/avisos (CADERNO-6 v1.5 §6.1.B),
-- esquema de contas de agentes (CADERNO-10 v1.6 §7.1.B) e bloco pós-órfãs
-- EP10-13 + EP12-05 (CADERNO-6 v1.5 §6.1.C).
--
-- Idempotente (2x), compatível com 046..049, ZERO redb, ZERO INSERT OR REPLACE.
-- Executar sempre com: PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;
-- =============================================================================

-- -----------------------------------------------------------------------------
-- Parte 1: Pré-requisitos canônicos do CADERNO-5 §8.1 (cofres_externos,
-- cofres_acessos, chaves_cofre) necessários à FK agentes_contas.chave_cofre_id.
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS cofres_externos (
    id                      TEXT PRIMARY KEY,
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 64),
    provedor                TEXT NOT NULL CHECK (provedor IN ('local_hkdf', 'proton_pass', 'onepassword')),
    escopo                  TEXT NOT NULL CHECK (escopo IN ('pessoal', 'restrito', 'time')),
    dono_pessoa             TEXT,
    prioridade              INTEGER NOT NULL DEFAULT 100,
    credencial_enc          TEXT,
    estado                  TEXT NOT NULL DEFAULT 'nao_testado'
                            CHECK (estado IN ('ativo', 'erro', 'nao_testado')),
    cofres_visiveis_json    TEXT NOT NULL DEFAULT '[]',
    ultimo_teste_em         INTEGER,
    ultimo_erro_sanitizado  TEXT,
    criado_por              TEXT NOT NULL,
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    etag                    TEXT NOT NULL,
    CHECK ((escopo = 'pessoal' AND dono_pessoa IS NOT NULL) OR (escopo IN ('restrito', 'time') AND dono_pessoa IS NULL)),
    CHECK (provedor = 'local_hkdf' OR credencial_enc IS NOT NULL)
);

CREATE TRIGGER IF NOT EXISTS trg_cofres_limite_restritos
BEFORE INSERT ON cofres_externos
WHEN NEW.escopo = 'restrito'
 AND (SELECT COUNT(*) FROM cofres_externos WHERE escopo = 'restrito') >= 20
BEGIN
    SELECT RAISE(ABORT, 'cofre.limite_restritos');
END;

CREATE INDEX IF NOT EXISTS idx_cofres_escopo_prio ON cofres_externos(escopo, prioridade);
CREATE INDEX IF NOT EXISTS idx_cofres_dono        ON cofres_externos(dono_pessoa) WHERE dono_pessoa IS NOT NULL;

CREATE TABLE IF NOT EXISTS cofres_acessos (
    cofre_id            TEXT NOT NULL REFERENCES cofres_externos(id) ON DELETE CASCADE,
    pessoa              TEXT NOT NULL,
    adicionado_por      TEXT NOT NULL,
    adicionado_em       INTEGER NOT NULL,
    PRIMARY KEY (cofre_id, pessoa)
);
CREATE INDEX IF NOT EXISTS idx_cofres_acessos_pessoa ON cofres_acessos(pessoa);

CREATE TABLE IF NOT EXISTS chaves_cofre (
    id                  TEXT PRIMARY KEY,
    nome                TEXT NOT NULL,
    escopo              TEXT NOT NULL CHECK (escopo IN ('pessoal', 'restrito', 'time', 'app')),
    dono_ou_app_id      TEXT NOT NULL,
    cofre_id            TEXT NOT NULL REFERENCES cofres_externos(id) ON DELETE RESTRICT,
    tipo_valor          TEXT NOT NULL CHECK (tipo_valor IN ('secreto_local', 'referencia_externa')),
    valor_enc           TEXT NOT NULL,
    sufixo_mascarado    TEXT NOT NULL,
    servico             TEXT NOT NULL DEFAULT '',
    finalidade          TEXT NOT NULL DEFAULT '',
    expira_em           INTEGER,
    criado_por          TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    rotacionado_em      INTEGER NOT NULL,
    etag                TEXT NOT NULL,
    UNIQUE (nome, escopo, dono_ou_app_id),
    CHECK (escopo != 'time'     OR dono_ou_app_id = '_'),
    CHECK (escopo != 'restrito' OR dono_ou_app_id = cofre_id),
    CHECK (escopo NOT IN ('pessoal', 'app') OR dono_ou_app_id NOT IN ('', '_'))
);
CREATE INDEX IF NOT EXISTS idx_chaves_escopo_dono ON chaves_cofre(escopo, dono_ou_app_id);
CREATE INDEX IF NOT EXISTS idx_chaves_cofre_id    ON chaves_cofre(cofre_id);

CREATE TRIGGER IF NOT EXISTS trg_chaves_coerencia_ins
BEFORE INSERT ON chaves_cofre
WHEN NOT EXISTS (
    SELECT 1 FROM cofres_externos c
     WHERE c.id = NEW.cofre_id
       AND ((NEW.escopo = 'pessoal'  AND c.escopo = 'pessoal'  AND c.dono_pessoa = NEW.dono_ou_app_id)
         OR (NEW.escopo = 'restrito' AND c.escopo = 'restrito')
         OR (NEW.escopo = 'time'     AND c.escopo = 'time')
         OR (NEW.escopo = 'app'      AND c.escopo = 'time' AND c.provedor = 'local_hkdf'))
       AND ((NEW.tipo_valor = 'secreto_local'      AND c.provedor = 'local_hkdf')
         OR (NEW.tipo_valor = 'referencia_externa' AND c.provedor != 'local_hkdf'))
)
BEGIN
    SELECT RAISE(ABORT, 'chave.cofre_incompativel');
END;

CREATE TRIGGER IF NOT EXISTS trg_chaves_coerencia_upd
BEFORE UPDATE OF escopo, dono_ou_app_id, cofre_id, tipo_valor ON chaves_cofre
WHEN NOT EXISTS (
    SELECT 1 FROM cofres_externos c
     WHERE c.id = NEW.cofre_id
       AND ((NEW.escopo = 'pessoal'  AND c.escopo = 'pessoal'  AND c.dono_pessoa = NEW.dono_ou_app_id)
         OR (NEW.escopo = 'restrito' AND c.escopo = 'restrito')
         OR (NEW.escopo = 'time'     AND c.escopo = 'time')
         OR (NEW.escopo = 'app'      AND c.escopo = 'time' AND c.provedor = 'local_hkdf'))
       AND ((NEW.tipo_valor = 'secreto_local'      AND c.provedor = 'local_hkdf')
         OR (NEW.tipo_valor = 'referencia_externa' AND c.provedor != 'local_hkdf'))
)
BEGIN
    SELECT RAISE(ABORT, 'chave.cofre_incompativel');
END;

-- -----------------------------------------------------------------------------
-- Parte 2: Blocos canônicos do CADERNO-6 v1.5 §6.1.B necessários a cotas,
-- esperas de limite, avisos e guarda trg_auth_contas_rebaixamento_so_apps_agenda.
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS agenda_itens (
    id                      TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    tipo                    TEXT NOT NULL CHECK (tipo IN (
                                'rotina_agente',
                                'agendado',
                                'script',
                                'app_timer',
                                'gatilho_webhook'
                            )),
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    area_id                 TEXT REFERENCES areas(id) ON DELETE CASCADE,
    slug                    TEXT NOT NULL
                            CHECK (length(slug) BETWEEN 1 AND 64 AND slug = lower(slug) AND instr(slug, '/') = 0 AND instr(slug, '..') = 0),
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    descricao               TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 500),
    rotina_so_id            INTEGER REFERENCES rotinas_so(id) ON DELETE CASCADE,
    agendado_id             INTEGER REFERENCES agendados(id) ON DELETE CASCADE,
    app_slug                TEXT CHECK (app_slug IS NULL OR (length(app_slug) BETWEEN 1 AND 32 AND app_slug = lower(app_slug))),
    no_id                   TEXT REFERENCES nos_usuarios_so(no_id) ON DELETE SET NULL,
    dono_motor              TEXT NOT NULL DEFAULT 'novo'
                            CHECK (dono_motor IN ('novo', 'antigo', 'pausado')),
    ligada                  INTEGER NOT NULL DEFAULT 1 CHECK (ligada IN (0, 1)),
    suspensa_por            TEXT NOT NULL DEFAULT ''
                            CHECK (suspensa_por IN (
                                '', 'conta_suspensa', 'conta_so_apps', 'manual',
                                'erro_aprovacao', 'area_arquivada', 'sem_acesso_area'
                            )),
    cron_expr               TEXT NOT NULL DEFAULT '',
    fuso                    TEXT NOT NULL DEFAULT 'UTC' CHECK (length(fuso) BETWEEN 1 AND 64),
    politica_misfire        TEXT NOT NULL DEFAULT 'pular'
                            CHECK (politica_misfire IN ('pular', 'executar_uma_vez', 'falhar_e_avisar')),
    tolerancia_misfire_s    INTEGER NOT NULL DEFAULT 300 CHECK (tolerancia_misfire_s BETWEEN 30 AND 86400),
    concorrencia            TEXT NOT NULL DEFAULT 'pular_se_rodando'
                            CHECK (concorrencia IN ('pular_se_rodando', 'enfileirar_um', 'cancelar_anterior')),
    teto_min                INTEGER NOT NULL DEFAULT 30 CHECK (teto_min BETWEEN 1 AND 240),
    politica_aviso          TEXT NOT NULL DEFAULT 'quando_precisar'
                            CHECK (politica_aviso IN ('quando_precisar', 'sempre', 'so_erro')),
    autoridade              TEXT NOT NULL DEFAULT 'rotina'
                            CHECK (autoridade IN ('rotina', 'app')),
    arquivo_md_rel          TEXT CHECK (
                                arquivo_md_rel IS NULL OR (
                                    arquivo_md_rel != ''
                                    AND substr(arquivo_md_rel, 1, 1) != '/'
                                    AND instr(arquivo_md_rel, '..') = 0
                                    AND instr(arquivo_md_rel, '\') = 0
                                )
                            ),
    arquivo_md_sha256       TEXT CHECK (arquivo_md_sha256 IS NULL OR length(arquivo_md_sha256) = 64),
    proxima_em              INTEGER,
    falhas_seguidas         INTEGER NOT NULL DEFAULT 0 CHECK (falhas_seguidas >= 0),
    etag                    TEXT NOT NULL DEFAULT '',
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    UNIQUE (pessoa, tipo, slug),
    CHECK (tipo != 'app_timer' OR (app_slug IS NOT NULL AND teto_min <= 60)),
    CHECK (tipo != 'gatilho_webhook' OR autoridade = 'app'),
    CHECK (arquivo_md_rel IS NULL OR tipo = 'rotina_agente')
);
CREATE INDEX IF NOT EXISTS idx_agenda_itens_proxima  ON agenda_itens(dono_motor, ligada, suspensa_por, proxima_em);
CREATE INDEX IF NOT EXISTS idx_agenda_itens_pessoa   ON agenda_itens(pessoa, tipo, ligada);
CREATE INDEX IF NOT EXISTS idx_agenda_itens_app      ON agenda_itens(app_slug, ligada) WHERE app_slug IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_agenda_itens_area     ON agenda_itens(area_id) WHERE area_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_agenda_itens_no       ON agenda_itens(no_id) WHERE no_id IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_agenda_itens_bloqueia_so_apps_ins
BEFORE INSERT ON agenda_itens
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_agenda_itens_bloqueia_so_apps_upd
BEFORE UPDATE OF pessoa ON agenda_itens
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_agenda_itens_no_isolamento_a7_ins
BEFORE INSERT ON agenda_itens
WHEN NEW.no_id IS NOT NULL
 AND NOT EXISTS (
     SELECT 1
       FROM nos_usuarios_so n
       JOIN auth_contas c ON c.pessoa = NEW.pessoa
      WHERE n.no_id = NEW.no_id
        AND n.revogado_em IS NULL
        AND c.estado = 'ativa'
        AND c.escopo_acesso = 'completo'
        AND (
            NEW.pessoa = n.dono_pessoa
            OR (
                EXISTS (SELECT 1 FROM nos_autorizados_so a WHERE a.no_id = n.no_id AND a.pessoa = NEW.pessoa)
                AND c.usuario_so IS NOT NULL
                AND c.usuario_so = n.usuario_so_fixado
            )
        )
 )
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_agenda_itens_no_isolamento_a7_upd
BEFORE UPDATE OF pessoa, no_id ON agenda_itens
WHEN NEW.no_id IS NOT NULL
 AND NOT EXISTS (
     SELECT 1
       FROM nos_usuarios_so n
       JOIN auth_contas c ON c.pessoa = NEW.pessoa
      WHERE n.no_id = NEW.no_id
        AND n.revogado_em IS NULL
        AND c.estado = 'ativa'
        AND c.escopo_acesso = 'completo'
        AND (
            NEW.pessoa = n.dono_pessoa
            OR (
                EXISTS (SELECT 1 FROM nos_autorizados_so a WHERE a.no_id = n.no_id AND a.pessoa = NEW.pessoa)
                AND c.usuario_so IS NOT NULL
                AND c.usuario_so = n.usuario_so_fixado
            )
        )
 )
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_agenda_app_timers_limite
BEFORE INSERT ON agenda_itens
WHEN NEW.tipo = 'app_timer'
 AND NEW.ligada = 1
 AND NOT EXISTS (
     SELECT 1 FROM agenda_itens
      WHERE id = NEW.id
         OR (pessoa = NEW.pessoa AND tipo = NEW.tipo AND slug = NEW.slug)
 )
 AND (SELECT COUNT(*) FROM agenda_itens WHERE tipo = 'app_timer' AND app_slug = NEW.app_slug AND ligada = 1) >= 10
BEGIN
    SELECT RAISE(ABORT, 'app_timer.limite_por_app');
END;

CREATE TRIGGER IF NOT EXISTS trg_agenda_app_timers_limite_upd
BEFORE UPDATE OF tipo, app_slug, ligada ON agenda_itens
WHEN NEW.tipo = 'app_timer'
 AND NEW.ligada = 1
 AND (
     OLD.tipo != 'app_timer'
     OR COALESCE(OLD.app_slug, '') != COALESCE(NEW.app_slug, '')
     OR OLD.ligada != 1
 )
 AND (SELECT COUNT(*) FROM agenda_itens WHERE tipo = 'app_timer' AND app_slug = NEW.app_slug AND ligada = 1 AND id != OLD.id) >= 10
BEGIN
    SELECT RAISE(ABORT, 'app_timer.limite_por_app');
END;

CREATE TABLE IF NOT EXISTS agenda_leases (
    item_id                     TEXT PRIMARY KEY REFERENCES agenda_itens(id) ON DELETE CASCADE,
    fencing_token               INTEGER NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
    estado                      TEXT NOT NULL DEFAULT 'livre' CHECK (estado IN ('livre', 'ativo')),
    detentor_id                 TEXT NOT NULL DEFAULT '',
    execucao_id                 TEXT,
    adquirido_em                INTEGER,
    heartbeat_em                INTEGER,
    lease_expira_em             INTEGER,
    disparo_enfileirado_em      INTEGER,
    disparo_enfileirado_chave   TEXT CHECK (
                                    disparo_enfileirado_chave IS NULL
                                    OR length(disparo_enfileirado_chave) BETWEEN 4 AND 160
                                ),
    CHECK (
        (estado = 'livre' AND detentor_id = '' AND execucao_id IS NULL) OR
        (estado = 'ativo' AND detentor_id != '' AND execucao_id IS NOT NULL AND adquirido_em IS NOT NULL AND lease_expira_em > adquirido_em)
    ),
    CHECK ((disparo_enfileirado_em IS NULL) = (disparo_enfileirado_chave IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_agenda_leases_expira     ON agenda_leases(estado, lease_expira_em);
CREATE INDEX IF NOT EXISTS idx_agenda_leases_enfileirado ON agenda_leases(disparo_enfileirado_em)
    WHERE disparo_enfileirado_em IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_agenda_leases_fencing_monotonico
BEFORE UPDATE OF fencing_token, estado, detentor_id, execucao_id, lease_expira_em ON agenda_leases
WHEN NEW.fencing_token < OLD.fencing_token
  OR (
      NEW.estado = 'ativo'
      AND (
          OLD.estado != 'ativo'
          OR COALESCE(NEW.execucao_id, '') != COALESCE(OLD.execucao_id, '')
          OR NEW.detentor_id != OLD.detentor_id
      )
      AND NEW.fencing_token <= OLD.fencing_token
  )
  OR (
      OLD.estado = 'ativo'
      AND NEW.estado = 'ativo'
      AND NEW.detentor_id = OLD.detentor_id
      AND COALESCE(NEW.execucao_id, '') = COALESCE(OLD.execucao_id, '')
      AND COALESCE(NEW.lease_expira_em, 0) < COALESCE(OLD.lease_expira_em, 0)
      AND NEW.fencing_token <= OLD.fencing_token
  )
BEGIN
    SELECT RAISE(ABORT, 'agenda.fencing_regressivo');
END;

CREATE TRIGGER IF NOT EXISTS trg_agenda_leases_bloqueia_del_ativo
BEFORE DELETE ON agenda_leases
WHEN EXISTS (SELECT 1 FROM agenda_itens WHERE id = OLD.item_id)
BEGIN
    SELECT RAISE(ABORT, 'agenda.lease_delete_proibido');
END;

CREATE TABLE IF NOT EXISTS avisos_central (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    ref_push            TEXT NOT NULL UNIQUE CHECK (length(ref_push) >= 32),
    destinatario        TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    area_id             TEXT REFERENCES areas(id) ON DELETE SET NULL,
    origem_tipo         TEXT NOT NULL CHECK (origem_tipo IN (
                            'rotina', 'script', 'sistema', 'seguranca', 'app', 'pessoa', 'limite', 'espera_no'
                        )),
    origem_id           TEXT NOT NULL DEFAULT '',
    categoria_push      TEXT NOT NULL DEFAULT 'aviso' CHECK (categoria_push IN ('duvida', 'permissao', 'aviso', 'entrega')),
    gravidade           TEXT NOT NULL DEFAULT 'info' CHECK (gravidade IN ('info', 'atencao', 'critico')),
    chave_dedupe        TEXT NOT NULL DEFAULT '' CHECK (length(chave_dedupe) <= 128),
    titulo              TEXT NOT NULL CHECK (length(titulo) BETWEEN 1 AND 140),
    detalhe             TEXT NOT NULL DEFAULT '' CHECK (length(detalhe) <= 300),
    rota_destino        TEXT NOT NULL DEFAULT ''
                        CHECK (
                            rota_destino = '' OR (
                                substr(rota_destino, 1, 1) = '/'
                                AND substr(rota_destino, 1, 2) != '//'
                                AND instr(rota_destino, '\') = 0
                            )
                        ),
    sinais_texto_json   TEXT NOT NULL DEFAULT '[]',
    ocorrencias         INTEGER NOT NULL DEFAULT 1 CHECK (ocorrencias >= 1),
    lido_em             INTEGER,
    ultimo_push_em      INTEGER,
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_avisos_dest_lido   ON avisos_central(destinatario, lido_em, atualizado_em DESC);
CREATE INDEX IF NOT EXISTS idx_avisos_dedupe      ON avisos_central(destinatario, origem_tipo, origem_id, chave_dedupe, lido_em)
    WHERE chave_dedupe != '';

CREATE TABLE IF NOT EXISTS avisos_contadores (
    pessoa              TEXT PRIMARY KEY REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    nao_lidos_total     INTEGER NOT NULL DEFAULT 0 CHECK (nao_lidos_total >= 0),
    nao_lidos_rotinas   INTEGER NOT NULL DEFAULT 0 CHECK (nao_lidos_rotinas >= 0),
    nao_lidos_criticos  INTEGER NOT NULL DEFAULT 0 CHECK (nao_lidos_criticos >= 0),
    atualizado_em       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS agentes_cotas_estado (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    escopo_conta            TEXT NOT NULL DEFAULT 'pessoal' CHECK (escopo_conta IN ('pessoal', 'time')),
    dono_pessoa             TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    provedor                TEXT NOT NULL CHECK (length(provedor) BETWEEN 1 AND 48 AND provedor = lower(provedor)),
    conta_id                TEXT NOT NULL CHECK (length(conta_id) BETWEEN 1 AND 64),
    grupo_cota              TEXT NOT NULL DEFAULT 'padrao'
                            CHECK (length(grupo_cota) BETWEEN 1 AND 48 AND grupo_cota = lower(grupo_cota)),
    apelido_conta           TEXT NOT NULL DEFAULT '' CHECK (length(apelido_conta) <= 60),
    estado_conta            TEXT NOT NULL DEFAULT 'ativa'
                            CHECK (estado_conta IN ('ativa', 'login_vencido', 'verificacao_pendente', 'pausada', 'indisponivel')),
    estado_grupo            TEXT NOT NULL DEFAULT 'livre'
                            CHECK (estado_grupo IN ('livre', 'aviso_80', 'limitado_5h', 'limitado_semanal', 'credito_aparte')),
    uso_5h_pct              REAL NOT NULL DEFAULT 0.0 CHECK (uso_5h_pct >= 0.0 AND uso_5h_pct <= 100.0),
    volta_5h_em             INTEGER,
    uso_semanal_pct         REAL NOT NULL DEFAULT 0.0 CHECK (uso_semanal_pct >= 0.0 AND uso_semanal_pct <= 100.0),
    volta_semanal_em        INTEGER,
    volta_efetiva_em        INTEGER,
    ultimo_erro_codigo      TEXT NOT NULL DEFAULT '',
    verificacao_reteste_em  INTEGER,
    medido_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    fonte_ultima_marca      TEXT NOT NULL DEFAULT 'erro_turno'
                            CHECK (fonte_ultima_marca IN ('erro_turno', 'leitura_uso')),
    marca_erro_em           INTEGER,
    medido_5h_em            INTEGER,
    medido_semanal_em       INTEGER,
    CHECK ((escopo_conta = 'pessoal') = (dono_pessoa IS NOT NULL)),
    CHECK (estado_grupo NOT IN ('limitado_5h', 'limitado_semanal') OR volta_efetiva_em IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_ag_cotas_pessoal
    ON agentes_cotas_estado(dono_pessoa, provedor, conta_id, grupo_cota)
    WHERE escopo_conta = 'pessoal';
CREATE UNIQUE INDEX IF NOT EXISTS uq_ag_cotas_time
    ON agentes_cotas_estado(provedor, conta_id, grupo_cota)
    WHERE escopo_conta = 'time';
CREATE INDEX IF NOT EXISTS idx_ag_cotas_prov_grupo
    ON agentes_cotas_estado(escopo_conta, dono_pessoa, provedor, grupo_cota, estado_grupo);
CREATE INDEX IF NOT EXISTS idx_ag_cotas_volta
    ON agentes_cotas_estado(volta_efetiva_em) WHERE volta_efetiva_em IS NOT NULL;

CREATE TABLE IF NOT EXISTS agenda_esperas_limite (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    sessao_id           TEXT,
    item_id             TEXT REFERENCES agenda_itens(id) ON DELETE CASCADE,
    provedor            TEXT NOT NULL CHECK (length(provedor) BETWEEN 1 AND 48 AND provedor = lower(provedor)),
    conta_id            TEXT NOT NULL CHECK (length(conta_id) BETWEEN 1 AND 64),
    grupo_cota          TEXT NOT NULL DEFAULT 'padrao'
                        CHECK (length(grupo_cota) BETWEEN 1 AND 48 AND grupo_cota = lower(grupo_cota)),
    motivo_limite       TEXT NOT NULL CHECK (motivo_limite IN (
                            'limitado_5h', 'limitado_semanal', 'todos_grupos_limitados', 'limitado_modelo'
                        )),
    modelo              TEXT CHECK (modelo IS NULL OR length(modelo) BETWEEN 1 AND 128),
    volta_em            INTEGER NOT NULL,
    retomar_em          INTEGER NOT NULL,
    tentativas          INTEGER NOT NULL DEFAULT 0,
    max_tentativas      INTEGER NOT NULL DEFAULT 5 CHECK (max_tentativas BETWEEN 1 AND 5),
    fencing_token       INTEGER NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
    estado              TEXT NOT NULL DEFAULT 'aguardando'
                        CHECK (estado IN ('aguardando', 'retomando', 'concluida', 'cancelada_manual', 'esgotada', 'suspensa_conta')),
    ultimo_disparo_em   INTEGER,
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    cancelado_em        INTEGER,
    CHECK (sessao_id IS NOT NULL OR item_id IS NOT NULL),
    CHECK (motivo_limite != 'limitado_modelo' OR modelo IS NOT NULL),
    CHECK (retomar_em >= volta_em + 120),
    CHECK (tentativas BETWEEN 0 AND max_tentativas),
    CHECK (estado != 'retomando' OR fencing_token >= 1),
    CHECK (estado != 'cancelada_manual' OR cancelado_em IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_esp_lim_retomar ON agenda_esperas_limite(estado, retomar_em);
CREATE INDEX IF NOT EXISTS idx_esp_lim_sessao  ON agenda_esperas_limite(sessao_id, estado) WHERE sessao_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_esp_lim_pessoa  ON agenda_esperas_limite(pessoa, estado);
CREATE UNIQUE INDEX IF NOT EXISTS uq_esp_lim_sessao_ativa
    ON agenda_esperas_limite(sessao_id)
    WHERE sessao_id IS NOT NULL AND estado IN ('aguardando', 'retomando');
CREATE UNIQUE INDEX IF NOT EXISTS uq_esp_lim_item_ativo
    ON agenda_esperas_limite(item_id)
    WHERE item_id IS NOT NULL AND estado IN ('aguardando', 'retomando');

CREATE TRIGGER IF NOT EXISTS trg_esperas_limite_teto_5
BEFORE UPDATE OF tentativas, estado, fencing_token ON agenda_esperas_limite
WHEN NEW.tentativas < OLD.tentativas
  OR NEW.fencing_token < OLD.fencing_token
  OR (OLD.estado IN ('esgotada', 'cancelada_manual', 'concluida') AND NEW.estado != OLD.estado)
BEGIN
    SELECT RAISE(ABORT, 'espera_limite.transicao_invalida');
END;

CREATE TRIGGER IF NOT EXISTS trg_esperas_limite_bloqueia_del
BEFORE DELETE ON agenda_esperas_limite
WHEN (OLD.estado IN ('esgotada', 'cancelada_manual', 'concluida') OR OLD.fencing_token > 0 OR OLD.tentativas > 0)
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.pessoa)
 AND (OLD.item_id IS NULL OR EXISTS (SELECT 1 FROM agenda_itens WHERE id = OLD.item_id))
BEGIN
    SELECT RAISE(ABORT, 'espera_limite.delete_proibido');
END;

CREATE TABLE IF NOT EXISTS agenda_esperas_no (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    no_id               TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    usuario_so_esperado TEXT NOT NULL CHECK (length(usuario_so_esperado) BETWEEN 1 AND 64),
    sessao_id           TEXT,
    item_id             TEXT REFERENCES agenda_itens(id) ON DELETE CASCADE,
    motivo              TEXT NOT NULL CHECK (length(motivo) BETWEEN 1 AND 500),
    fencing_token       INTEGER NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
    estado              TEXT NOT NULL DEFAULT 'aguardando'
                        CHECK (estado IN ('aguardando', 'acordada', 'expirada', 'cancelada_manual', 'seguiu_sem_no', 'suspensa_conta')),
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    acordada_em         INTEGER,
    resolvida_em        INTEGER,
    CHECK (sessao_id IS NOT NULL OR item_id IS NOT NULL),
    CHECK (expira_em >= criado_em + 43200 AND expira_em <= criado_em + 259200),
    CHECK (estado != 'acordada' OR acordada_em IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_esp_no_aguardando ON agenda_esperas_no(no_id, estado, expira_em);
CREATE INDEX IF NOT EXISTS idx_esp_no_pessoa     ON agenda_esperas_no(pessoa, estado);

CREATE TRIGGER IF NOT EXISTS trg_esperas_no_isolamento_a7_ins
BEFORE INSERT ON agenda_esperas_no
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND n.usuario_so_fixado = NEW.usuario_so_esperado
       AND c.estado = 'ativa'
       AND c.escopo_acesso = 'completo'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               EXISTS (SELECT 1 FROM nos_autorizados_so a WHERE a.no_id = n.no_id AND a.pessoa = NEW.pessoa)
               AND c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_esperas_no_isolamento_a7_upd
BEFORE UPDATE OF pessoa, no_id, usuario_so_esperado, fencing_token, estado ON agenda_esperas_no
WHEN NEW.fencing_token < OLD.fencing_token
  OR (OLD.estado IN ('acordada', 'expirada', 'cancelada_manual', 'seguiu_sem_no') AND NEW.estado != OLD.estado)
  OR (
      NEW.estado IN ('aguardando', 'acordada')
      AND NOT EXISTS (
          SELECT 1
            FROM nos_usuarios_so n
            JOIN auth_contas c ON c.pessoa = NEW.pessoa
           WHERE n.no_id = NEW.no_id
             AND n.revogado_em IS NULL
             AND n.usuario_so_fixado = NEW.usuario_so_esperado
             AND c.estado = 'ativa'
             AND c.escopo_acesso = 'completo'
             AND (
                 NEW.pessoa = n.dono_pessoa
                 OR (
                     EXISTS (SELECT 1 FROM nos_autorizados_so a WHERE a.no_id = n.no_id AND a.pessoa = NEW.pessoa)
                     AND c.usuario_so IS NOT NULL
                     AND c.usuario_so = n.usuario_so_fixado
                 )
             )
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_esperas_no_bloqueia_del
BEFORE DELETE ON agenda_esperas_no
WHEN (OLD.estado IN ('acordada', 'expirada', 'cancelada_manual', 'seguiu_sem_no') OR OLD.fencing_token > 0)
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.pessoa)
 AND EXISTS (SELECT 1 FROM nos_usuarios_so WHERE no_id = OLD.no_id)
 AND (OLD.item_id IS NULL OR EXISTS (SELECT 1 FROM agenda_itens WHERE id = OLD.item_id))
BEGIN
    SELECT RAISE(ABORT, 'espera_no.delete_proibido');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_rebaixamento_so_apps_agenda
BEFORE UPDATE OF escopo_acesso ON auth_contas
WHEN NEW.escopo_acesso = 'so_apps'
 AND (
     EXISTS (SELECT 1 FROM agenda_itens WHERE pessoa = NEW.pessoa AND ligada = 1 AND suspensa_por = '')
     OR EXISTS (
         SELECT 1
           FROM agenda_leases l
           JOIN agenda_itens i ON i.id = l.item_id
          WHERE i.pessoa = NEW.pessoa
            AND l.estado = 'ativo'
     )
     OR EXISTS (SELECT 1 FROM agenda_esperas_limite WHERE pessoa = NEW.pessoa AND estado IN ('aguardando', 'retomando'))
     OR EXISTS (SELECT 1 FROM agenda_esperas_no WHERE pessoa = NEW.pessoa AND estado = 'aguardando')
 )
BEGIN
    SELECT RAISE(ABORT, 'conta.so_apps_agenda_ativa');
END;

-- -----------------------------------------------------------------------------
-- Parte 3: CADERNO-10 v1.6 §7.1.B — Contas de agentes, perfis, login conduzido,
-- acessos, regras, padrão, conversas, fila de contingência e consumo diário
-- (13 tabelas, 3 visões, 14 índices, 67 gatilhos, semente ct_sem_conta_opencode).
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS agentes_contas (
    conta_id                TEXT PRIMARY KEY
                            CHECK (length(conta_id) BETWEEN 8 AND 64 AND conta_id NOT GLOB '*[^A-Za-z0-9._:-]*'),
    escopo_conta            TEXT NOT NULL CHECK (escopo_conta IN ('pessoal', 'time')),
    dono_pessoa             TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    provedor                TEXT NOT NULL
                            CHECK (provedor IN ('claude', 'codex', 'grok', 'opencode', 'antigravity', 'gemini')),
    tipo                    TEXT NOT NULL
                            CHECK (tipo IN ('login_assinatura', 'token_longo', 'chave_api', 'sem_conta')),
    variante                TEXT NOT NULL DEFAULT ''
                            CHECK (length(variante) <= 32 AND variante = lower(variante)),
    apelido                 TEXT NOT NULL CHECK (length(apelido) BETWEEN 1 AND 60 AND apelido NOT GLOB '*?@?*.?*'),
    quem_usa                TEXT NOT NULL DEFAULT 'dono' CHECK (quem_usa IN ('dono', 'lista', 'todos')),
    estado_tecnico          TEXT NOT NULL DEFAULT 'indisponivel'
                            CHECK (estado_tecnico IN ('ativa', 'login_vencido', 'verificacao_pendente', 'indisponivel')),
    pausada                 INTEGER NOT NULL DEFAULT 0 CHECK (pausada IN (0, 1)),
    estado_conta            TEXT NOT NULL DEFAULT 'indisponivel'
                            CHECK (estado_conta IN ('ativa', 'login_vencido', 'verificacao_pendente', 'pausada', 'indisponivel')),
    motivo_estado           TEXT NOT NULL DEFAULT '' CHECK (length(motivo_estado) <= 64),
    ciclo                   TEXT NOT NULL DEFAULT 'conectando'
                            CHECK (ciclo IN ('conectando', 'vigente', 'removendo')),
    chave_cofre_id          TEXT REFERENCES chaves_cofre(id) ON DELETE RESTRICT,
    cobranca_confirmada_por TEXT,
    cobranca_confirmada_em  INTEGER,
    cobranca_aviso_versao   TEXT NOT NULL DEFAULT '' CHECK (length(cobranca_aviso_versao) <= 32),
    risco_aceito_por        TEXT,
    risco_aceito_em         INTEGER,
    risco_aviso_versao      TEXT NOT NULL DEFAULT '' CHECK (length(risco_aviso_versao) <= 32),
    identificacao_mascarada TEXT NOT NULL DEFAULT ''
                            CHECK (
                                length(identificacao_mascarada) <= 64
                                AND (instr(identificacao_mascarada, '@') = 0 OR instr(identificacao_mascarada, '•') > 0)
                            ),
    impressao_identidade    TEXT CHECK (impressao_identidade IS NULL OR length(impressao_identidade) = 64),
    plano_rotulo            TEXT NOT NULL DEFAULT '' CHECK (length(plano_rotulo) <= 60),
    prioridade              INTEGER NOT NULL DEFAULT 100 CHECK (prioridade BETWEEN 0 AND 9999),
    sessoes_acordadas_max   INTEGER CHECK (sessoes_acordadas_max IS NULL OR sessoes_acordadas_max BETWEEN 1 AND 200),
    verificacao_declarada_em INTEGER,
    criada_por              TEXT NOT NULL CHECK (length(criada_por) BETWEEN 1 AND 128),
    desafio_tipo            TEXT NOT NULL CHECK (desafio_tipo IN ('titular_reauth', 'admin_nivel3', 'sistema')),
    desafio_hash            TEXT NOT NULL CHECK (length(desafio_hash) = 64),
    desafio_id              TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    etag                    TEXT NOT NULL CHECK (length(etag) BETWEEN 8 AND 64),
    criada_em               INTEGER NOT NULL,
    conectada_em            INTEGER,
    atualizada_em           INTEGER NOT NULL,
    CHECK ((escopo_conta = 'pessoal') = (dono_pessoa IS NOT NULL)),
    CHECK ((escopo_conta = 'pessoal') = (quem_usa = 'dono')),
    CHECK (estado_conta = CASE WHEN pausada = 1 THEN 'pausada' ELSE estado_tecnico END),
    CHECK ((tipo = 'chave_api') = (chave_cofre_id IS NOT NULL)),
    CHECK (tipo != 'chave_api'
           OR (cobranca_confirmada_por IS NOT NULL AND cobranca_confirmada_em IS NOT NULL AND cobranca_aviso_versao != '')),
    CHECK (NOT (escopo_conta = 'time' AND tipo IN ('login_assinatura', 'token_longo'))
           OR (risco_aceito_por IS NOT NULL AND risco_aceito_em IS NOT NULL AND risco_aviso_versao != '')),
    CHECK (tipo != 'sem_conta' OR (escopo_conta = 'time' AND quem_usa = 'todos')),
    CHECK (NOT (tipo = 'chave_api' AND quem_usa = 'todos')),
    CHECK ((desafio_tipo = 'sistema') = (tipo = 'sem_conta')),
    CHECK (escopo_conta != 'time' OR desafio_tipo IN ('admin_nivel3', 'sistema')),
    CHECK (ciclo != 'vigente' OR conectada_em IS NOT NULL),
    CHECK (ciclo = 'vigente' OR estado_tecnico != 'ativa')
);
CREATE INDEX IF NOT EXISTS idx_ag_contas_dono_prov
    ON agentes_contas(escopo_conta, dono_pessoa, provedor, ciclo);
CREATE INDEX IF NOT EXISTS idx_ag_contas_prov_estado
    ON agentes_contas(provedor, estado_conta, prioridade);
CREATE UNIQUE INDEX IF NOT EXISTS uq_ag_contas_identidade
    ON agentes_contas(provedor, escopo_conta, COALESCE(dono_pessoa, ''), impressao_identidade)
    WHERE impressao_identidade IS NOT NULL AND ciclo != 'removendo';
CREATE UNIQUE INDEX IF NOT EXISTS uq_ag_contas_sem_conta
    ON agentes_contas(provedor) WHERE tipo = 'sem_conta';

CREATE TABLE IF NOT EXISTS agentes_contas_perfis (
    conta_id            TEXT NOT NULL REFERENCES agentes_contas(conta_id) ON DELETE CASCADE,
    no_id               TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    perfil_nome         TEXT NOT NULL
                        CHECK (length(perfil_nome) BETWEEN 1 AND 128 AND perfil_nome NOT GLOB '*[^A-Za-z0-9._:-]*'),
    origem              TEXT NOT NULL
                        CHECK (origem IN (
                            'login_conduzido', 'login_terminal', 'importado_pasta', 'adotado_local',
                            'chave_do_cofre', 'sem_credencial'
                        )),
    estado_local        TEXT NOT NULL DEFAULT 'conectando'
                        CHECK (estado_local IN (
                            'conectando', 'pronto', 'sem_login', 'verificacao_pendente',
                            'em_manutencao', 'ausente', 'erro', 'removendo'
                        )),
    motivo_local        TEXT NOT NULL DEFAULT '' CHECK (length(motivo_local) <= 64),
    opcoes_json         TEXT NOT NULL DEFAULT '{}' CHECK (length(CAST(opcoes_json AS BLOB)) <= 65536),
    opcoes_medidas_em   INTEGER,
    opcoes_versao_cli   TEXT NOT NULL DEFAULT '' CHECK (length(opcoes_versao_cli) <= 64),
    conferido_em        INTEGER,
    suspeitas_renovacao INTEGER NOT NULL DEFAULT 0 CHECK (suspeitas_renovacao >= 0),
    impressao_local     TEXT CHECK (impressao_local IS NULL OR length(impressao_local) = 64),
    conduzido_por       TEXT NOT NULL CHECK (length(conduzido_por) BETWEEN 1 AND 128),
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    PRIMARY KEY (conta_id, no_id),
    UNIQUE (no_id, perfil_nome)
);
CREATE INDEX IF NOT EXISTS idx_ag_perfis_no_estado ON agentes_contas_perfis(no_id, estado_local);

CREATE TABLE IF NOT EXISTS agentes_provedores_nos (
    no_id               TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    provedor            TEXT NOT NULL
                        CHECK (provedor IN ('claude', 'codex', 'grok', 'opencode', 'antigravity', 'gemini')),
    estado              TEXT NOT NULL DEFAULT 'ligado' CHECK (estado IN ('ligado', 'desligado')),
    motivo              TEXT NOT NULL DEFAULT ''
                        CHECK (motivo IN ('', 'isolamento_reprovado', 'identidade_divergente', 'pelo_administrador')),
    desligado_em        INTEGER,
    prova_ok_em         INTEGER,
    liberado_por        TEXT,
    liberado_em         INTEGER,
    desafio_n3_hash     TEXT CHECK (desafio_n3_hash IS NULL OR length(desafio_n3_hash) = 64),
    desafio_n3_id       TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    atualizado_em       INTEGER NOT NULL,
    PRIMARY KEY (no_id, provedor),
    CHECK ((estado = 'desligado') = (motivo != '')),
    CHECK (estado != 'desligado' OR desligado_em IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS agentes_contas_acessos (
    conta_id            TEXT NOT NULL REFERENCES agentes_contas(conta_id) ON DELETE CASCADE,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    adicionado_por      TEXT NOT NULL CHECK (length(adicionado_por) BETWEEN 1 AND 128),
    desafio_n3_hash     TEXT NOT NULL CHECK (length(desafio_n3_hash) = 64),
    desafio_n3_id       TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    adicionado_em       INTEGER NOT NULL,
    PRIMARY KEY (conta_id, pessoa)
);
CREATE INDEX IF NOT EXISTS idx_ag_acessos_pessoa ON agentes_contas_acessos(pessoa);

CREATE TABLE IF NOT EXISTS agentes_contas_regras (
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    provedor            TEXT NOT NULL
                        CHECK (provedor IN ('claude', 'codex', 'grok', 'opencode', 'antigravity', 'gemini')),
    regra               TEXT NOT NULL CHECK (regra IN ('so_propria', 'sempre_time', 'propria_senao_time')),
    definida_por        TEXT NOT NULL CHECK (length(definida_por) BETWEEN 1 AND 128),
    desafio_n3_hash     TEXT NOT NULL CHECK (length(desafio_n3_hash) = 64),
    desafio_n3_id       TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    atualizado_em       INTEGER NOT NULL,
    PRIMARY KEY (pessoa, provedor)
);

CREATE TABLE IF NOT EXISTS agentes_contas_padrao (
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    provedor            TEXT NOT NULL
                        CHECK (provedor IN ('claude', 'codex', 'grok', 'opencode', 'antigravity', 'gemini')),
    conta_id            TEXT NOT NULL REFERENCES agentes_contas(conta_id) ON DELETE CASCADE,
    definida_em         INTEGER NOT NULL,
    PRIMARY KEY (pessoa, provedor)
);
CREATE INDEX IF NOT EXISTS idx_ag_padrao_conta ON agentes_contas_padrao(conta_id);

CREATE TABLE IF NOT EXISTS agentes_contas_conversas (
    sessao_id           TEXT PRIMARY KEY
                        CHECK (length(sessao_id) BETWEEN 1 AND 128 AND sessao_id NOT GLOB '*[^A-Za-z0-9._:-]*'),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    no_id               TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    provedor            TEXT NOT NULL
                        CHECK (provedor IN ('claude', 'codex', 'grok', 'opencode', 'antigravity', 'gemini')),
    conta_id            TEXT REFERENCES agentes_contas(conta_id) ON DELETE SET NULL,
    escolha             TEXT NOT NULL
                        CHECK (escolha IN ('explicita', 'padrao', 'regra', 'contingencia')),
    conta_anterior      TEXT NOT NULL DEFAULT '' CHECK (length(conta_anterior) <= 64),
    trocas_qtd          INTEGER NOT NULL DEFAULT 0 CHECK (trocas_qtd >= 0),
    etag                TEXT NOT NULL CHECK (length(etag) BETWEEN 8 AND 64),
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ag_conversas_conta ON agentes_contas_conversas(conta_id) WHERE conta_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_ag_conversas_pessoa ON agentes_contas_conversas(pessoa, provedor);

CREATE TABLE IF NOT EXISTS agentes_contas_logins (
    login_id            TEXT PRIMARY KEY
                        CHECK (length(login_id) BETWEEN 16 AND 64 AND login_id NOT GLOB '*[^A-Za-z0-9._:-]*'),
    conta_id            TEXT REFERENCES agentes_contas(conta_id) ON DELETE SET NULL,
    provedor            TEXT NOT NULL
                        CHECK (provedor IN ('claude', 'codex', 'grok', 'opencode', 'antigravity', 'gemini')),
    no_id               TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    finalidade          TEXT NOT NULL CHECK (finalidade IN ('conectar', 'reautenticar', 'materializar')),
    forma               TEXT NOT NULL DEFAULT ''
                        CHECK (forma IN ('', 'link_codigo_colado', 'codigo_dispositivo', 'terminal_da_pessoa')),
    iniciado_por        TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    conduzido_por       TEXT CHECK (conduzido_por IS NULL OR length(conduzido_por) BETWEEN 1 AND 128),
    estado              TEXT NOT NULL DEFAULT 'criado'
                        CHECK (estado IN (
                            'criado', 'aguardando_administrador', 'preparando', 'aguardando_pessoa',
                            'verificando', 'conferindo', 'concluido', 'falhou', 'cancelado', 'expirado'
                        )),
    motivo_fim          TEXT NOT NULL DEFAULT '' CHECK (length(motivo_fim) <= 64),
    tentativas_codigo   INTEGER NOT NULL DEFAULT 0 CHECK (tentativas_codigo BETWEEN 0 AND 3),
    conferencias        INTEGER NOT NULL DEFAULT 0 CHECK (conferencias BETWEEN 0 AND 5),
    perfil_estado_antes TEXT NOT NULL DEFAULT '' CHECK (length(perfil_estado_antes) <= 32),
    host_endereco       TEXT NOT NULL DEFAULT ''
                        CHECK (
                            length(host_endereco) <= 253
                            AND host_endereco = lower(host_endereco)
                            AND host_endereco NOT GLOB '*[^a-z0-9.-]*'
                        ),
    desafio_tipo        TEXT NOT NULL CHECK (desafio_tipo IN ('titular_reauth', 'admin_nivel3')),
    desafio_hash        TEXT NOT NULL CHECK (length(desafio_hash) = 64),
    desafio_id          TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    assumido_em         INTEGER,
    conducao_desafio_hash TEXT CHECK (conducao_desafio_hash IS NULL OR length(conducao_desafio_hash) = 64),
    conducao_desafio_id TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    concluido_em        INTEGER,
    CHECK (expira_em > COALESCE(assumido_em, criado_em)),
    CHECK (expira_em <= COALESCE(assumido_em, criado_em)
                        + CASE WHEN conduzido_por IS NULL THEN 86400 ELSE 900 END),
    CHECK ((assumido_em IS NULL) = (conducao_desafio_hash IS NULL)),
    CHECK ((estado IN ('concluido', 'falhou', 'cancelado', 'expirado')) = (concluido_em IS NOT NULL)),
    CHECK (estado NOT IN ('falhou', 'cancelado', 'expirado') OR motivo_fim != ''),
    CHECK (estado IN ('aguardando_administrador', 'falhou', 'cancelado', 'expirado') OR conduzido_por IS NOT NULL),
    CHECK (estado != 'aguardando_administrador' OR conduzido_por IS NULL),
    CHECK (estado NOT IN ('aguardando_pessoa', 'verificando', 'conferindo', 'concluido') OR forma != '')
);
CREATE INDEX IF NOT EXISTS idx_ag_logins_pessoa_em ON agentes_contas_logins(iniciado_por, criado_em);
CREATE INDEX IF NOT EXISTS idx_ag_logins_expira ON agentes_contas_logins(estado, expira_em);
CREATE UNIQUE INDEX IF NOT EXISTS uq_ag_logins_no_ativo
    ON agentes_contas_logins(no_id)
    WHERE estado IN ('criado', 'preparando', 'aguardando_pessoa', 'verificando', 'conferindo');
CREATE UNIQUE INDEX IF NOT EXISTS uq_ag_logins_conta_no_vivo
    ON agentes_contas_logins(conta_id, no_id)
    WHERE conta_id IS NOT NULL
      AND estado IN ('criado', 'aguardando_administrador', 'preparando', 'aguardando_pessoa', 'verificando', 'conferindo');

CREATE TABLE IF NOT EXISTS agentes_fila_config (
    pessoa                  TEXT PRIMARY KEY REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    troca_automatica        INTEGER NOT NULL DEFAULT 0 CHECK (troca_automatica IN (0, 1)),
    retornar_a_primaria     INTEGER NOT NULL DEFAULT 0 CHECK (retornar_a_primaria IN (0, 1)),
    esperar_no_limite       INTEGER NOT NULL DEFAULT 0 CHECK (esperar_no_limite IN (0, 1)),
    aviso_troca_versao      TEXT NOT NULL DEFAULT '' CHECK (length(aviso_troca_versao) <= 32),
    aviso_troca_aceito_em   INTEGER,
    etag                    TEXT NOT NULL CHECK (length(etag) BETWEEN 8 AND 64),
    atualizado_em           INTEGER NOT NULL,
    CHECK (troca_automatica = 0 OR (aviso_troca_aceito_em IS NOT NULL AND aviso_troca_versao != ''))
);

CREATE TABLE IF NOT EXISTS agentes_fila_itens (
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    conta_id                TEXT NOT NULL REFERENCES agentes_contas(conta_id) ON DELETE CASCADE,
    posicao                 INTEGER NOT NULL CHECK (posicao BETWEEN 1 AND 200),
    entra                   INTEGER NOT NULL DEFAULT 1 CHECK (entra IN (0, 1)),
    cobranca_confirmada_em  INTEGER,
    PRIMARY KEY (pessoa, conta_id),
    UNIQUE (pessoa, posicao)
);

CREATE TABLE IF NOT EXISTS agentes_consumo_diario (
    dia                     TEXT NOT NULL CHECK (dia GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    provedor                TEXT NOT NULL
                            CHECK (provedor IN ('claude', 'codex', 'grok', 'opencode', 'antigravity', 'gemini')),
    conta_id                TEXT NOT NULL DEFAULT '' CHECK (length(conta_id) <= 64),
    modelo                  TEXT NOT NULL DEFAULT '' CHECK (length(modelo) <= 96),
    funcionario             TEXT NOT NULL DEFAULT '' CHECK (length(funcionario) <= 64),
    moeda                   TEXT NOT NULL DEFAULT '' CHECK (moeda = '' OR (length(moeda) = 3 AND moeda = upper(moeda))),
    turnos                  INTEGER NOT NULL DEFAULT 0 CHECK (turnos >= 0),
    sessoes                 INTEGER NOT NULL DEFAULT 0 CHECK (sessoes >= 0),
    tokens_entrada          INTEGER NOT NULL DEFAULT 0 CHECK (tokens_entrada >= 0),
    tokens_saida            INTEGER NOT NULL DEFAULT 0 CHECK (tokens_saida >= 0),
    tokens_cache_lida       INTEGER NOT NULL DEFAULT 0 CHECK (tokens_cache_lida >= 0),
    tokens_cache_gravada    INTEGER NOT NULL DEFAULT 0 CHECK (tokens_cache_gravada >= 0),
    custo_micros            INTEGER NOT NULL DEFAULT 0 CHECK (custo_micros >= 0),
    atualizado_em           INTEGER NOT NULL,
    PRIMARY KEY (dia, pessoa, provedor, conta_id, modelo, funcionario, moeda)
);
CREATE INDEX IF NOT EXISTS idx_ag_consumo_pessoa_dia ON agentes_consumo_diario(pessoa, dia);

CREATE TABLE IF NOT EXISTS agentes_consumo_sessoes (
    dia                     TEXT NOT NULL CHECK (dia GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    sessao_id               TEXT NOT NULL CHECK (length(sessao_id) BETWEEN 1 AND 128),
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    PRIMARY KEY (dia, sessao_id)
);

CREATE TABLE IF NOT EXISTS agentes_alcance_sinais (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    pessoa              TEXT NOT NULL CHECK (length(pessoa) BETWEEN 1 AND 128),
    motivo              TEXT NOT NULL
                        CHECK (motivo IN ('acesso_retirado', 'lista_fechada', 'regra_alterada',
                                          'papel_alterado', 'pessoa_suspensa')),
    em                  INTEGER NOT NULL
);

CREATE VIEW IF NOT EXISTS agentes_contas_permissao AS
SELECT p.pessoa         AS pessoa,
       c.conta_id       AS conta_id,
       c.provedor       AS provedor,
       c.escopo_conta   AS escopo_conta,
       c.tipo           AS tipo
  FROM auth_contas p
  JOIN agentes_contas c
 WHERE p.escopo_acesso = 'completo'
   AND c.ciclo = 'vigente'
   AND (
        c.tipo = 'sem_conta'
     OR (c.escopo_conta = 'pessoal'
         AND c.dono_pessoa = p.pessoa
         AND COALESCE((SELECT r.regra FROM agentes_contas_regras r
                        WHERE r.pessoa = p.pessoa AND r.provedor = c.provedor), 'so_propria') != 'sempre_time')
     OR (c.escopo_conta = 'time'
         AND COALESCE((SELECT r.regra FROM agentes_contas_regras r
                        WHERE r.pessoa = p.pessoa AND r.provedor = c.provedor), 'so_propria') != 'so_propria'
         AND (c.quem_usa = 'todos'
              OR p.papel = 'administrador'
              OR EXISTS (SELECT 1 FROM agentes_contas_acessos a
                          WHERE a.conta_id = c.conta_id AND a.pessoa = p.pessoa)))
   );

CREATE VIEW IF NOT EXISTS agentes_contas_alcance AS
SELECT v.pessoa, v.conta_id, v.provedor, v.escopo_conta, v.tipo
  FROM agentes_contas_permissao v
  JOIN auth_contas p ON p.pessoa = v.pessoa
 WHERE p.estado = 'ativa';

CREATE VIEW IF NOT EXISTS agentes_contas_mantenedores AS
SELECT p.pessoa         AS pessoa,
       c.conta_id       AS conta_id,
       c.provedor       AS provedor,
       c.escopo_conta   AS escopo_conta,
       c.tipo           AS tipo
  FROM auth_contas p
  JOIN agentes_contas c
 WHERE p.estado = 'ativa'
   AND p.escopo_acesso = 'completo'
   AND c.ciclo != 'removendo'
   AND (
        c.tipo = 'sem_conta'
     OR (c.escopo_conta = 'pessoal' AND c.dono_pessoa = p.pessoa)
     OR (c.escopo_conta = 'time' AND p.papel = 'administrador')
     OR EXISTS (SELECT 1 FROM agentes_contas_alcance v
                 WHERE v.pessoa = p.pessoa AND v.conta_id = c.conta_id)
   );

-- Limpeza única por perda de alcance
CREATE TRIGGER IF NOT EXISTS trg_ag_alcance_limpa
AFTER INSERT ON agentes_alcance_sinais
BEGIN
    DELETE FROM agentes_contas_padrao
     WHERE pessoa = NEW.pessoa
       AND (NOT EXISTS (SELECT 1 FROM agentes_contas_permissao v
                         WHERE v.pessoa = NEW.pessoa AND v.conta_id = agentes_contas_padrao.conta_id)
         OR (EXISTS (SELECT 1 FROM agentes_contas c
                      WHERE c.conta_id = agentes_contas_padrao.conta_id
                        AND c.escopo_conta = 'time' AND c.tipo != 'sem_conta')
             AND NOT EXISTS (SELECT 1 FROM agentes_contas_alcance v
                              WHERE v.pessoa = NEW.pessoa AND v.conta_id = agentes_contas_padrao.conta_id)));
    DELETE FROM agentes_fila_itens
     WHERE pessoa = NEW.pessoa
       AND (NOT EXISTS (SELECT 1 FROM agentes_contas_permissao v
                         WHERE v.pessoa = NEW.pessoa AND v.conta_id = agentes_fila_itens.conta_id)
         OR (EXISTS (SELECT 1 FROM agentes_contas c
                      WHERE c.conta_id = agentes_fila_itens.conta_id
                        AND c.escopo_conta = 'time' AND c.tipo != 'sem_conta')
             AND NOT EXISTS (SELECT 1 FROM agentes_contas_alcance v
                              WHERE v.pessoa = NEW.pessoa AND v.conta_id = agentes_fila_itens.conta_id)));
    UPDATE agentes_contas_conversas
       SET conta_anterior = conta_id, conta_id = NULL, atualizado_em = NEW.em
     WHERE pessoa = NEW.pessoa
       AND conta_id IS NOT NULL
       AND (NOT EXISTS (SELECT 1 FROM agentes_contas_permissao v
                         WHERE v.pessoa = NEW.pessoa AND v.conta_id = agentes_contas_conversas.conta_id)
         OR (EXISTS (SELECT 1 FROM agentes_contas c
                      WHERE c.conta_id = agentes_contas_conversas.conta_id
                        AND c.escopo_conta = 'time' AND c.tipo != 'sem_conta')
             AND NOT EXISTS (SELECT 1 FROM agentes_contas_alcance v
                              WHERE v.pessoa = NEW.pessoa AND v.conta_id = agentes_contas_conversas.conta_id)));
    UPDATE agentes_contas_perfis
       SET estado_local = 'removendo', motivo_local = NEW.motivo, atualizado_em = NEW.em
     WHERE estado_local != 'removendo'
       AND no_id IN (SELECT n.no_id FROM nos_usuarios_so n
                      WHERE n.dono_pessoa = NEW.pessoa AND n.revogado_em IS NULL)
       AND conta_id IN (SELECT c.conta_id FROM agentes_contas c
                         WHERE c.escopo_conta = 'time' AND c.tipo != 'sem_conta')
       AND NOT EXISTS (SELECT 1 FROM agentes_contas_mantenedores m
                        WHERE m.pessoa = NEW.pessoa AND m.conta_id = agentes_contas_perfis.conta_id);
    UPDATE agentes_contas_logins
       SET estado = 'cancelado', motivo_fim = 'perda_de_alcance', concluido_em = NEW.em, atualizado_em = NEW.em
     WHERE estado IN ('criado', 'aguardando_administrador', 'preparando', 'aguardando_pessoa', 'verificando', 'conferindo')
       AND (
            (iniciado_por = NEW.pessoa
             AND (NOT EXISTS (SELECT 1 FROM auth_contas a WHERE a.pessoa = NEW.pessoa AND a.estado = 'ativa')
               OR (EXISTS (SELECT 1 FROM agentes_contas c
                            WHERE c.conta_id = agentes_contas_logins.conta_id AND c.escopo_conta = 'time')
                   AND NOT EXISTS (SELECT 1 FROM agentes_contas_mantenedores m
                                    WHERE m.pessoa = NEW.pessoa AND m.conta_id = agentes_contas_logins.conta_id))))
         OR (conduzido_por = NEW.pessoa
             AND EXISTS (SELECT 1 FROM agentes_contas c
                          WHERE c.conta_id = agentes_contas_logins.conta_id AND c.escopo_conta = 'time')
             AND NOT EXISTS (SELECT 1 FROM auth_contas a
                              WHERE a.pessoa = NEW.pessoa AND a.papel = 'administrador'
                                AND a.escopo_acesso = 'completo' AND a.estado = 'ativa'))
       );
    DELETE FROM agentes_alcance_sinais WHERE id = NEW.id;
END;

-- Gatilhos de agentes_contas
CREATE TRIGGER IF NOT EXISTS trg_ag_contas_token_longo_desligado
BEFORE INSERT ON agentes_contas
WHEN NEW.tipo = 'token_longo'
BEGIN
    SELECT RAISE(ABORT, 'conta.tipo_desligado');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_gemini_desligado
BEFORE INSERT ON agentes_contas
WHEN NEW.provedor = 'gemini'
BEGIN
    SELECT RAISE(ABORT, 'conta.provedor_desligado');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_dono_elegivel
BEFORE INSERT ON agentes_contas
WHEN NEW.escopo_conta = 'pessoal'
 AND NOT EXISTS (
     SELECT 1 FROM auth_contas
      WHERE pessoa = NEW.dono_pessoa AND estado = 'ativa' AND escopo_acesso = 'completo'
 )
BEGIN
    SELECT RAISE(ABORT, 'conta.dono_inelegivel');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_time_so_admin
BEFORE INSERT ON agentes_contas
WHEN NEW.escopo_conta = 'time' AND NEW.tipo != 'sem_conta'
 AND NOT EXISTS (
     SELECT 1 FROM auth_contas
      WHERE pessoa = NEW.criada_por
        AND papel = 'administrador' AND escopo_acesso = 'completo' AND estado = 'ativa'
 )
BEGIN
    SELECT RAISE(ABORT, 'conta.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_teto_pessoal
BEFORE INSERT ON agentes_contas
WHEN NEW.escopo_conta = 'pessoal'
 AND (SELECT COUNT(*) FROM agentes_contas
       WHERE escopo_conta = 'pessoal' AND dono_pessoa = NEW.dono_pessoa
         AND provedor = NEW.provedor AND ciclo != 'removendo') >= 50
BEGIN
    SELECT RAISE(ABORT, 'conta.teto_pessoal');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_teto_time
BEFORE INSERT ON agentes_contas
WHEN NEW.escopo_conta = 'time' AND NEW.tipo != 'sem_conta'
 AND (SELECT COUNT(*) FROM agentes_contas
       WHERE escopo_conta = 'time' AND tipo != 'sem_conta'
         AND provedor = NEW.provedor AND ciclo != 'removendo') >= 20
BEGIN
    SELECT RAISE(ABORT, 'conta.teto_time');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_chave_coerente_ins
BEFORE INSERT ON agentes_contas
WHEN NEW.tipo = 'chave_api'
 AND NOT EXISTS (
     SELECT 1 FROM chaves_cofre k
      WHERE k.id = NEW.chave_cofre_id
        AND ((NEW.escopo_conta = 'pessoal' AND k.escopo = 'pessoal' AND k.dono_ou_app_id = NEW.dono_pessoa)
          OR (NEW.escopo_conta = 'time' AND k.escopo IN ('time', 'restrito')))
 )
BEGIN
    SELECT RAISE(ABORT, 'conta.chave_incoerente');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_chave_coerente_upd
BEFORE UPDATE OF chave_cofre_id ON agentes_contas
WHEN NEW.tipo = 'chave_api'
 AND NOT EXISTS (
     SELECT 1 FROM chaves_cofre k
      WHERE k.id = NEW.chave_cofre_id
        AND ((NEW.escopo_conta = 'pessoal' AND k.escopo = 'pessoal' AND k.dono_ou_app_id = NEW.dono_pessoa)
          OR (NEW.escopo_conta = 'time' AND k.escopo IN ('time', 'restrito')))
 )
BEGIN
    SELECT RAISE(ABORT, 'conta.chave_incoerente');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_imutaveis
BEFORE UPDATE OF conta_id, escopo_conta, dono_pessoa, provedor, tipo, criada_por, desafio_tipo, desafio_hash, criada_em
ON agentes_contas
WHEN NEW.conta_id != OLD.conta_id
  OR NEW.escopo_conta != OLD.escopo_conta
  OR NEW.dono_pessoa IS NOT OLD.dono_pessoa
  OR NEW.provedor != OLD.provedor
  OR NEW.tipo != OLD.tipo
  OR NEW.criada_por != OLD.criada_por
  OR NEW.desafio_tipo != OLD.desafio_tipo
  OR NEW.desafio_hash != OLD.desafio_hash
  OR NEW.criada_em != OLD.criada_em
BEGIN
    SELECT RAISE(ABORT, 'conta.campos_imutaveis');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_ciclo
BEFORE UPDATE OF ciclo ON agentes_contas
WHEN NEW.ciclo != OLD.ciclo
 AND NOT (
        (OLD.ciclo = 'conectando' AND NEW.ciclo IN ('vigente', 'removendo'))
     OR (OLD.ciclo = 'vigente' AND NEW.ciclo = 'removendo')
 )
BEGIN
    SELECT RAISE(ABORT, 'conta.ciclo_invalido');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_removendo_inerte
BEFORE UPDATE OF estado_tecnico, pausada ON agentes_contas
WHEN OLD.ciclo = 'removendo'
 AND ((NEW.estado_tecnico = 'ativa' AND OLD.estado_tecnico != 'ativa') OR NEW.pausada != OLD.pausada)
BEGIN
    SELECT RAISE(ABORT, 'conta.em_remocao');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_identidade_imutavel
BEFORE UPDATE OF impressao_identidade ON agentes_contas
WHEN OLD.impressao_identidade IS NOT NULL AND NEW.impressao_identidade IS NOT OLD.impressao_identidade
BEGIN
    SELECT RAISE(ABORT, 'conta.identidade_imutavel');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_identidade_cruzada_ins
BEFORE INSERT ON agentes_contas
WHEN NEW.impressao_identidade IS NOT NULL
 AND EXISTS (SELECT 1 FROM agentes_contas o
              WHERE o.provedor = NEW.provedor
                AND o.escopo_conta != NEW.escopo_conta
                AND o.impressao_identidade = NEW.impressao_identidade)
BEGIN
    SELECT RAISE(ABORT, 'conta.identidade_em_outro_escopo');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_identidade_cruzada_upd
BEFORE UPDATE OF impressao_identidade ON agentes_contas
WHEN NEW.impressao_identidade IS NOT NULL
 AND EXISTS (SELECT 1 FROM agentes_contas o
              WHERE o.conta_id != NEW.conta_id
                AND o.provedor = NEW.provedor
                AND o.escopo_conta != NEW.escopo_conta
                AND o.impressao_identidade = NEW.impressao_identidade)
BEGIN
    SELECT RAISE(ABORT, 'conta.identidade_em_outro_escopo');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_del_em_ordem
BEFORE DELETE ON agentes_contas
WHEN (OLD.dono_pessoa IS NULL OR EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.dono_pessoa))
 AND (
        OLD.ciclo = 'vigente'
     OR EXISTS (SELECT 1 FROM agentes_contas_perfis WHERE conta_id = OLD.conta_id)
     OR EXISTS (SELECT 1 FROM agentes_contas_logins
                 WHERE conta_id = OLD.conta_id
                   AND estado IN ('criado', 'aguardando_administrador', 'preparando',
                                  'aguardando_pessoa', 'verificando', 'conferindo'))
 )
BEGIN
    SELECT RAISE(ABORT, 'conta.remocao_fora_de_ordem');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_em_remocao
AFTER UPDATE OF ciclo ON agentes_contas
WHEN NEW.ciclo = 'removendo' AND OLD.ciclo != 'removendo'
BEGIN
    DELETE FROM agentes_contas_padrao WHERE conta_id = NEW.conta_id;
    DELETE FROM agentes_fila_itens WHERE conta_id = NEW.conta_id;
    UPDATE agentes_contas_perfis
       SET estado_local = 'removendo', motivo_local = 'conta_em_remocao', atualizado_em = NEW.atualizada_em
     WHERE conta_id = NEW.conta_id AND estado_local != 'removendo';
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_solta_conversas
BEFORE DELETE ON agentes_contas
BEGIN
    UPDATE agentes_contas_conversas
       SET conta_anterior = OLD.conta_id, conta_id = NULL
     WHERE conta_id = OLD.conta_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_projeta_cotas
AFTER UPDATE OF estado_conta, apelido ON agentes_contas
WHEN NEW.estado_conta != OLD.estado_conta OR NEW.apelido != OLD.apelido
BEGIN
    UPDATE agentes_cotas_estado
       SET estado_conta  = NEW.estado_conta,
           apelido_conta = NEW.apelido,
           atualizado_em = NEW.atualizada_em
     WHERE provedor = NEW.provedor
       AND conta_id = NEW.conta_id
       AND escopo_conta = NEW.escopo_conta
       AND dono_pessoa IS NEW.dono_pessoa;
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_limpa_cotas
AFTER DELETE ON agentes_contas
BEGIN
    DELETE FROM agentes_cotas_estado
     WHERE provedor = OLD.provedor
       AND conta_id = OLD.conta_id
       AND escopo_conta = OLD.escopo_conta
       AND dono_pessoa IS OLD.dono_pessoa;
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_contas_quem_usa_restringe
AFTER UPDATE OF quem_usa ON agentes_contas
WHEN OLD.quem_usa = 'todos' AND NEW.quem_usa = 'lista'
BEGIN
    INSERT INTO agentes_alcance_sinais (pessoa, motivo, em)
    SELECT x.pessoa, 'lista_fechada', NEW.atualizada_em
      FROM (SELECT pessoa AS pessoa FROM agentes_contas_padrao WHERE conta_id = NEW.conta_id
            UNION SELECT pessoa FROM agentes_fila_itens WHERE conta_id = NEW.conta_id
            UNION SELECT pessoa FROM agentes_contas_conversas WHERE conta_id = NEW.conta_id
            UNION SELECT iniciado_por FROM agentes_contas_logins WHERE conta_id = NEW.conta_id
            UNION SELECT n.dono_pessoa FROM agentes_contas_perfis f
                    JOIN nos_usuarios_so n ON n.no_id = f.no_id
                   WHERE f.conta_id = NEW.conta_id) x;
END;

-- Gatilhos de agentes_contas_perfis
CREATE TRIGGER IF NOT EXISTS trg_ag_perfis_isolamento
BEFORE INSERT ON agentes_contas_perfis
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN agentes_contas_mantenedores m ON m.pessoa = n.dono_pessoa AND m.conta_id = NEW.conta_id
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
)
BEGIN
    SELECT RAISE(ABORT, 'perfil.isolamento_no');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_perfis_provedor_ligado
BEFORE INSERT ON agentes_contas_perfis
WHEN EXISTS (
    SELECT 1
      FROM agentes_contas c
      JOIN agentes_provedores_nos d ON d.provedor = c.provedor AND d.no_id = NEW.no_id
     WHERE c.conta_id = NEW.conta_id AND d.estado = 'desligado'
)
BEGIN
    SELECT RAISE(ABORT, 'provedor.desligado_no_no');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_perfis_identidade_desconhecida
BEFORE INSERT ON agentes_contas_perfis
WHEN NEW.origem IN ('importado_pasta', 'adotado_local')
 AND EXISTS (
     SELECT 1
       FROM agentes_contas c
       JOIN agentes_contas t ON t.provedor = c.provedor AND t.escopo_conta = 'time' AND t.tipo != 'sem_conta'
      WHERE c.conta_id = NEW.conta_id
        AND c.escopo_conta = 'pessoal'
        AND (c.impressao_identidade IS NULL
          OR NEW.impressao_local IS NULL
          OR (t.tipo != 'chave_api' AND t.impressao_identidade IS NULL))
)
BEGIN
    SELECT RAISE(ABORT, 'perfil.identidade_desconhecida');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_perfis_identidade_imutavel
BEFORE UPDATE OF impressao_local ON agentes_contas_perfis
WHEN OLD.impressao_local IS NOT NULL AND NEW.impressao_local IS NOT OLD.impressao_local
BEGIN
    SELECT RAISE(ABORT, 'perfil.identidade_imutavel');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_perfis_origem_coerente
BEFORE INSERT ON agentes_contas_perfis
WHEN NOT EXISTS (
    SELECT 1 FROM agentes_contas c
     WHERE c.conta_id = NEW.conta_id
       AND ((c.tipo = 'chave_api' AND NEW.origem = 'chave_do_cofre')
         OR (c.tipo = 'sem_conta' AND NEW.origem = 'sem_credencial')
         OR (c.tipo IN ('login_assinatura', 'token_longo')
             AND NEW.origem IN ('login_conduzido', 'login_terminal', 'importado_pasta', 'adotado_local')))
)
BEGIN
    SELECT RAISE(ABORT, 'perfil.origem_incoerente');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_perfis_imutaveis
BEFORE UPDATE OF conta_id, no_id, perfil_nome, origem, criado_em ON agentes_contas_perfis
WHEN NEW.conta_id != OLD.conta_id
  OR NEW.no_id != OLD.no_id
  OR NEW.perfil_nome != OLD.perfil_nome
  OR NEW.origem != OLD.origem
  OR NEW.criado_em != OLD.criado_em
BEGIN
    SELECT RAISE(ABORT, 'perfil.campos_imutaveis');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_perfis_remocao_irreversivel
BEFORE UPDATE OF estado_local ON agentes_contas_perfis
WHEN OLD.estado_local = 'removendo' AND NEW.estado_local != 'removendo'
BEGIN
    SELECT RAISE(ABORT, 'perfil.remocao_irreversivel');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_perfis_suspeitas_monotonicas
BEFORE UPDATE OF suspeitas_renovacao ON agentes_contas_perfis
WHEN NEW.suspeitas_renovacao < OLD.suspeitas_renovacao
BEGIN
    SELECT RAISE(ABORT, 'perfil.contador_regressivo');
END;

-- Gatilhos de agentes_provedores_nos
CREATE TRIGGER IF NOT EXISTS trg_ag_provedores_religar
BEFORE UPDATE OF estado ON agentes_provedores_nos
WHEN OLD.estado = 'desligado' AND NEW.estado = 'ligado'
 AND (NEW.prova_ok_em IS NULL
   OR NEW.prova_ok_em <= OLD.desligado_em
   OR NEW.desafio_n3_hash IS NULL
   OR NEW.liberado_em IS NULL
   OR NEW.liberado_em <= OLD.desligado_em
   OR (OLD.desafio_n3_hash IS NOT NULL AND NEW.desafio_n3_hash = OLD.desafio_n3_hash)
   OR (OLD.desafio_n3_id IS NOT NULL AND NEW.desafio_n3_id = OLD.desafio_n3_id)
   OR NOT EXISTS (SELECT 1 FROM auth_contas a
                   WHERE a.pessoa = NEW.liberado_por
                     AND a.papel = 'administrador' AND a.escopo_acesso = 'completo' AND a.estado = 'ativa'))
BEGIN
    SELECT RAISE(ABORT, 'provedor.liberacao_invalida');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_provedores_imutaveis
BEFORE UPDATE OF no_id, provedor, estado, desligado_em ON agentes_provedores_nos
WHEN NEW.no_id != OLD.no_id
  OR NEW.provedor != OLD.provedor
  OR (OLD.estado = 'desligado' AND (NEW.desligado_em IS NULL OR NEW.desligado_em < OLD.desligado_em))
  OR (OLD.estado = 'ligado' AND NEW.estado = 'desligado'
      AND NEW.desligado_em < MAX(COALESCE(OLD.liberado_em, 0), COALESCE(OLD.prova_ok_em, 0)))
BEGIN
    SELECT RAISE(ABORT, 'provedor.campos_imutaveis');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_provedores_desliga_ins
AFTER INSERT ON agentes_provedores_nos
WHEN NEW.estado = 'desligado'
BEGIN
    UPDATE agentes_contas_logins
       SET estado = 'cancelado', motivo_fim = 'provedor_desligado',
           concluido_em = NEW.desligado_em, atualizado_em = NEW.desligado_em
     WHERE no_id = NEW.no_id AND provedor = NEW.provedor
       AND estado IN ('criado', 'preparando', 'aguardando_pessoa', 'aguardando_administrador', 'verificando', 'conferindo');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_provedores_desliga_upd
AFTER UPDATE OF estado ON agentes_provedores_nos
WHEN NEW.estado = 'desligado' AND OLD.estado != 'desligado'
BEGIN
    UPDATE agentes_contas_logins
       SET estado = 'cancelado', motivo_fim = 'provedor_desligado',
           concluido_em = NEW.desligado_em, atualizado_em = NEW.desligado_em
     WHERE no_id = NEW.no_id AND provedor = NEW.provedor
       AND estado IN ('criado', 'preparando', 'aguardando_pessoa', 'aguardando_administrador', 'verificando', 'conferindo');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_provedores_del
BEFORE DELETE ON agentes_provedores_nos
WHEN OLD.estado = 'desligado' AND EXISTS (SELECT 1 FROM nos_usuarios_so WHERE no_id = OLD.no_id)
BEGIN
    SELECT RAISE(ABORT, 'provedor.delete_proibido');
END;

-- Gatilhos de agentes_contas_acessos e agentes_contas_regras
CREATE TRIGGER IF NOT EXISTS trg_ag_acessos_validos
BEFORE INSERT ON agentes_contas_acessos
WHEN NOT EXISTS (
        SELECT 1 FROM agentes_contas c
         WHERE c.conta_id = NEW.conta_id
           AND c.escopo_conta = 'time' AND c.quem_usa = 'lista' AND c.ciclo != 'removendo'
     )
  OR NOT EXISTS (
        SELECT 1 FROM auth_contas p
         WHERE p.pessoa = NEW.pessoa AND p.estado = 'ativa' AND p.escopo_acesso = 'completo'
     )
  OR NOT EXISTS (
        SELECT 1 FROM auth_contas a
         WHERE a.pessoa = NEW.adicionado_por
           AND a.papel = 'administrador' AND a.escopo_acesso = 'completo' AND a.estado = 'ativa'
     )
BEGIN
    SELECT RAISE(ABORT, 'conta.acesso_invalido');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_acessos_imutaveis
BEFORE UPDATE OF conta_id, pessoa, adicionado_por, desafio_n3_hash, adicionado_em ON agentes_contas_acessos
WHEN NEW.conta_id != OLD.conta_id
  OR NEW.pessoa != OLD.pessoa
  OR NEW.adicionado_por != OLD.adicionado_por
  OR NEW.desafio_n3_hash != OLD.desafio_n3_hash
  OR NEW.adicionado_em != OLD.adicionado_em
BEGIN
    SELECT RAISE(ABORT, 'conta.acesso_imutavel');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_acessos_retirada
AFTER DELETE ON agentes_contas_acessos
BEGIN
    INSERT INTO agentes_alcance_sinais (pessoa, motivo, em)
    VALUES (OLD.pessoa, 'acesso_retirado', CAST(strftime('%s', 'now') AS INTEGER));
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_regras_so_admin_ins
BEFORE INSERT ON agentes_contas_regras
WHEN NOT EXISTS (
        SELECT 1 FROM auth_contas a
         WHERE a.pessoa = NEW.definida_por
           AND a.papel = 'administrador' AND a.escopo_acesso = 'completo' AND a.estado = 'ativa'
     )
  OR NOT EXISTS (
        SELECT 1 FROM auth_contas p
         WHERE p.pessoa = NEW.pessoa AND p.escopo_acesso = 'completo'
     )
BEGIN
    SELECT RAISE(ABORT, 'regra.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_regras_so_admin_upd
BEFORE UPDATE OF regra, definida_por, desafio_n3_hash ON agentes_contas_regras
WHEN NOT EXISTS (
        SELECT 1 FROM auth_contas a
         WHERE a.pessoa = NEW.definida_por
           AND a.papel = 'administrador' AND a.escopo_acesso = 'completo' AND a.estado = 'ativa'
     )
BEGIN
    SELECT RAISE(ABORT, 'regra.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_regras_imutaveis
BEFORE UPDATE OF pessoa, provedor ON agentes_contas_regras
WHEN NEW.pessoa != OLD.pessoa OR NEW.provedor != OLD.provedor
BEGIN
    SELECT RAISE(ABORT, 'regra.campos_imutaveis');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_regras_aplica_ins
AFTER INSERT ON agentes_contas_regras
BEGIN
    INSERT INTO agentes_alcance_sinais (pessoa, motivo, em) VALUES (NEW.pessoa, 'regra_alterada', NEW.atualizado_em);
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_regras_aplica_upd
AFTER UPDATE OF regra ON agentes_contas_regras
BEGIN
    INSERT INTO agentes_alcance_sinais (pessoa, motivo, em) VALUES (NEW.pessoa, 'regra_alterada', NEW.atualizado_em);
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_regras_aplica_del
AFTER DELETE ON agentes_contas_regras
BEGIN
    INSERT INTO agentes_alcance_sinais (pessoa, motivo, em)
    VALUES (OLD.pessoa, 'regra_alterada', CAST(strftime('%s', 'now') AS INTEGER));
END;

-- Gatilhos de agentes_contas_padrao e agentes_contas_conversas
CREATE TRIGGER IF NOT EXISTS trg_ag_padrao_valida_ins
BEFORE INSERT ON agentes_contas_padrao
WHEN NOT EXISTS (
    SELECT 1 FROM agentes_contas_alcance v
     WHERE v.pessoa = NEW.pessoa AND v.conta_id = NEW.conta_id
       AND v.provedor = NEW.provedor AND v.tipo != 'chave_api'
)
BEGIN
    SELECT RAISE(ABORT, 'padrao.conta_inelegivel');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_padrao_valida_upd
BEFORE UPDATE OF pessoa, provedor, conta_id ON agentes_contas_padrao
WHEN NOT EXISTS (
    SELECT 1 FROM agentes_contas_alcance v
     WHERE v.pessoa = NEW.pessoa AND v.conta_id = NEW.conta_id
       AND v.provedor = NEW.provedor AND v.tipo != 'chave_api'
)
BEGIN
    SELECT RAISE(ABORT, 'padrao.conta_inelegivel');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_conversas_valida_ins
BEFORE INSERT ON agentes_contas_conversas
WHEN NEW.conta_id IS NOT NULL
 AND (
        NOT EXISTS (SELECT 1 FROM agentes_contas_alcance v
                     WHERE v.pessoa = NEW.pessoa AND v.conta_id = NEW.conta_id AND v.provedor = NEW.provedor)
     OR NOT EXISTS (SELECT 1 FROM agentes_contas_perfis f
                      JOIN nos_usuarios_so n ON n.no_id = f.no_id
                     WHERE f.conta_id = NEW.conta_id AND f.no_id = NEW.no_id AND n.revogado_em IS NULL
                       AND f.estado_local NOT IN ('removendo', 'ausente', 'conectando', 'erro'))
     OR EXISTS (SELECT 1 FROM agentes_provedores_nos d
                 WHERE d.no_id = NEW.no_id AND d.provedor = NEW.provedor AND d.estado = 'desligado')
 )
BEGIN
    SELECT RAISE(ABORT, 'conversa.conta_inelegivel');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_conversas_valida_upd
BEFORE UPDATE OF conta_id ON agentes_contas_conversas
WHEN NEW.conta_id IS NOT NULL
 AND NEW.conta_id IS NOT OLD.conta_id
 AND (
        NOT EXISTS (SELECT 1 FROM agentes_contas_alcance v
                     WHERE v.pessoa = NEW.pessoa AND v.conta_id = NEW.conta_id AND v.provedor = NEW.provedor)
     OR NOT EXISTS (SELECT 1 FROM agentes_contas_perfis f
                      JOIN nos_usuarios_so n ON n.no_id = f.no_id
                     WHERE f.conta_id = NEW.conta_id AND f.no_id = NEW.no_id AND n.revogado_em IS NULL
                       AND f.estado_local NOT IN ('removendo', 'ausente', 'conectando', 'erro'))
     OR EXISTS (SELECT 1 FROM agentes_provedores_nos d
                 WHERE d.no_id = NEW.no_id AND d.provedor = NEW.provedor AND d.estado = 'desligado')
 )
BEGIN
    SELECT RAISE(ABORT, 'conversa.conta_inelegivel');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_conversas_imutaveis
BEFORE UPDATE OF sessao_id, pessoa, no_id, provedor, criado_em ON agentes_contas_conversas
WHEN NEW.sessao_id != OLD.sessao_id
  OR NEW.pessoa != OLD.pessoa
  OR NEW.no_id != OLD.no_id
  OR NEW.provedor != OLD.provedor
  OR NEW.criado_em != OLD.criado_em
BEGIN
    SELECT RAISE(ABORT, 'conversa.campos_imutaveis');
END;

-- Gatilhos de agentes_contas_logins
CREATE TRIGGER IF NOT EXISTS trg_ag_logins_abertura
BEFORE INSERT ON agentes_contas_logins
WHEN NEW.tentativas_codigo != 0
  OR NEW.conferencias != 0
  OR NEW.assumido_em IS NOT NULL
  OR NEW.estado NOT IN ('criado', 'aguardando_administrador')
  OR (NEW.estado = 'criado' AND NEW.conduzido_por IS NOT NEW.iniciado_por)
  OR (NEW.estado = 'aguardando_administrador' AND NEW.conduzido_por IS NOT NULL)
  OR NOT EXISTS (
        SELECT 1
          FROM agentes_contas c
          JOIN nos_usuarios_so n ON n.no_id = NEW.no_id
          JOIN auth_contas p ON p.pessoa = NEW.iniciado_por
         WHERE c.conta_id = NEW.conta_id
           AND c.provedor = NEW.provedor
           AND c.tipo = 'login_assinatura'
           AND n.revogado_em IS NULL
           AND n.dono_pessoa = NEW.iniciado_por
           AND p.estado = 'ativa' AND p.escopo_acesso = 'completo'
           AND ((NEW.finalidade = 'conectar' AND c.ciclo = 'conectando')
             OR (NEW.finalidade = 'reautenticar' AND c.ciclo = 'vigente'
                 AND EXISTS (SELECT 1 FROM agentes_contas_perfis f
                              WHERE f.conta_id = c.conta_id AND f.no_id = NEW.no_id AND f.estado_local != 'removendo'))
             OR (NEW.finalidade = 'materializar' AND c.ciclo = 'vigente'
                 AND NOT EXISTS (SELECT 1 FROM agentes_contas_perfis f
                                  WHERE f.conta_id = c.conta_id AND f.no_id = NEW.no_id)))
           AND ((c.escopo_conta = 'pessoal' AND c.dono_pessoa = NEW.iniciado_por AND NEW.estado = 'criado')
             OR (c.escopo_conta = 'time' AND p.papel = 'administrador' AND NEW.estado = 'criado')
             OR (c.escopo_conta = 'time' AND p.papel != 'administrador' AND NEW.estado = 'aguardando_administrador'
                 AND EXISTS (SELECT 1 FROM agentes_contas_alcance v
                              WHERE v.pessoa = NEW.iniciado_por AND v.conta_id = c.conta_id)))
     )
  OR EXISTS (SELECT 1 FROM agentes_provedores_nos d
              WHERE d.no_id = NEW.no_id AND d.provedor = NEW.provedor AND d.estado = 'desligado')
BEGIN
    SELECT RAISE(ABORT, 'login.abertura_invalida');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_logins_um_por_no
BEFORE INSERT ON agentes_contas_logins
WHEN NEW.estado = 'criado'
 AND EXISTS (
    SELECT 1 FROM agentes_contas_logins
     WHERE no_id = NEW.no_id
       AND estado IN ('criado', 'preparando', 'aguardando_pessoa', 'verificando', 'conferindo')
)
BEGIN
    SELECT RAISE(ABORT, 'login.em_andamento_no_no');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_logins_teto_instalacao
BEFORE INSERT ON agentes_contas_logins
WHEN NEW.estado = 'criado'
 AND (SELECT COUNT(*) FROM agentes_contas_logins
       WHERE estado IN ('criado', 'preparando', 'aguardando_pessoa', 'verificando', 'conferindo')) >= 4
BEGIN
    SELECT RAISE(ABORT, 'login.teto_instalacao');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_logins_vaga_ao_assumir
BEFORE UPDATE OF estado ON agentes_contas_logins
WHEN OLD.estado = 'aguardando_administrador' AND NEW.estado = 'preparando'
 AND ((SELECT COUNT(*) FROM agentes_contas_logins
        WHERE estado IN ('criado', 'preparando', 'aguardando_pessoa', 'verificando', 'conferindo')) >= 4
   OR EXISTS (SELECT 1 FROM agentes_contas_logins o
               WHERE o.no_id = OLD.no_id AND o.login_id != OLD.login_id
                 AND o.estado IN ('criado', 'preparando', 'aguardando_pessoa', 'verificando', 'conferindo')))
BEGIN
    SELECT RAISE(ABORT, 'login.sem_vaga');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_logins_assumir_valido
BEFORE UPDATE OF estado ON agentes_contas_logins
WHEN OLD.estado = 'aguardando_administrador' AND NEW.estado = 'preparando'
 AND (NOT EXISTS (SELECT 1 FROM agentes_contas_alcance v
                   WHERE v.pessoa = OLD.iniciado_por AND v.conta_id = OLD.conta_id)
   OR NOT EXISTS (SELECT 1 FROM nos_usuarios_so n
                   WHERE n.no_id = OLD.no_id AND n.dono_pessoa = OLD.iniciado_por AND n.revogado_em IS NULL)
   OR EXISTS (SELECT 1 FROM agentes_provedores_nos d
               WHERE d.no_id = OLD.no_id AND d.provedor = OLD.provedor AND d.estado = 'desligado'))
BEGIN
    SELECT RAISE(ABORT, 'login.alcance_perdido');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_logins_transicao
BEFORE UPDATE OF estado, tentativas_codigo, conferencias ON agentes_contas_logins
WHEN NEW.tentativas_codigo < OLD.tentativas_codigo
  OR NEW.conferencias < OLD.conferencias
  OR (NEW.estado != OLD.estado AND NOT (
        (OLD.estado = 'criado'
            AND NEW.estado IN ('preparando', 'falhou', 'cancelado', 'expirado'))
     OR (OLD.estado = 'aguardando_administrador'
            AND NEW.estado IN ('preparando', 'falhou', 'cancelado', 'expirado'))
     OR (OLD.estado = 'preparando'
            AND NEW.estado IN ('aguardando_pessoa', 'falhou', 'cancelado', 'expirado'))
     OR (OLD.estado = 'aguardando_pessoa'
            AND NEW.estado IN ('falhou', 'cancelado', 'expirado'))
     OR (OLD.estado = 'aguardando_pessoa' AND NEW.estado = 'verificando'
            AND NEW.forma = 'link_codigo_colado')
     OR (OLD.estado = 'aguardando_pessoa' AND NEW.estado = 'conferindo'
            AND NEW.forma IN ('codigo_dispositivo', 'terminal_da_pessoa'))
     OR (OLD.estado = 'verificando'
            AND NEW.estado IN ('aguardando_pessoa', 'conferindo', 'falhou', 'cancelado', 'expirado'))
     OR (OLD.estado = 'conferindo'
            AND NEW.estado IN ('concluido', 'falhou', 'cancelado', 'expirado'))
     OR (OLD.estado = 'conferindo' AND NEW.estado = 'aguardando_pessoa'
            AND NEW.forma = 'terminal_da_pessoa')
  ))
BEGIN
    SELECT RAISE(ABORT, 'login.transicao_invalida');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_logins_imutaveis
BEFORE UPDATE OF login_id, provedor, no_id, finalidade, iniciado_por, desafio_tipo, desafio_hash, criado_em,
                 expira_em, assumido_em, conducao_desafio_hash, perfil_estado_antes, forma, conta_id
ON agentes_contas_logins
WHEN NEW.login_id != OLD.login_id
  OR NEW.provedor != OLD.provedor
  OR NEW.no_id != OLD.no_id
  OR NEW.finalidade != OLD.finalidade
  OR NEW.iniciado_por != OLD.iniciado_por
  OR NEW.desafio_tipo != OLD.desafio_tipo
  OR NEW.desafio_hash != OLD.desafio_hash
  OR NEW.criado_em != OLD.criado_em
  OR (OLD.perfil_estado_antes != '' AND NEW.perfil_estado_antes != OLD.perfil_estado_antes)
  OR (OLD.forma != '' AND NEW.forma != OLD.forma)
  OR (NEW.conta_id IS NOT NULL AND NEW.conta_id IS NOT OLD.conta_id)
  OR ((NEW.expira_em != OLD.expira_em
       OR NEW.assumido_em IS NOT OLD.assumido_em
       OR NEW.conducao_desafio_hash IS NOT OLD.conducao_desafio_hash)
      AND NOT (OLD.estado = 'aguardando_administrador' AND NEW.estado = 'preparando'
               AND OLD.assumido_em IS NULL AND NEW.assumido_em IS NOT NULL))
BEGIN
    SELECT RAISE(ABORT, 'login.campos_imutaveis');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_logins_condutor
BEFORE UPDATE OF conduzido_por ON agentes_contas_logins
WHEN NEW.conduzido_por IS NOT OLD.conduzido_por
 AND (
        OLD.conduzido_por IS NOT NULL
     OR NEW.conduzido_por IS NULL
     OR OLD.estado != 'aguardando_administrador'
     OR NOT EXISTS (
            SELECT 1 FROM auth_contas a
             WHERE a.pessoa = NEW.conduzido_por
               AND a.papel = 'administrador' AND a.escopo_acesso = 'completo' AND a.estado = 'ativa'
        )
 )
BEGIN
    SELECT RAISE(ABORT, 'login.condutor_invalido');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_logins_del_so_terminal
BEFORE DELETE ON agentes_contas_logins
WHEN OLD.estado IN ('criado', 'aguardando_administrador', 'preparando', 'aguardando_pessoa', 'verificando', 'conferindo')
 AND EXISTS (SELECT 1 FROM nos_usuarios_so WHERE no_id = OLD.no_id)
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.iniciado_por)
BEGIN
    SELECT RAISE(ABORT, 'login.delete_ativo_proibido');
END;

-- Gatilhos de agentes_fila_itens
CREATE TRIGGER IF NOT EXISTS trg_ag_fila_valida_ins
BEFORE INSERT ON agentes_fila_itens
WHEN NOT EXISTS (SELECT 1 FROM agentes_contas_alcance v
                  WHERE v.pessoa = NEW.pessoa AND v.conta_id = NEW.conta_id)
BEGIN
    SELECT RAISE(ABORT, 'fila.conta_inacessivel');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_fila_valida_upd
BEFORE UPDATE OF pessoa, conta_id ON agentes_fila_itens
WHEN NOT EXISTS (SELECT 1 FROM agentes_contas_alcance v
                  WHERE v.pessoa = NEW.pessoa AND v.conta_id = NEW.conta_id)
BEGIN
    SELECT RAISE(ABORT, 'fila.conta_inacessivel');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_fila_api_confirma_ins
BEFORE INSERT ON agentes_fila_itens
WHEN NEW.entra = 1 AND NEW.cobranca_confirmada_em IS NULL
 AND EXISTS (SELECT 1 FROM agentes_contas c WHERE c.conta_id = NEW.conta_id AND c.tipo = 'chave_api')
BEGIN
    SELECT RAISE(ABORT, 'fila.api_requer_confirmacao');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_fila_api_confirma_upd
BEFORE UPDATE OF entra, cobranca_confirmada_em, conta_id ON agentes_fila_itens
WHEN NEW.entra = 1 AND NEW.cobranca_confirmada_em IS NULL
 AND EXISTS (SELECT 1 FROM agentes_contas c WHERE c.conta_id = NEW.conta_id AND c.tipo = 'chave_api')
BEGIN
    SELECT RAISE(ABORT, 'fila.api_requer_confirmacao');
END;

-- Gatilhos aditivos em tabelas do CADERNO-3
CREATE TRIGGER IF NOT EXISTS trg_auth_contas_alcance_c10
AFTER UPDATE OF papel, estado ON auth_contas
WHEN (OLD.papel = 'administrador' AND NEW.papel != 'administrador')
  OR (OLD.estado = 'ativa' AND NEW.estado != 'ativa')
BEGIN
    INSERT INTO agentes_alcance_sinais (pessoa, motivo, em)
    VALUES (NEW.pessoa,
            CASE WHEN NEW.estado != 'ativa' THEN 'pessoa_suspensa' ELSE 'papel_alterado' END,
            CAST(strftime('%s', 'now') AS INTEGER));
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_remocao_c10
BEFORE DELETE ON auth_contas
BEGIN
    UPDATE agentes_contas_logins
       SET estado = 'cancelado', motivo_fim = 'perda_de_alcance',
           concluido_em = CAST(strftime('%s', 'now') AS INTEGER),
           atualizado_em = CAST(strftime('%s', 'now') AS INTEGER)
     WHERE conduzido_por = OLD.pessoa AND iniciado_por != OLD.pessoa
       AND estado IN ('preparando', 'aguardando_pessoa', 'verificando', 'conferindo');
END;

CREATE TRIGGER IF NOT EXISTS trg_nos_usuarios_so_del_c10
BEFORE DELETE ON nos_usuarios_so
WHEN EXISTS (SELECT 1 FROM agentes_contas_perfis f
               JOIN agentes_contas c ON c.conta_id = f.conta_id
              WHERE f.no_id = OLD.no_id AND c.escopo_conta = 'time' AND c.tipo != 'sem_conta')
BEGIN
    SELECT RAISE(ABORT, 'no.perfis_do_time_pendentes');
END;

CREATE TRIGGER IF NOT EXISTS trg_nos_usuarios_so_dono_c10
BEFORE UPDATE OF dono_pessoa ON nos_usuarios_so
WHEN NEW.dono_pessoa != OLD.dono_pessoa
 AND EXISTS (SELECT 1 FROM agentes_contas_perfis f WHERE f.no_id = OLD.no_id)
BEGIN
    SELECT RAISE(ABORT, 'no.dono_com_perfis');
END;

CREATE TRIGGER IF NOT EXISTS trg_nos_usuarios_so_revogado_c10
AFTER UPDATE OF revogado_em ON nos_usuarios_so
WHEN NEW.revogado_em IS NOT NULL AND OLD.revogado_em IS NULL
BEGIN
    UPDATE agentes_contas_perfis
       SET estado_local = 'ausente', motivo_local = 'no_revogado', atualizado_em = NEW.revogado_em
     WHERE no_id = NEW.no_id AND estado_local != 'removendo';
    UPDATE agentes_contas_logins
       SET estado = 'cancelado', motivo_fim = 'no_desconectado',
           concluido_em = NEW.revogado_em, atualizado_em = NEW.revogado_em
     WHERE no_id = NEW.no_id
       AND estado IN ('criado', 'aguardando_administrador', 'preparando',
                      'aguardando_pessoa', 'verificando', 'conferindo');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_rebaixar_so_apps_c10
BEFORE UPDATE OF escopo_acesso ON auth_contas
WHEN NEW.escopo_acesso = 'so_apps'
 AND (
        EXISTS (SELECT 1 FROM agentes_contas WHERE dono_pessoa = NEW.pessoa)
     OR EXISTS (SELECT 1 FROM agentes_contas_acessos WHERE pessoa = NEW.pessoa)
     OR EXISTS (SELECT 1 FROM agentes_contas_regras WHERE pessoa = NEW.pessoa)
     OR EXISTS (SELECT 1 FROM agentes_contas_padrao WHERE pessoa = NEW.pessoa)
     OR EXISTS (SELECT 1 FROM agentes_fila_itens WHERE pessoa = NEW.pessoa)
     OR EXISTS (SELECT 1 FROM agentes_contas_logins
                 WHERE iniciado_por = NEW.pessoa
                   AND estado IN ('criado', 'aguardando_administrador', 'preparando',
                                  'aguardando_pessoa', 'verificando', 'conferindo'))
 )
BEGIN
    SELECT RAISE(ABORT, 'conta.so_apps_contas_de_agentes');
END;

-- Semente idempotente de uso sem conta (C10-33.5): opencode
INSERT INTO agentes_contas (
    conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, estado_tecnico, estado_conta, ciclo,
    criada_por, desafio_tipo, desafio_hash, etag, criada_em, conectada_em, atualizada_em
) VALUES (
    'ct_sem_conta_opencode', 'time', NULL, 'opencode', 'sem_conta', 'Uso sem conta', 'todos', 'ativa', 'ativa', 'vigente',
    'sistema', 'sistema', '0000000000000000000000000000000000000000000000000000000000000000', 'semente-1',
    CAST(strftime('%s', 'now') AS INTEGER), CAST(strftime('%s', 'now') AS INTEGER), CAST(strftime('%s', 'now') AS INTEGER)
) ON CONFLICT DO NOTHING;

-- @SECAO_6_1_C_POS_ORFAS
-- -----------------------------------------------------------------------------
-- Parte 4: CADERNO-6 v1.5 §6.1.C — Bloco separado EP10-13 + EP12-05
-- (aplicado somente após agentes_contas + guarda de linhas órfãs TC10-37).
-- -----------------------------------------------------------------------------

CREATE TRIGGER IF NOT EXISTS trg_cotas_conta_registrada_ins
BEFORE INSERT ON agentes_cotas_estado
WHEN NOT EXISTS (
    SELECT 1 FROM agentes_contas a
     WHERE a.conta_id = NEW.conta_id AND a.provedor = NEW.provedor
       AND a.escopo_conta = NEW.escopo_conta AND a.dono_pessoa IS NEW.dono_pessoa
)
BEGIN
    SELECT RAISE(ABORT, 'cota.conta_inexistente');
END;

CREATE TRIGGER IF NOT EXISTS trg_cotas_conta_registrada_upd
BEFORE UPDATE OF escopo_conta, dono_pessoa, provedor, conta_id ON agentes_cotas_estado
WHEN NOT EXISTS (
    SELECT 1 FROM agentes_contas a
     WHERE a.conta_id = NEW.conta_id AND a.provedor = NEW.provedor
       AND a.escopo_conta = NEW.escopo_conta AND a.dono_pessoa IS NEW.dono_pessoa
)
BEGIN
    SELECT RAISE(ABORT, 'cota.conta_inexistente');
END;

CREATE TRIGGER IF NOT EXISTS trg_cotas_nasce_como_a_conta
AFTER INSERT ON agentes_cotas_estado
BEGIN
    UPDATE agentes_cotas_estado
       SET estado_conta  = (SELECT a.estado_conta FROM agentes_contas a WHERE a.conta_id = NEW.conta_id),
           apelido_conta = (SELECT a.apelido FROM agentes_contas a WHERE a.conta_id = NEW.conta_id)
     WHERE id = NEW.id;
END;

CREATE TRIGGER IF NOT EXISTS trg_cotas_estado_da_conta_upd
BEFORE UPDATE OF estado_conta, apelido_conta, conta_id ON agentes_cotas_estado
WHEN EXISTS (SELECT 1 FROM agentes_contas a
              WHERE a.conta_id = NEW.conta_id
                AND (a.estado_conta != NEW.estado_conta OR a.apelido != NEW.apelido_conta))
BEGIN
    SELECT RAISE(ABORT, 'cota.estado_divergente');
END;

CREATE TABLE IF NOT EXISTS agentes_modelos_restricoes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    escopo_conta    TEXT NOT NULL DEFAULT 'pessoal' CHECK (escopo_conta IN ('pessoal', 'time')),
    dono_pessoa     TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    provedor        TEXT NOT NULL CHECK (length(provedor) BETWEEN 1 AND 48 AND provedor = lower(provedor)),
    conta_id        TEXT NOT NULL CHECK (length(conta_id) BETWEEN 1 AND 64)
                    REFERENCES agentes_contas(conta_id) ON DELETE CASCADE,
    grupo_cota      TEXT NOT NULL DEFAULT 'padrao'
                    CHECK (length(grupo_cota) BETWEEN 1 AND 48 AND grupo_cota = lower(grupo_cota)),
    modelo          TEXT NOT NULL CHECK (length(modelo) BETWEEN 1 AND 128),
    motivo          TEXT NOT NULL CHECK (motivo IN ('credito_aparte', 'limitado_modelo')),
    volta_em        INTEGER,
    medido_em       INTEGER NOT NULL,
    atualizado_em   INTEGER NOT NULL,
    CHECK ((escopo_conta = 'pessoal') = (dono_pessoa IS NOT NULL)),
    CHECK (motivo != 'limitado_modelo' OR volta_em IS NOT NULL),
    CHECK (motivo != 'credito_aparte' OR volta_em IS NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_ag_mod_rest_pessoal
    ON agentes_modelos_restricoes(dono_pessoa, provedor, conta_id, modelo)
    WHERE escopo_conta = 'pessoal';
CREATE UNIQUE INDEX IF NOT EXISTS uq_ag_mod_rest_time
    ON agentes_modelos_restricoes(provedor, conta_id, modelo)
    WHERE escopo_conta = 'time';
