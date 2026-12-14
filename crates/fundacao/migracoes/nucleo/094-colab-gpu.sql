-- 094 · Google Colab GPU/TPU efêmera no CorpPane.
-- Slot reservado pelo integrador (a coordenação): 093 = Caixa Paridade, 094 = Colab GPU (+ eventos 013).
--
-- Invariantes estruturais impostas no SQLite (fail-closed):
-- 1. Toda conta Colab é estritamente pessoal do titular (`escopo_conta = 'pessoal'`,
--    `quem_usa = 'dono'`), nunca compartilhada com o time nem com terceiros (ToS v6),
--    e bloqueada para contas `so_apps`.
-- 2. A credencial OAuth (`authorized_user`) mora cifrada no Cofre v2 (`chaves_cofre` com
--    `escopo = 'pessoal'`, `tipo = 'oauth'`, `uso = 'intermediado'`) e um gatilho em
--    `cofre_concessoes` proíbe concedê-la a outra pessoa ou funcionário.
-- 3. Multi-conta opera sob seleção explícita por `(dono_pessoa, area_id)` em
--    `colab_padroes_area`, sem tabela de fila/contingência nem rodízio automático.
-- 4. Todas as GPUs/TPUs (`CPU`, `T4`, `L4`, `G4`, `A100`, `H100`, `V5E1`, `V6E1`) são
--    liberadas direto para o titular sob tetos obrigatórios (`teto_total_s` +
--    `timeout_ocioso_s`) e rastreio de sessões/endpoints para reconciliação anti-órfão.

CREATE TABLE IF NOT EXISTS colab_contas (
    id                      TEXT PRIMARY KEY CHECK (id LIKE 'clb_%' AND length(id) BETWEEN 12 AND 64),
    escopo_conta            TEXT NOT NULL DEFAULT 'pessoal' CHECK (escopo_conta = 'pessoal'),
    quem_usa                TEXT NOT NULL DEFAULT 'dono' CHECK (quem_usa = 'dono'),
    dono_pessoa             TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    perfil_slug             TEXT NOT NULL CHECK (
                                length(perfil_slug) BETWEEN 1 AND 32
                                AND perfil_slug = lower(perfil_slug)
                                AND perfil_slug NOT GLOB '*[^a-z0-9_-]*'
                            ),
    apelido                 TEXT NOT NULL CHECK (
                                length(apelido) BETWEEN 1 AND 60
                                AND apelido NOT GLOB '*?@?*.?*'
                            ),
    area_id                 TEXT REFERENCES areas(id) ON DELETE SET NULL,
    chave_cofre_id          TEXT NOT NULL UNIQUE REFERENCES chaves_cofre(id) ON DELETE RESTRICT,
    identificacao_mascarada TEXT NOT NULL DEFAULT '' CHECK (
                                length(identificacao_mascarada) <= 64
                                AND (instr(identificacao_mascarada, '@') = 0
                                     OR instr(identificacao_mascarada, '•') > 0)
                            ),
    impressao_identidade    TEXT NOT NULL CHECK (length(impressao_identidade) = 64),
    estado                  TEXT NOT NULL DEFAULT 'ativa' CHECK (
                                estado IN ('ativa', 'login_vencido', 'pausada', 'erro', 'removendo')
                            ),
    motivo_estado           TEXT NOT NULL DEFAULT '' CHECK (length(motivo_estado) <= 120),
    usar_public_api         INTEGER NOT NULL DEFAULT 0 CHECK (usar_public_api IN (0, 1)),
    teto_padrao_min         INTEGER NOT NULL DEFAULT 30 CHECK (teto_padrao_min BETWEEN 1 AND 1440),
    timeout_ocioso_padrao_s INTEGER NOT NULL DEFAULT 120 CHECK (timeout_ocioso_padrao_s BETWEEN 10 AND 3600),
    max_sessoes_simultaneas INTEGER NOT NULL DEFAULT 2 CHECK (max_sessoes_simultaneas BETWEEN 1 AND 5),
    cu_saldo                REAL,
    cu_taxa_hora            REAL,
    cu_medido_em            INTEGER,
    ultima_conferencia_em   INTEGER,
    etag                    TEXT NOT NULL CHECK (length(etag) BETWEEN 8 AND 64),
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_colab_contas_dono_slug
    ON colab_contas(dono_pessoa, perfil_slug);
CREATE UNIQUE INDEX IF NOT EXISTS uq_colab_contas_dono_ident
    ON colab_contas(dono_pessoa, impressao_identidade) WHERE estado != 'removendo';
CREATE INDEX IF NOT EXISTS idx_colab_contas_dono_estado
    ON colab_contas(dono_pessoa, estado);

CREATE TRIGGER IF NOT EXISTS trg_colab_contas_chave_coerencia_ins
BEFORE INSERT ON colab_contas
WHEN NOT EXISTS (
    SELECT 1 FROM chaves_cofre c
     WHERE c.id = NEW.chave_cofre_id
       AND c.escopo = 'pessoal'
       AND c.dono_ou_app_id = NEW.dono_pessoa
       AND c.tipo = 'oauth'
       AND c.uso = 'intermediado'
)
BEGIN
    SELECT RAISE(ABORT, 'colab.chave_cofre_incompativel');
END;

CREATE TRIGGER IF NOT EXISTS trg_colab_contas_chave_coerencia_upd
BEFORE UPDATE OF dono_pessoa, chave_cofre_id ON colab_contas
WHEN NOT EXISTS (
    SELECT 1 FROM chaves_cofre c
     WHERE c.id = NEW.chave_cofre_id
       AND c.escopo = 'pessoal'
       AND c.dono_ou_app_id = NEW.dono_pessoa
       AND c.tipo = 'oauth'
       AND c.uso = 'intermediado'
)
BEGIN
    SELECT RAISE(ABORT, 'colab.chave_cofre_incompativel');
END;

CREATE TRIGGER IF NOT EXISTS trg_colab_contas_bloqueia_so_apps_ins
BEFORE INSERT ON colab_contas
WHEN EXISTS (
    SELECT 1 FROM auth_contas a
     WHERE a.pessoa = NEW.dono_pessoa
       AND a.escopo_acesso = 'so_apps'
)
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_colab_contas_bloqueia_so_apps_upd
BEFORE UPDATE OF dono_pessoa ON colab_contas
WHEN EXISTS (
    SELECT 1 FROM auth_contas a
     WHERE a.pessoa = NEW.dono_pessoa
       AND a.escopo_acesso = 'so_apps'
)
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_cofre_concessoes_bloqueia_colab_ins
BEFORE INSERT ON cofre_concessoes
WHEN EXISTS (
    SELECT 1 FROM colab_contas WHERE chave_cofre_id = NEW.chave_id
)
BEGIN
    SELECT RAISE(ABORT, 'colab.conta_estritamente_pessoal');
END;

CREATE TRIGGER IF NOT EXISTS trg_chaves_cofre_protege_colab_upd
BEFORE UPDATE OF escopo, dono_ou_app_id, tipo, uso ON chaves_cofre
WHEN EXISTS (SELECT 1 FROM colab_contas WHERE chave_cofre_id = NEW.id)
  AND NOT (
      NEW.escopo = 'pessoal'
      AND NEW.tipo = 'oauth'
      AND NEW.uso = 'intermediado'
      AND EXISTS (
          SELECT 1 FROM colab_contas
           WHERE chave_cofre_id = NEW.id
             AND dono_pessoa = NEW.dono_ou_app_id
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'colab.chave_cofre_incompativel');
END;

CREATE TABLE IF NOT EXISTS colab_padroes_area (
    dono_pessoa TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    area_id     TEXT NOT NULL CHECK (area_id = '*' OR length(area_id) BETWEEN 1 AND 64),
    conta_id    TEXT NOT NULL REFERENCES colab_contas(id) ON DELETE CASCADE,
    definido_em INTEGER NOT NULL,
    PRIMARY KEY (dono_pessoa, area_id)
);

CREATE INDEX IF NOT EXISTS idx_colab_padroes_conta
    ON colab_padroes_area(conta_id);

CREATE TRIGGER IF NOT EXISTS trg_colab_padroes_mesmo_dono_ins
BEFORE INSERT ON colab_padroes_area
WHEN NOT EXISTS (
    SELECT 1 FROM colab_contas c
     WHERE c.id = NEW.conta_id
       AND c.dono_pessoa = NEW.dono_pessoa
       AND c.estado != 'removendo'
)
BEGIN
    SELECT RAISE(ABORT, 'colab.padrao_dono_invalido');
END;

CREATE TRIGGER IF NOT EXISTS trg_colab_padroes_mesmo_dono_upd
BEFORE UPDATE OF dono_pessoa, conta_id ON colab_padroes_area
WHEN NOT EXISTS (
    SELECT 1 FROM colab_contas c
     WHERE c.id = NEW.conta_id
       AND c.dono_pessoa = NEW.dono_pessoa
       AND c.estado != 'removendo'
)
BEGIN
    SELECT RAISE(ABORT, 'colab.padrao_dono_invalido');
END;

CREATE TABLE IF NOT EXISTS colab_logins (
    login_id                TEXT PRIMARY KEY CHECK (login_id LIKE 'cll_%' AND length(login_id) BETWEEN 12 AND 64),
    dono_pessoa             TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    conta_id                TEXT REFERENCES colab_contas(id) ON DELETE CASCADE,
    finalidade              TEXT NOT NULL CHECK (finalidade IN ('conectar', 'reautenticar')),
    perfil_slug             TEXT NOT NULL CHECK (length(perfil_slug) BETWEEN 1 AND 32),
    apelido                 TEXT NOT NULL CHECK (length(apelido) BETWEEN 1 AND 60),
    area_id                 TEXT REFERENCES areas(id) ON DELETE SET NULL,
    teto_padrao_min         INTEGER NOT NULL DEFAULT 30 CHECK (teto_padrao_min BETWEEN 1 AND 1440),
    timeout_ocioso_padrao_s INTEGER NOT NULL DEFAULT 120 CHECK (timeout_ocioso_padrao_s BETWEEN 10 AND 3600),
    estado                  TEXT NOT NULL DEFAULT 'aguardando_pessoa' CHECK (
                                estado IN ('aguardando_pessoa', 'trocando_codigo', 'concluido', 'falhou', 'cancelado', 'expirado')
                            ),
    pkce_verifier_enc       TEXT NOT NULL DEFAULT '',
    state_sha256            TEXT NOT NULL CHECK (length(state_sha256) = 64),
    tentativas_codigo       INTEGER NOT NULL DEFAULT 0 CHECK (tentativas_codigo BETWEEN 0 AND 3),
    motivo_fim              TEXT NOT NULL DEFAULT '' CHECK (length(motivo_fim) <= 120),
    expira_em               INTEGER NOT NULL,
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_colab_logins_dono_expira
    ON colab_logins(dono_pessoa, expira_em);
CREATE INDEX IF NOT EXISTS idx_colab_logins_ativos_expira
    ON colab_logins(expira_em)
    WHERE estado IN ('aguardando_pessoa', 'trocando_codigo');

CREATE TABLE IF NOT EXISTS colab_execucoes (
    id               TEXT PRIMARY KEY CHECK (id LIKE 'cex_%' AND length(id) BETWEEN 12 AND 64),
    conta_id         TEXT NOT NULL REFERENCES colab_contas(id) ON DELETE RESTRICT,
    dono_pessoa      TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    area_id          TEXT REFERENCES areas(id) ON DELETE SET NULL,
    conversa_id      INTEGER,
    rotina_id        TEXT,
    origem           TEXT NOT NULL CHECK (origem IN ('mcp', 'codemode', 'rotina', 'api_humana')),
    sessao_colab     TEXT NOT NULL CHECK (length(sessao_colab) BETWEEN 4 AND 48),
    endpoint_remoto  TEXT NOT NULL DEFAULT '' CHECK (length(endpoint_remoto) <= 128),
    acelerador       TEXT NOT NULL CHECK (
                         acelerador IN ('CPU', 'T4', 'L4', 'G4', 'A100', 'H100', 'V5E1', 'V6E1')
                     ),
    high_mem         INTEGER NOT NULL DEFAULT 0 CHECK (high_mem IN (0, 1)),
    teto_total_s     INTEGER NOT NULL CHECK (teto_total_s BETWEEN 15 AND 86400),
    timeout_ocioso_s INTEGER NOT NULL CHECK (timeout_ocioso_s BETWEEN 10 AND 3600),
    script_sha256    TEXT NOT NULL CHECK (length(script_sha256) = 64),
    entradas_json    TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(entradas_json)),
    saidas_json      TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(saidas_json)),
    estado           TEXT NOT NULL DEFAULT 'alocando' CHECK (
                         estado IN (
                             'alocando', 'rodando', 'encerrando', 'concluida', 'falhou',
                             'timeout_total', 'timeout_ocioso', 'cancelada', 'login_vencido',
                             'orfa_encerrada'
                         )
                     ),
    codigo_saida     INTEGER,
    motivo_erro      TEXT NOT NULL DEFAULT '' CHECK (length(motivo_erro) <= 300),
    contaminada      INTEGER NOT NULL DEFAULT 0 CHECK (contaminada IN (0, 1)),
    iniciada_em      INTEGER NOT NULL,
    encerrada_em     INTEGER,
    atualizado_em    INTEGER NOT NULL,
    -- Mantida por último na linha para que consultas de metadados nunca percorram páginas de
    -- overflow de `saida_resumo` (até 24 KiB).
    saida_resumo     TEXT NOT NULL DEFAULT '' CHECK (length(CAST(saida_resumo AS BLOB)) <= 24576)
);

CREATE INDEX IF NOT EXISTS idx_colab_exec_dono_recente
    ON colab_execucoes(dono_pessoa, iniciada_em DESC);
CREATE INDEX IF NOT EXISTS idx_colab_exec_conta_ativas
    ON colab_execucoes(conta_id, estado, id, sessao_colab, endpoint_remoto, iniciada_em, teto_total_s)
    WHERE estado IN ('alocando', 'rodando', 'encerrando');
CREATE INDEX IF NOT EXISTS idx_colab_exec_encerrada_reconc
    ON colab_execucoes(encerrada_em, conta_id, estado, id, sessao_colab, endpoint_remoto, iniciada_em, teto_total_s)
    WHERE encerrada_em IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_colab_exec_atualizado_reconc
    ON colab_execucoes(atualizado_em, conta_id);
CREATE INDEX IF NOT EXISTS idx_colab_exec_endpoint
    ON colab_execucoes(endpoint_remoto)
    WHERE endpoint_remoto != '';
