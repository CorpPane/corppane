-- Migração consolidada dos cadernos de backend em nucleo.db (Onda de Integração I-1).
-- Cria os objetos próprios de CADERNO-3, 4, 6, 11, 7 e 5 que ainda não existiam em 046..050.
-- Tabela que já existe em 046..050 tem a forma oficial como cânone: nada aqui a recria.
-- Gerada a partir do DDL embutido de cada repositório (mesmo texto, mesma forma estrutural);
-- os testes cN_esquema_oficial.rs conferem a igualdade. Uma única ALTER TABLE (C5, uploads_sessoes).
-- Em banco já migrado, a guarda de forma (banco.rs, guardar_forma_migracao) aborta antes de
-- gravar qualquer coisa se algum destes objetos já existir em forma divergente.

-- =============================================================================
-- CADERNO-3 (login, áreas, ajudante) · fonte: crates/equipe/src/c3/repositorio.rs
-- =============================================================================

CREATE TABLE IF NOT EXISTS oidc_estados (
    state_hash              TEXT PRIMARY KEY CHECK (length(state_hash) = 64),
    nonce_hash              TEXT NOT NULL CHECK (length(nonce_hash) = 64),
    code_challenge_s256     TEXT NOT NULL CHECK (length(code_challenge_s256) BETWEEN 43 AND 128),
    metodo_pkce             TEXT NOT NULL DEFAULT 'S256' CHECK (metodo_pkce = 'S256'),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 300)
);

CREATE INDEX IF NOT EXISTS idx_oidc_estados_expira ON oidc_estados(expira_em);

-- =============================================================================
-- CADERNO-4 (hospedagem, apps, publicados) · fonte: crates/subir/src/c4/repositorio.rs
-- =============================================================================

-- Estado opcional da prévia HTML isolada (C4-33.3, <= 1 MiB). Dono: CADERNO-5 §8.1; dois escritores
-- (C5 e C4), então a forma oficial (migração consolidada) é a união das restrições dos dois cadernos:
-- FK de `pessoa` para `auth_contas`, `pasta_hash` sha256 hex e `expira_em > atualizado_em`.
CREATE TABLE IF NOT EXISTS arquivos_estado_previa (
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    pasta_hash          TEXT NOT NULL CHECK (length(pasta_hash) = 64),
    dados_blob          BLOB NOT NULL CHECK (length(dados_blob) <= 1048576),
    atualizado_em       INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    PRIMARY KEY (pessoa, area_id, pasta_hash),
    CHECK (expira_em > atualizado_em)
);

CREATE INDEX IF NOT EXISTS idx_previa_estado_exp ON arquivos_estado_previa(expira_em);

-- 1. Configuração global de hospedagem e dois domínios separados (A3, CM-16)
CREATE TABLE IF NOT EXISTS hospedagem_config (
    id                          INTEGER PRIMARY KEY CHECK (id = 1),
    dominio_portal              TEXT NOT NULL CHECK (length(dominio_portal) BETWEEN 3 AND 253 AND dominio_portal = lower(dominio_portal)),
    dominio_apps                TEXT NOT NULL DEFAULT '' CHECK (dominio_apps = lower(dominio_apps)),
    dominio_publicados          TEXT NOT NULL DEFAULT '' CHECK (dominio_publicados = lower(dominio_publicados)),
    modo_dev_loopback           INTEGER NOT NULL DEFAULT 0 CHECK (modo_dev_loopback IN (0, 1)),
    bilhete_ttl_s               INTEGER NOT NULL DEFAULT 45 CHECK (bilhete_ttl_s BETWEEN 30 AND 60),
    previa_isolada_habilitada   INTEGER NOT NULL DEFAULT 0 CHECK (previa_isolada_habilitada IN (0, 1)),
    previa_estado_habilitado    INTEGER NOT NULL DEFAULT 0 CHECK (previa_estado_habilitado IN (0, 1)),
    previa_segredo_enc          TEXT CHECK (previa_segredo_enc IS NULL OR previa_segredo_enc LIKE 'v2:%'),
    etag                        TEXT NOT NULL DEFAULT '',
    atualizado_em               INTEGER NOT NULL,
    CHECK (dominio_apps = '' OR (
        dominio_apps != dominio_portal
        AND dominio_apps NOT LIKE '%.' || dominio_portal
        AND dominio_portal NOT LIKE '%.' || dominio_apps
    )),
    CHECK (dominio_publicados = '' OR (
        dominio_publicados != dominio_portal
        AND dominio_publicados NOT LIKE '%.' || dominio_portal
        AND dominio_portal NOT LIKE '%.' || dominio_publicados
    )),
    CHECK (dominio_apps = '' OR dominio_publicados = '' OR (
        dominio_apps != dominio_publicados
        AND dominio_apps NOT LIKE '%.' || dominio_publicados
        AND dominio_publicados NOT LIKE '%.' || dominio_apps
    )),
    CHECK (previa_isolada_habilitada = 0 OR (dominio_publicados != '' AND previa_segredo_enc IS NOT NULL)),
    CHECK (previa_estado_habilitado = 0 OR previa_isolada_habilitada = 1)
);

-- 2. Catálogo e estado operacional de apps hospedados (nucleo-app.json)
CREATE TABLE IF NOT EXISTS apps_hospedados (
    slug                        TEXT PRIMARY KEY
                                CHECK (
                                    length(slug) BETWEEN 1 AND 32
                                    AND slug NOT GLOB '*[^a-z0-9-]*'
                                    AND substr(slug, 1, 1) != '-'
                                    AND substr(slug, -1, 1) != '-'
                                    AND slug NOT IN ('portal', 'api', 'auth', 'www', 'previas')
                                    AND slug NOT LIKE 'pv%'
                                ),
    titulo                      TEXT NOT NULL CHECK (length(titulo) BETWEEN 1 AND 60),
    descricao                   TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 240),
    area_id                     TEXT REFERENCES areas(id) ON DELETE RESTRICT,
    pasta_rel                   TEXT NOT NULL
                                CHECK (pasta_rel != '' AND substr(pasta_rel, 1, 1) != '/' AND instr(pasta_rel, '..') = 0 AND instr(pasta_rel, '\') = 0),
    visibilidade_areas          TEXT NOT NULL DEFAULT 'area_origem'
                                CHECK (visibilidade_areas IN ('area_origem', 'todas_areas', 'explicita')),
    suporta_areas               INTEGER NOT NULL DEFAULT 0 CHECK (suporta_areas IN (0, 1)),
    acesso_padrao               TEXT NOT NULL DEFAULT 'area'
                                CHECK (acesso_padrao IN ('area', 'todos_completos', 'somente_admins', 'lista_explicita')),
    papeis_json                 TEXT NOT NULL DEFAULT '["administrador","operador","leitura"]',
    transporte_tipo             TEXT NOT NULL DEFAULT 'tcp_loopback'
                                CHECK (transporte_tipo IN ('tcp_loopback', 'uds')),
    porta_local                 INTEGER UNIQUE CHECK (porta_local IS NULL OR porta_local BETWEEN 1024 AND 65535),
    socket_nome                 TEXT CHECK (socket_nome IS NULL OR (length(socket_nome) BETWEEN 5 AND 64 AND instr(socket_nome, '/') = 0 AND instr(socket_nome, '..') = 0)),
    saude_caminho               TEXT NOT NULL DEFAULT '/saude' CHECK (substr(saude_caminho, 1, 1) = '/'),
    saude_timeout_s             INTEGER NOT NULL DEFAULT 60 CHECK (saude_timeout_s BETWEEN 5 AND 60),
    websocket_habilitado        INTEGER NOT NULL DEFAULT 0 CHECK (websocket_habilitado IN (0, 1)),
    palco_permitido_manifesto   INTEGER NOT NULL DEFAULT 0 CHECK (palco_permitido_manifesto IN (0, 1)),
    palco_liberado              INTEGER NOT NULL DEFAULT 0 CHECK (palco_liberado IN (0, 1)),
    cartoes_prefixos_json       TEXT NOT NULL DEFAULT '[]',
    rotas_publicas_json         TEXT NOT NULL DEFAULT '[]',
    coop_popups                 INTEGER NOT NULL DEFAULT 0 CHECK (coop_popups IN (0, 1)),
    cookies_proprios_json       TEXT NOT NULL DEFAULT '[]',
    pacotes_sistema_json        TEXT NOT NULL DEFAULT '[]',
    chaves_declaradas_json      TEXT NOT NULL DEFAULT '[]',
    memoria_max_mb              INTEGER NOT NULL DEFAULT 512 CHECK (memoria_max_mb BETWEEN 64 AND 4096),
    cpu_quota_pct               INTEGER NOT NULL DEFAULT 50 CHECK (cpu_quota_pct BETWEEN 10 AND 400),
    tarefas_max                 INTEGER NOT NULL DEFAULT 128 CHECK (tarefas_max BETWEEN 16 AND 512),
    dados_compartilhados_area   INTEGER NOT NULL DEFAULT 1 CHECK (dados_compartilhados_area IN (0, 1)),
    mcp_habilitado              INTEGER NOT NULL DEFAULT 0 CHECK (mcp_habilitado IN (0, 1)),
    mcp_caminho                 TEXT CHECK (mcp_caminho IS NULL OR substr(mcp_caminho, 1, 1) = '/'),
    mcp_instrucoes_rel          TEXT,
    segredo_hmac_enc            TEXT NOT NULL CHECK (segredo_hmac_enc LIKE 'v2:%'),
    versao_ativa                INTEGER NOT NULL DEFAULT 0 CHECK (versao_ativa >= 0),
    estado                      TEXT NOT NULL DEFAULT 'rascunho'
                                CHECK (estado IN ('rascunho', 'publicando', 'no_ar', 'parado', 'erro', 'arquivado')),
    erro_sanitizado             TEXT NOT NULL DEFAULT '',
    icone_rel                   TEXT,
    publicado_por               TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    publicado_em                INTEGER,
    dados_retidos_ate           INTEGER,
    criado_em                   INTEGER NOT NULL,
    atualizado_em               INTEGER NOT NULL,
    etag                        TEXT NOT NULL DEFAULT '',
    CHECK ((transporte_tipo = 'tcp_loopback' AND porta_local IS NOT NULL)
        OR (transporte_tipo = 'uds' AND socket_nome IS NOT NULL)),
    CHECK (palco_liberado = 0 OR palco_permitido_manifesto = 1),
    CHECK (mcp_habilitado = 0 OR mcp_caminho IS NOT NULL),
    CHECK (
        instr(lower(cartoes_prefixos_json), '/_nucleo') = 0
        AND instr(replace(replace(replace(replace(lower(cartoes_prefixos_json), ' ', ''), char(9), ''), char(10), ''), char(13), ''), '"/"') = 0
    ),
    CHECK (
        instr(lower(rotas_publicas_json), '/_nucleo') = 0
        AND instr(replace(replace(replace(replace(lower(rotas_publicas_json), ' ', ''), char(9), ''), char(10), ''), char(13), ''), '"/"') = 0
        AND instr(replace(replace(replace(replace(lower(rotas_publicas_json), ' ', ''), char(9), ''), char(10), ''), char(13), ''), '"/api"') = 0
        AND instr(replace(replace(replace(replace(lower(rotas_publicas_json), ' ', ''), char(9), ''), char(10), ''), char(13), ''), '"/api/"') = 0
    )
);

CREATE INDEX IF NOT EXISTS idx_apps_hosp_estado ON apps_hospedados(estado, slug);

CREATE INDEX IF NOT EXISTS idx_apps_hosp_area   ON apps_hospedados(area_id, estado);

-- 3. Histórico imutável de publicações e rollbacks de apps (APP-43, APP-44)
CREATE TABLE IF NOT EXISTS apps_publicacoes (
    id                      TEXT PRIMARY KEY,
    app_slug                TEXT NOT NULL REFERENCES apps_hospedados(slug) ON DELETE CASCADE,
    versao_num              INTEGER NOT NULL CHECK (versao_num >= 1),
    estado                  TEXT NOT NULL CHECK (estado IN ('publicando', 'ok', 'rollback', 'erro')),
    manifesto_sha256        TEXT NOT NULL CHECK (length(manifesto_sha256) = 64),
    manifesto_json          TEXT NOT NULL,
    chaves_faltantes_json   TEXT NOT NULL DEFAULT '[]',
    ajudante_op_id          TEXT,
    iniciado_por            TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    iniciado_em             INTEGER NOT NULL,
    concluido_em            INTEGER,
    duracao_ms              INTEGER CHECK (duracao_ms IS NULL OR duracao_ms >= 0),
    motivo_sanitizado       TEXT NOT NULL DEFAULT '',
    cauda_log_sanitizada    TEXT NOT NULL DEFAULT '' CHECK (length(cauda_log_sanitizada) <= 16384),
    UNIQUE (app_slug, versao_num)
);

CREATE INDEX IF NOT EXISTS idx_apps_pub_slug_inicio ON apps_publicacoes(app_slug, iniciado_em DESC);

-- 4. Confirmação dupla em 2 passos para remoção de app (TTL <= 15 min, APP-46)
CREATE TABLE IF NOT EXISTS apps_despublicacao_confirmacoes (
    codigo_hash             TEXT PRIMARY KEY CHECK (length(codigo_hash) = 64),
    app_slug                TEXT NOT NULL REFERENCES apps_hospedados(slug) ON DELETE CASCADE,
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    apagar_dados            INTEGER NOT NULL DEFAULT 0 CHECK (apagar_dados IN (0, 1)),
    resumo_json             TEXT NOT NULL DEFAULT '{}',
    desafio_n3_hash_passo1  TEXT CHECK (desafio_n3_hash_passo1 IS NULL OR length(desafio_n3_hash_passo1) = 64),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 900)
);

CREATE INDEX IF NOT EXISTS idx_apps_despub_exp ON apps_despublicacao_confirmacoes(expira_em);

-- 5. Papéis customizados opcionais por app e pessoa (APP-18)
CREATE TABLE IF NOT EXISTS apps_papeis_pessoa (
    app_slug                TEXT NOT NULL REFERENCES apps_hospedados(slug) ON DELETE CASCADE,
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    papel_custom            TEXT NOT NULL CHECK (length(papel_custom) BETWEEN 2 AND 32 AND papel_custom = lower(papel_custom) AND papel_custom != 'sem_acesso'),
    atualizado_por          TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    atualizado_em           INTEGER NOT NULL,
    PRIMARY KEY (app_slug, pessoa)
);

CREATE INDEX IF NOT EXISTS idx_apps_papeis_pessoa ON apps_papeis_pessoa(pessoa);

CREATE TRIGGER IF NOT EXISTS trg_apps_papeis_coerencia_ins
BEFORE INSERT ON apps_papeis_pessoa
WHEN EXISTS (
    SELECT 1 FROM pessoas_apps_acesso p
     WHERE p.pessoa = NEW.pessoa AND p.app_slug = NEW.app_slug AND p.papel_app = 'sem_acesso'
) OR (
    EXISTS (SELECT 1 FROM auth_contas c WHERE c.pessoa = NEW.pessoa AND c.escopo_acesso = 'so_apps')
    AND NOT EXISTS (
        SELECT 1 FROM pessoas_apps_acesso p
         WHERE p.pessoa = NEW.pessoa AND p.app_slug = NEW.app_slug AND p.papel_app != 'sem_acesso'
    )
)
BEGIN
    SELECT RAISE(ABORT, 'app.papel_custom_bloqueado');
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_papeis_coerencia_upd
BEFORE UPDATE OF app_slug, pessoa, papel_custom ON apps_papeis_pessoa
WHEN EXISTS (
    SELECT 1 FROM pessoas_apps_acesso p
     WHERE p.pessoa = NEW.pessoa AND p.app_slug = NEW.app_slug AND p.papel_app = 'sem_acesso'
) OR (
    EXISTS (SELECT 1 FROM auth_contas c WHERE c.pessoa = NEW.pessoa AND c.escopo_acesso = 'so_apps')
    AND NOT EXISTS (
        SELECT 1 FROM pessoas_apps_acesso p
         WHERE p.pessoa = NEW.pessoa AND p.app_slug = NEW.app_slug AND p.papel_app != 'sem_acesso'
    )
)
BEGIN
    SELECT RAISE(ABORT, 'app.papel_custom_bloqueado');
END;

CREATE TRIGGER IF NOT EXISTS trg_pessoas_apps_limpa_papel_custom_ins
AFTER INSERT ON pessoas_apps_acesso
WHEN NEW.papel_app = 'sem_acesso'
BEGIN
    DELETE FROM apps_papeis_pessoa
     WHERE app_slug = NEW.app_slug
       AND pessoa = NEW.pessoa;
END;

CREATE TRIGGER IF NOT EXISTS trg_pessoas_apps_limpa_papel_custom_upd
AFTER UPDATE OF papel_app ON pessoas_apps_acesso
WHEN NEW.papel_app = 'sem_acesso'
BEGIN
    DELETE FROM apps_papeis_pessoa
     WHERE app_slug = NEW.app_slug
       AND pessoa = NEW.pessoa;
END;

CREATE TRIGGER IF NOT EXISTS trg_pessoas_apps_limpa_papel_custom_del
AFTER DELETE ON pessoas_apps_acesso
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    DELETE FROM apps_papeis_pessoa
     WHERE app_slug = OLD.app_slug
       AND pessoa = OLD.pessoa;
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_so_apps_limpa_papel_custom
AFTER UPDATE OF escopo_acesso ON auth_contas
WHEN NEW.escopo_acesso = 'so_apps'
BEGIN
    DELETE FROM apps_papeis_pessoa
     WHERE pessoa = NEW.pessoa
       AND NOT EXISTS (
           SELECT 1 FROM pessoas_apps_acesso p
            WHERE p.pessoa = apps_papeis_pessoa.pessoa
              AND p.app_slug = apps_papeis_pessoa.app_slug
              AND p.papel_app != 'sem_acesso'
       );
END;

-- 6. Atalhos externos e páginas estáticas (teto 100 por instalação, APP-05 / APP-56)
CREATE TABLE IF NOT EXISTS apps_atalhos (
    id                      TEXT PRIMARY KEY,
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 60),
    descricao               TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 240),
    tipo                    TEXT NOT NULL CHECK (tipo IN ('pagina_estatica', 'url_externa')),
    destino                 TEXT NOT NULL CHECK (length(destino) BETWEEN 1 AND 1024),
    icone_rel               TEXT,
    ordem                   INTEGER NOT NULL DEFAULT 0,
    criado_por              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    CHECK (tipo != 'url_externa' OR (destino LIKE 'https://%' AND instr(destino, '@') = 0)),
    CHECK (tipo != 'pagina_estatica' OR (substr(destino, 1, 1) != '/' AND instr(destino, '..') = 0 AND instr(destino, '\') = 0))
);

CREATE TRIGGER IF NOT EXISTS trg_apps_atalhos_limite_100
BEFORE INSERT ON apps_atalhos
WHEN NOT EXISTS (SELECT 1 FROM apps_atalhos WHERE id = NEW.id)
 AND (SELECT COUNT(*) FROM apps_atalhos) >= 100
BEGIN
    SELECT RAISE(ABORT, 'app.limite_atalhos');
END;

-- 7. Serviços cadastrados manualmente fora do padrão (APP-55)
CREATE TABLE IF NOT EXISTS apps_manuais (
    slug                    TEXT PRIMARY KEY
                            CHECK (
                                length(slug) BETWEEN 1 AND 32
                                AND slug NOT GLOB '*[^a-z0-9-]*'
                                AND substr(slug, 1, 1) != '-'
                                AND substr(slug, -1, 1) != '-'
                                AND slug NOT IN ('portal', 'api', 'auth', 'www', 'previas')
                                AND slug NOT LIKE 'pv%'
                            ),
    titulo                  TEXT NOT NULL CHECK (length(titulo) BETWEEN 1 AND 60),
    descricao               TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 240),
    upstream_url            TEXT NOT NULL
                            CHECK (
                                upstream_url LIKE 'unix://%'
                                OR (
                                    upstream_url LIKE 'http://127.0.0.1:%'
                                    AND CAST(substr(upstream_url, 18) AS INTEGER) BETWEEN 1024 AND 65535
                                    AND (
                                        upstream_url = 'http://127.0.0.1:' || CAST(substr(upstream_url, 18) AS INTEGER)
                                        OR upstream_url LIKE 'http://127.0.0.1:' || CAST(substr(upstream_url, 18) AS INTEGER) || '/%'
                                    )
                                )
                            ),
    strip_prefix            INTEGER NOT NULL DEFAULT 0 CHECK (strip_prefix IN (0, 1)),
    acesso_padrao           TEXT NOT NULL DEFAULT 'somente_admins'
                            CHECK (acesso_padrao IN ('todos_completos', 'somente_admins', 'lista_explicita')),
    segredo_hmac_enc        TEXT CHECK (segredo_hmac_enc IS NULL OR segredo_hmac_enc LIKE 'v2:%'),
    websocket_habilitado    INTEGER NOT NULL DEFAULT 0 CHECK (websocket_habilitado IN (0, 1)),
    ativo                   INTEGER NOT NULL DEFAULT 1 CHECK (ativo IN (0, 1)),
    atualizado_em           INTEGER NOT NULL
);

-- 8. Apps fixados por pessoa (APP-02 — apps_hospedados e apps_manuais)
CREATE TABLE IF NOT EXISTS apps_fixados_pessoa (
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    app_slug                TEXT NOT NULL
                            CHECK (
                                length(app_slug) BETWEEN 1 AND 32
                                AND app_slug NOT GLOB '*[^a-z0-9-]*'
                                AND substr(app_slug, 1, 1) != '-'
                                AND substr(app_slug, -1, 1) != '-'
                            ),
    ordem                   INTEGER NOT NULL CHECK (ordem >= 0),
    atualizado_em           INTEGER NOT NULL,
    PRIMARY KEY (pessoa, app_slug)
);

CREATE INDEX IF NOT EXISTS idx_apps_fixados_ordem ON apps_fixados_pessoa(pessoa, ordem);

CREATE TRIGGER IF NOT EXISTS trg_apps_fixados_slug_valido_ins
BEFORE INSERT ON apps_fixados_pessoa
WHEN NOT EXISTS (SELECT 1 FROM apps_hospedados WHERE slug = NEW.app_slug)
 AND NOT EXISTS (SELECT 1 FROM apps_manuais WHERE slug = NEW.app_slug)
BEGIN
    SELECT RAISE(ABORT, 'app.slug_inexistente');
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_fixados_slug_valido_upd
BEFORE UPDATE OF app_slug ON apps_fixados_pessoa
WHEN NOT EXISTS (SELECT 1 FROM apps_hospedados WHERE slug = NEW.app_slug)
 AND NOT EXISTS (SELECT 1 FROM apps_manuais WHERE slug = NEW.app_slug)
BEGIN
    SELECT RAISE(ABORT, 'app.slug_inexistente');
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_hospedados_limpa_fixados
AFTER DELETE ON apps_hospedados
BEGIN
    DELETE FROM apps_fixados_pessoa WHERE app_slug = OLD.slug;
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_manuais_limpa_fixados
AFTER DELETE ON apps_manuais
BEGIN
    DELETE FROM apps_fixados_pessoa WHERE app_slug = OLD.slug;
END;

-- 10. Sessões nos hosts isolados (__Host-app_<slug>, __Host-pub_<slug>, __Host-previa_<id>)
CREATE TABLE IF NOT EXISTS apps_sessoes (
    sessao_hash             TEXT PRIMARY KEY CHECK (length(sessao_hash) = 64),
    tipo_alvo               TEXT NOT NULL CHECK (tipo_alvo IN ('app', 'publicado', 'previa_isolada')),
    alvo_slug               TEXT NOT NULL CHECK (length(alvo_slug) BETWEEN 1 AND 64),
    host_exato              TEXT NOT NULL CHECK (length(host_exato) BETWEEN 3 AND 253 AND host_exato = lower(host_exato)),
    pessoa                  TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    origem_tipo             TEXT NOT NULL CHECK (origem_tipo IN ('web', 'aparelho', 'senha_pub')),
    sessao_origem_ref       TEXT NOT NULL DEFAULT '',
    modo_embutido           INTEGER NOT NULL DEFAULT 0 CHECK (modo_embutido IN (0, 1)),
    area_previa_id          TEXT REFERENCES areas(id) ON DELETE CASCADE,
    pasta_previa_rel        TEXT,
    versao_seguranca        INTEGER NOT NULL DEFAULT 1 CHECK (versao_seguranca >= 1),
    epoca_aparelhos         INTEGER NOT NULL DEFAULT 1 CHECK (epoca_aparelhos >= 1),
    epoca_seguranca_global  INTEGER NOT NULL DEFAULT 1 CHECK (epoca_seguranca_global >= 1),
    versao_senha_pub        INTEGER CHECK (versao_senha_pub IS NULL OR versao_senha_pub >= 1),
    criado_em               INTEGER NOT NULL,
    ultimo_uso_em           INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    revogada_em             INTEGER,
    CHECK (tipo_alvo = 'app' OR modo_embutido = 0),
    CHECK (origem_tipo = 'senha_pub' OR (pessoa IS NOT NULL AND sessao_origem_ref != '')),
    CHECK (origem_tipo != 'senha_pub' OR (tipo_alvo = 'publicado' AND pessoa IS NULL AND versao_senha_pub IS NOT NULL)),
    CHECK (tipo_alvo != 'previa_isolada' OR (area_previa_id IS NOT NULL AND pasta_previa_rel IS NOT NULL AND expira_em <= criado_em + 43200)),
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 1209600)
);

CREATE INDEX IF NOT EXISTS idx_apps_sess_pessoa ON apps_sessoes(pessoa, tipo_alvo, alvo_slug, revogada_em);

CREATE INDEX IF NOT EXISTS idx_apps_sess_origem ON apps_sessoes(origem_tipo, sessao_origem_ref, revogada_em);

CREATE INDEX IF NOT EXISTS idx_apps_sess_expira ON apps_sessoes(expira_em);

-- 11. Rascunhos criados pela ponte POST /_nucleo/ponte/rascunho (TTL <= 10 min, uso único, <= 16 KiB UTF-8)
CREATE TABLE IF NOT EXISTS apps_rascunhos (
    id                      TEXT PRIMARY KEY CHECK (length(id) >= 32),
    app_slug                TEXT NOT NULL REFERENCES apps_hospedados(slug) ON DELETE CASCADE,
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    texto                   TEXT NOT NULL CHECK (length(CAST(texto AS BLOB)) BETWEEN 1 AND 16384),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER,
    conversa_destino_id     TEXT,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 600)
);

CREATE INDEX IF NOT EXISTS idx_apps_rasc_pessoa_app ON apps_rascunhos(pessoa, app_slug, criado_em);

CREATE INDEX IF NOT EXISTS idx_apps_rasc_expira     ON apps_rascunhos(expira_em);

-- 12. Vínculos de ferramentas MCP de app por conversa (<= 5 ativos não vencidos/conversa, TTL 12 h, APP-31)
CREATE TABLE IF NOT EXISTS apps_mcp_vinculos (
    sessao_id               TEXT NOT NULL CHECK (length(sessao_id) BETWEEN 1 AND 128),
    app_slug                TEXT NOT NULL REFERENCES apps_hospedados(slug) ON DELETE CASCADE,
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    token_sessao_hash       TEXT NOT NULL UNIQUE CHECK (length(token_sessao_hash) = 64),
    instrucoes_injetadas    INTEGER NOT NULL DEFAULT 0 CHECK (instrucoes_injetadas IN (0, 1)),
    criado_em               INTEGER NOT NULL,
    renovado_em             INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    revogado_em             INTEGER,
    PRIMARY KEY (sessao_id, app_slug),
    CHECK (expira_em > renovado_em AND expira_em <= renovado_em + 43200)
);

CREATE INDEX IF NOT EXISTS idx_apps_mcp_expira ON apps_mcp_vinculos(expira_em);

CREATE TRIGGER IF NOT EXISTS trg_apps_mcp_limite_5
BEFORE INSERT ON apps_mcp_vinculos
WHEN NEW.revogado_em IS NULL
 AND NOT EXISTS (
     SELECT 1 FROM apps_mcp_vinculos
      WHERE sessao_id = NEW.sessao_id AND app_slug = NEW.app_slug
 )
 AND (SELECT COUNT(*) FROM apps_mcp_vinculos
       WHERE sessao_id = NEW.sessao_id
         AND revogado_em IS NULL
         AND expira_em > NEW.renovado_em) >= 5
BEGIN
    SELECT RAISE(ABORT, 'app.limite_mcp_conversa');
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_mcp_limite_5_upd
BEFORE UPDATE OF revogado_em, sessao_id, expira_em, renovado_em ON apps_mcp_vinculos
WHEN NEW.revogado_em IS NULL
 AND (
     OLD.revogado_em IS NOT NULL
     OR NEW.sessao_id != OLD.sessao_id
     OR OLD.expira_em <= NEW.renovado_em
 )
 AND (SELECT COUNT(*) FROM apps_mcp_vinculos
       WHERE sessao_id = NEW.sessao_id
         AND revogado_em IS NULL
         AND expira_em > NEW.renovado_em
         AND NOT (sessao_id = OLD.sessao_id AND app_slug = OLD.app_slug)) >= 5
BEGIN
    SELECT RAISE(ABORT, 'app.limite_mcp_conversa');
END;

-- 13. Anti-replay e janela de taxa (60/h, retenção >= 3600 s) para avisos assinados de app (APP-36)
CREATE TABLE IF NOT EXISTS apps_avisos_nonces (
    app_slug                TEXT NOT NULL REFERENCES apps_hospedados(slug) ON DELETE CASCADE,
    nonce_hash              TEXT NOT NULL CHECK (length(nonce_hash) = 64),
    assunto_id              TEXT,
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    PRIMARY KEY (app_slug, nonce_hash),
    CHECK (expira_em >= criado_em + 3600)
);

CREATE INDEX IF NOT EXISTS idx_apps_av_nonces_taxa   ON apps_avisos_nonces(app_slug, criado_em);

CREATE INDEX IF NOT EXISTS idx_apps_av_nonces_expira ON apps_avisos_nonces(expira_em);

-- 14. Catálogo de Publicados (modos foto, aovivo, docker e porta — PUB-01..19, EP11-03)
CREATE TABLE IF NOT EXISTS publicados (
    slug                        TEXT PRIMARY KEY
                                CHECK (
                                    length(slug) BETWEEN 1 AND 41
                                    AND slug NOT GLOB '*[^a-z0-9-]*'
                                    AND substr(slug, 1, 1) != '-'
                                    AND substr(slug, -1, 1) != '-'
                                    AND slug NOT IN ('portal', 'api', 'auth', 'www', 'previas')
                                    AND slug NOT LIKE 'pv%'
                                ),
    titulo                      TEXT NOT NULL CHECK (length(titulo) BETWEEN 1 AND 80),
    descricao                   TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 300),
    modo                        TEXT NOT NULL CHECK (modo IN ('foto', 'aovivo', 'docker', 'porta')),
    area_id                     TEXT NOT NULL REFERENCES areas(id) ON DELETE RESTRICT,
    origem_rel                  TEXT NOT NULL
                                CHECK (
                                    origem_rel != ''
                                    AND origem_rel != '.'
                                    AND substr(origem_rel, 1, 1) != '/'
                                    AND substr(origem_rel, 1, 2) != './'
                                    AND substr(origem_rel, 1, 3) != '../'
                                    AND instr(origem_rel, '..') = 0
                                    AND instr(origem_rel, '/./') = 0
                                    AND substr(origem_rel, -2) != '/.'
                                    AND instr(origem_rel, '\') = 0
                                ),
    arquivos_permitidos_json    TEXT NOT NULL DEFAULT '[]',
    itens_qtd                   INTEGER NOT NULL DEFAULT 1 CHECK (itens_qtd >= 0),
    tamanho_total_bytes         INTEGER NOT NULL DEFAULT 0 CHECK (tamanho_total_bytes >= 0),
    visibilidade                TEXT NOT NULL DEFAULT 'time'
                                CHECK (visibilidade IN ('time', 'senha', 'publico')),
    senha_hash                  TEXT CHECK (senha_hash IS NULL OR senha_hash LIKE '$argon2id$v=19$%'),
    versao_senha                INTEGER NOT NULL DEFAULT 1 CHECK (versao_senha >= 1),
    dominio_proprio             TEXT UNIQUE
                                CHECK (dominio_proprio IS NULL OR (length(dominio_proprio) BETWEEN 4 AND 253 AND dominio_proprio = lower(dominio_proprio) AND instr(dominio_proprio, '/') = 0 AND instr(dominio_proprio, ':') = 0)),
    dominio_tls_estado          TEXT NOT NULL DEFAULT 'nenhum'
                                CHECK (dominio_tls_estado IN ('nenhum', 'pendente_dns', 'ativo', 'erro')),
    porta_local                 INTEGER UNIQUE CHECK (porta_local IS NULL OR porta_local BETWEEN 1024 AND 65535),
    container_nome              TEXT,
    memoria_max_mb              INTEGER NOT NULL DEFAULT 512 CHECK (memoria_max_mb BETWEEN 64 AND 4096),
    cpu_quota_pct               INTEGER NOT NULL DEFAULT 100 CHECK (cpu_quota_pct BETWEEN 10 AND 400),
    hibernar_inativo            INTEGER NOT NULL DEFAULT 1 CHECK (hibernar_inativo IN (0, 1)),
    permitir_indexacao          INTEGER NOT NULL DEFAULT 0 CHECK (permitir_indexacao IN (0, 1)),
    permitir_embed_midia        INTEGER NOT NULL DEFAULT 0 CHECK (permitir_embed_midia IN (0, 1)),
    estado                      TEXT NOT NULL DEFAULT 'ativo'
                                CHECK (estado IN ('ativo', 'desligado', 'hibernado', 'erro_manifesto', 'orfao')),
    origem_sha256               TEXT NOT NULL DEFAULT '',
    origem_alterada             INTEGER NOT NULL DEFAULT 0 CHECK (origem_alterada IN (0, 1)),
    config_hash_sha256          TEXT NOT NULL CHECK (length(config_hash_sha256) = 64),
    aprovacao_hash_sha256       TEXT CHECK (aprovacao_hash_sha256 IS NULL OR length(aprovacao_hash_sha256) = 64),
    liberado_por                TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    liberado_em                 INTEGER,
    criado_por                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    ultimo_acesso_em            INTEGER,
    acessos_total               INTEGER NOT NULL DEFAULT 0 CHECK (acessos_total >= 0),
    erro_sanitizado             TEXT NOT NULL DEFAULT '',
    criado_em                   INTEGER NOT NULL,
    atualizado_em               INTEGER NOT NULL,
    etag                        TEXT NOT NULL DEFAULT '',
    CHECK (modo != 'foto' OR (itens_qtd <= 200 AND tamanho_total_bytes <= 52428800)),
    CHECK (modo != 'aovivo' OR (instr(origem_rel, '/') > 0 AND origem_rel NOT LIKE './%' AND origem_rel NOT LIKE '../%')),
    CHECK (modo != 'docker' OR (porta_local IS NOT NULL AND container_nome IS NOT NULL AND container_nome != '')),
    CHECK (modo != 'porta' OR (porta_local IS NOT NULL AND container_nome IS NULL)),
    CHECK (visibilidade != 'senha' OR senha_hash IS NOT NULL),
    CHECK (permitir_embed_midia = 0 OR visibilidade = 'publico'),
    CHECK (permitir_indexacao = 0 OR visibilidade = 'publico'),
    CHECK (dominio_proprio IS NOT NULL OR dominio_tls_estado = 'nenhum'),
    CHECK (aprovacao_hash_sha256 IS NULL OR aprovacao_hash_sha256 = config_hash_sha256),
    CHECK ((aprovacao_hash_sha256 IS NULL) = (liberado_por IS NULL) AND (aprovacao_hash_sha256 IS NULL) = (liberado_em IS NULL))
);

CREATE INDEX IF NOT EXISTS idx_publicados_area_estado ON publicados(area_id, estado);

CREATE INDEX IF NOT EXISTS idx_publicados_hibernar    ON publicados(modo, estado, hibernar_inativo, ultimo_acesso_em);

CREATE TRIGGER IF NOT EXISTS trg_publicados_dominio_nao_interno_ins
BEFORE INSERT ON publicados
WHEN NEW.dominio_proprio IS NOT NULL
 AND EXISTS (
     SELECT 1 FROM hospedagem_config h
      WHERE NEW.dominio_proprio = h.dominio_portal
         OR NEW.dominio_proprio LIKE '%.' || h.dominio_portal
         OR h.dominio_portal LIKE '%.' || NEW.dominio_proprio
         OR (h.dominio_apps != '' AND (
             NEW.dominio_proprio = h.dominio_apps
             OR NEW.dominio_proprio LIKE '%.' || h.dominio_apps
             OR h.dominio_apps LIKE '%.' || NEW.dominio_proprio
         ))
         OR (h.dominio_publicados != '' AND (
             NEW.dominio_proprio = h.dominio_publicados
             OR NEW.dominio_proprio LIKE '%.' || h.dominio_publicados
             OR h.dominio_publicados LIKE '%.' || NEW.dominio_proprio
         ))
 )
BEGIN
    SELECT RAISE(ABORT, 'publicado.dominio_reservado');
END;

CREATE TRIGGER IF NOT EXISTS trg_publicados_dominio_nao_interno_upd
BEFORE UPDATE OF dominio_proprio ON publicados
WHEN NEW.dominio_proprio IS NOT NULL
 AND EXISTS (
     SELECT 1 FROM hospedagem_config h
      WHERE NEW.dominio_proprio = h.dominio_portal
         OR NEW.dominio_proprio LIKE '%.' || h.dominio_portal
         OR h.dominio_portal LIKE '%.' || NEW.dominio_proprio
         OR (h.dominio_apps != '' AND (
             NEW.dominio_proprio = h.dominio_apps
             OR NEW.dominio_proprio LIKE '%.' || h.dominio_apps
             OR h.dominio_apps LIKE '%.' || NEW.dominio_proprio
         ))
         OR (h.dominio_publicados != '' AND (
             NEW.dominio_proprio = h.dominio_publicados
             OR NEW.dominio_proprio LIKE '%.' || h.dominio_publicados
             OR h.dominio_publicados LIKE '%.' || NEW.dominio_proprio
         ))
 )
BEGIN
    SELECT RAISE(ABORT, 'publicado.dominio_reservado');
END;

CREATE TRIGGER IF NOT EXISTS trg_hospedagem_config_sem_colisao_pub_ins
BEFORE INSERT ON hospedagem_config
WHEN EXISTS (
    SELECT 1 FROM publicados p
     WHERE p.dominio_proprio IS NOT NULL
       AND (
           p.dominio_proprio = NEW.dominio_portal
           OR p.dominio_proprio LIKE '%.' || NEW.dominio_portal
           OR NEW.dominio_portal LIKE '%.' || p.dominio_proprio
           OR (NEW.dominio_apps != '' AND (
               p.dominio_proprio = NEW.dominio_apps
               OR p.dominio_proprio LIKE '%.' || NEW.dominio_apps
               OR NEW.dominio_apps LIKE '%.' || p.dominio_proprio
           ))
           OR (NEW.dominio_publicados != '' AND (
               p.dominio_proprio = NEW.dominio_publicados
               OR p.dominio_proprio LIKE '%.' || NEW.dominio_publicados
               OR NEW.dominio_publicados LIKE '%.' || p.dominio_proprio
           ))
       )
)
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_dominio_publicado');
END;

CREATE TRIGGER IF NOT EXISTS trg_hospedagem_config_sem_colisao_pub_upd
BEFORE UPDATE OF dominio_portal, dominio_apps, dominio_publicados ON hospedagem_config
WHEN EXISTS (
    SELECT 1 FROM publicados p
     WHERE p.dominio_proprio IS NOT NULL
       AND (
           p.dominio_proprio = NEW.dominio_portal
           OR p.dominio_proprio LIKE '%.' || NEW.dominio_portal
           OR NEW.dominio_portal LIKE '%.' || p.dominio_proprio
           OR (NEW.dominio_apps != '' AND (
               p.dominio_proprio = NEW.dominio_apps
               OR p.dominio_proprio LIKE '%.' || NEW.dominio_apps
               OR NEW.dominio_apps LIKE '%.' || p.dominio_proprio
           ))
           OR (NEW.dominio_publicados != '' AND (
               p.dominio_proprio = NEW.dominio_publicados
               OR p.dominio_proprio LIKE '%.' || NEW.dominio_publicados
               OR NEW.dominio_publicados LIKE '%.' || p.dominio_proprio
           ))
       )
)
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_dominio_publicado');
END;

CREATE TRIGGER IF NOT EXISTS trg_publicados_invalida_aprovacao
AFTER UPDATE OF modo, origem_rel, arquivos_permitidos_json, visibilidade, versao_senha,
                dominio_proprio, porta_local, permitir_indexacao, permitir_embed_midia,
                config_hash_sha256 ON publicados
WHEN NEW.aprovacao_hash_sha256 IS NOT NULL
 AND (
     NEW.modo != OLD.modo
     OR NEW.origem_rel != OLD.origem_rel
     OR NEW.arquivos_permitidos_json != OLD.arquivos_permitidos_json
     OR NEW.visibilidade != OLD.visibilidade
     OR NEW.versao_senha != OLD.versao_senha
     OR COALESCE(NEW.dominio_proprio, '') != COALESCE(OLD.dominio_proprio, '')
     OR COALESCE(NEW.porta_local, -1) != COALESCE(OLD.porta_local, -1)
     OR NEW.permitir_indexacao != OLD.permitir_indexacao
     OR NEW.permitir_embed_midia != OLD.permitir_embed_midia
     OR NEW.config_hash_sha256 != OLD.config_hash_sha256
 )
 AND (
     NEW.aprovacao_hash_sha256 = OLD.aprovacao_hash_sha256
     OR NEW.aprovacao_hash_sha256 != NEW.config_hash_sha256
 )
BEGIN
    UPDATE publicados
       SET aprovacao_hash_sha256 = NULL,
           liberado_por = NULL,
           liberado_em = NULL
     WHERE slug = NEW.slug;
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_sem_colisao_publicados
BEFORE INSERT ON apps_hospedados
WHEN EXISTS (SELECT 1 FROM publicados WHERE slug = NEW.slug)
  OR EXISTS (SELECT 1 FROM apps_manuais WHERE slug = NEW.slug)
  OR (NEW.porta_local IS NOT NULL AND (
      EXISTS (SELECT 1 FROM publicados WHERE porta_local = NEW.porta_local)
      OR EXISTS (
          SELECT 1 FROM apps_manuais
           WHERE upstream_url = 'http://127.0.0.1:' || NEW.porta_local
              OR upstream_url LIKE 'http://127.0.0.1:' || NEW.porta_local || '/%'
      )
  ))
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_slug_ou_porta');
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_sem_colisao_publicados_upd
BEFORE UPDATE OF slug, porta_local ON apps_hospedados
WHEN EXISTS (SELECT 1 FROM publicados WHERE slug = NEW.slug)
  OR EXISTS (SELECT 1 FROM apps_manuais WHERE slug = NEW.slug)
  OR (NEW.porta_local IS NOT NULL AND (
      EXISTS (SELECT 1 FROM publicados WHERE porta_local = NEW.porta_local)
      OR EXISTS (
          SELECT 1 FROM apps_manuais
           WHERE upstream_url = 'http://127.0.0.1:' || NEW.porta_local
              OR upstream_url LIKE 'http://127.0.0.1:' || NEW.porta_local || '/%'
      )
  ))
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_slug_ou_porta');
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_manuais_sem_colisao_ins
BEFORE INSERT ON apps_manuais
WHEN EXISTS (SELECT 1 FROM apps_hospedados WHERE slug = NEW.slug)
  OR EXISTS (SELECT 1 FROM publicados WHERE slug = NEW.slug)
  OR (NEW.upstream_url LIKE 'http://127.0.0.1:%' AND (
      EXISTS (SELECT 1 FROM apps_hospedados WHERE porta_local = CAST(substr(NEW.upstream_url, 18) AS INTEGER))
      OR EXISTS (SELECT 1 FROM publicados WHERE porta_local = CAST(substr(NEW.upstream_url, 18) AS INTEGER))
      OR EXISTS (
          SELECT 1 FROM apps_manuais m
           WHERE m.slug != NEW.slug
             AND m.upstream_url LIKE 'http://127.0.0.1:%'
             AND CAST(substr(m.upstream_url, 18) AS INTEGER) = CAST(substr(NEW.upstream_url, 18) AS INTEGER)
      )
  ))
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_slug_ou_porta');
END;

CREATE TRIGGER IF NOT EXISTS trg_apps_manuais_sem_colisao_upd
BEFORE UPDATE OF slug, upstream_url ON apps_manuais
WHEN EXISTS (SELECT 1 FROM apps_hospedados WHERE slug = NEW.slug)
  OR EXISTS (SELECT 1 FROM publicados WHERE slug = NEW.slug)
  OR (NEW.upstream_url LIKE 'http://127.0.0.1:%' AND (
      EXISTS (SELECT 1 FROM apps_hospedados WHERE porta_local = CAST(substr(NEW.upstream_url, 18) AS INTEGER))
      OR EXISTS (SELECT 1 FROM publicados WHERE porta_local = CAST(substr(NEW.upstream_url, 18) AS INTEGER))
      OR EXISTS (
          SELECT 1 FROM apps_manuais m
           WHERE m.slug != OLD.slug
             AND m.upstream_url LIKE 'http://127.0.0.1:%'
             AND CAST(substr(m.upstream_url, 18) AS INTEGER) = CAST(substr(NEW.upstream_url, 18) AS INTEGER)
      )
  ))
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_slug_ou_porta');
END;

CREATE TRIGGER IF NOT EXISTS trg_publicados_sem_colisao_apps
BEFORE INSERT ON publicados
WHEN EXISTS (SELECT 1 FROM apps_hospedados WHERE slug = NEW.slug)
  OR EXISTS (SELECT 1 FROM apps_manuais WHERE slug = NEW.slug)
  OR (NEW.porta_local IS NOT NULL AND (
      EXISTS (SELECT 1 FROM apps_hospedados WHERE porta_local = NEW.porta_local)
      OR EXISTS (
          SELECT 1 FROM apps_manuais
           WHERE upstream_url = 'http://127.0.0.1:' || NEW.porta_local
              OR upstream_url LIKE 'http://127.0.0.1:' || NEW.porta_local || '/%'
      )
  ))
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_slug_ou_porta');
END;

CREATE TRIGGER IF NOT EXISTS trg_publicados_sem_colisao_apps_upd
BEFORE UPDATE OF slug, porta_local ON publicados
WHEN EXISTS (SELECT 1 FROM apps_hospedados WHERE slug = NEW.slug)
  OR EXISTS (SELECT 1 FROM apps_manuais WHERE slug = NEW.slug)
  OR (NEW.porta_local IS NOT NULL AND (
      EXISTS (SELECT 1 FROM apps_hospedados WHERE porta_local = NEW.porta_local)
      OR EXISTS (
          SELECT 1 FROM apps_manuais
           WHERE upstream_url = 'http://127.0.0.1:' || NEW.porta_local
              OR upstream_url LIKE 'http://127.0.0.1:' || NEW.porta_local || '/%'
      )
  ))
BEGIN
    SELECT RAISE(ABORT, 'hospedagem.colisao_slug_ou_porta');
END;

-- 15. Contador de força bruta de senha em janela deslizante (10 erros / 900 s, C4-29.2 /)
CREATE TABLE IF NOT EXISTS publicados_tentativas_senha (
    pub_slug                TEXT NOT NULL REFERENCES publicados(slug) ON DELETE CASCADE,
    ip_prefixo              TEXT NOT NULL CHECK (length(ip_prefixo) BETWEEN 3 AND 64),
    falhas_em_json          TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(falhas_em_json)),
    janela_inicio_em        INTEGER NOT NULL,
    falhas                  INTEGER NOT NULL DEFAULT 0 CHECK (falhas BETWEEN 0 AND 10),
    bloqueado_ate           INTEGER,
    atualizado_em           INTEGER NOT NULL,
    PRIMARY KEY (pub_slug, ip_prefixo)
);

CREATE INDEX IF NOT EXISTS idx_pub_tent_bloqueio ON publicados_tentativas_senha(bloqueado_ate);

-- 16. Cartões embutidos de confirmação em 2 passos (CAS idempotente e anti-replay, C4-25 / APP-34)
CREATE TABLE IF NOT EXISTS apps_cartoes_confirmacao (
    cartao_id               TEXT PRIMARY KEY CHECK (length(cartao_id) BETWEEN 1 AND 128),
    app_slug                TEXT NOT NULL REFERENCES apps_hospedados(slug) ON DELETE CASCADE,
    titular_pessoa          TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    conversa_id             TEXT NOT NULL CHECK (length(conversa_id) BETWEEN 1 AND 128),
    acao_resumo             TEXT NOT NULL CHECK (length(acao_resumo) BETWEEN 1 AND 140),
    estado                  TEXT NOT NULL DEFAULT 'pendente'
                            CHECK (estado IN ('pendente', 'confirmado', 'recusado', 'expirado')),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    decidido_em             INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 900),
    CHECK ((estado IN ('confirmado', 'recusado')) = (decidido_em IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS idx_apps_cartoes_titular ON apps_cartoes_confirmacao(titular_pessoa, app_slug, estado);

CREATE INDEX IF NOT EXISTS idx_apps_cartoes_expira  ON apps_cartoes_confirmacao(expira_em);

-- 17. Provas criptográficas da última mensagem humana consumidas (CAS único anti-replay 409, C4-24 / APP-32..33)
CREATE TABLE IF NOT EXISTS apps_mcp_provas_humanas (
    prova_hash              TEXT PRIMARY KEY CHECK (length(prova_hash) = 64),
    conversa_id             TEXT NOT NULL CHECK (length(conversa_id) BETWEEN 1 AND 128),
    app_slug                TEXT NOT NULL REFERENCES apps_hospedados(slug) ON DELETE CASCADE,
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    ferramenta              TEXT NOT NULL CHECK (length(ferramenta) BETWEEN 1 AND 64),
    mensagem_humana_id      TEXT NOT NULL CHECK (length(mensagem_humana_id) BETWEEN 1 AND 128),
    evento_seq_global       TEXT NOT NULL CHECK (evento_seq_global LIKE 'g1:%'),
    emitido_em              INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER NOT NULL,
    retencao_ate            INTEGER NOT NULL,
    CHECK (expira_em > emitido_em AND expira_em <= emitido_em + 60),
    CHECK (retencao_ate >= expira_em + 60)
);

CREATE INDEX IF NOT EXISTS idx_apps_mcp_provas_ret ON apps_mcp_provas_humanas(retencao_ate);

-- =============================================================================
-- CADERNO-6 (rotinas, scripts, esperas) · fonte: crates/agenda/src/c6/repositorio.rs
-- =============================================================================

-- 2. Especificação executável e aprovação Nível 3 + selo HMAC-SHA256
CREATE TABLE IF NOT EXISTS agenda_scripts (
    item_id                 TEXT PRIMARY KEY REFERENCES agenda_itens(id) ON DELETE CASCADE,
    modo_exec               TEXT NOT NULL CHECK (modo_exec IN ('argv', 'shell')),
    executavel              TEXT NOT NULL DEFAULT '',
    args_json               TEXT NOT NULL DEFAULT '[]',
    comando_shell           TEXT NOT NULL DEFAULT '',
    cwd_rel                 TEXT NOT NULL DEFAULT ''
                            CHECK (substr(cwd_rel, 1, 1) != '/' AND instr(cwd_rel, '..') = 0 AND instr(cwd_rel, '\') = 0),
    env_nao_secreto_json    TEXT NOT NULL DEFAULT '{}',
    chaves_refs_json        TEXT NOT NULL DEFAULT '[]',
    codigo_vazia            INTEGER CHECK (codigo_vazia IS NULL OR codigo_vazia BETWEEN 1 AND 255),
    estado_aprovacao        TEXT NOT NULL DEFAULT 'pendente_n3'
                            CHECK (estado_aprovacao IN ('pendente_n3', 'aprovado', 'revogado')),
    hash_exec_sha256        TEXT NOT NULL CHECK (length(hash_exec_sha256) = 64),
    aprov_selo_hmac         TEXT CHECK (aprov_selo_hmac IS NULL OR length(aprov_selo_hmac) = 64),
    aprovado_por            TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    desafio_n3_id           TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    desafio_n3_hash         TEXT CHECK (desafio_n3_hash IS NULL OR length(desafio_n3_hash) = 64),
    aprovado_em             INTEGER,
    atualizado_em           INTEGER NOT NULL,
    CHECK (
        (modo_exec = 'argv'  AND executavel != '' AND comando_shell = '') OR
        (modo_exec = 'shell' AND comando_shell != '')
    ),
    CHECK (
        estado_aprovacao != 'aprovado' OR (
            aprov_selo_hmac IS NOT NULL
            AND aprovado_por IS NOT NULL
            AND desafio_n3_hash IS NOT NULL
            AND aprovado_em IS NOT NULL
        )
    )
);

CREATE TRIGGER IF NOT EXISTS trg_agenda_itens_protege_script_aprovado_upd
BEFORE UPDATE OF pessoa, area_id, no_id ON agenda_itens
WHEN (
    NEW.pessoa != OLD.pessoa
    OR COALESCE(NEW.area_id, '') != COALESCE(OLD.area_id, '')
    OR COALESCE(NEW.no_id, '') != COALESCE(OLD.no_id, '')
)
 AND EXISTS (
     SELECT 1 FROM agenda_scripts s
      WHERE s.item_id = OLD.id
        AND s.estado_aprovacao = 'aprovado'
 )
BEGIN
    SELECT RAISE(ABORT, 'script.reaprovacao_nivel3_obrigatoria');
END;

CREATE TRIGGER IF NOT EXISTS trg_agenda_scripts_aprovador_admin_ins
BEFORE INSERT ON agenda_scripts
WHEN NEW.estado_aprovacao = 'aprovado'
 AND (
     NEW.desafio_n3_id IS NULL
     OR NOT EXISTS (
         SELECT 1
           FROM auth_contas c
           JOIN auth_desafios d ON d.id = NEW.desafio_n3_id
          WHERE c.pessoa = NEW.aprovado_por
            AND c.papel = 'administrador'
            AND c.escopo_acesso = 'completo'
            AND c.estado = 'ativa'
            AND d.tipo = 'admin_nivel3'
            AND d.estado = 'consumido'
            AND d.pessoa = NEW.aprovado_por
            AND d.acao_hash_sha256 = NEW.desafio_n3_hash
     )
 )
BEGIN
    SELECT RAISE(ABORT, 'script.aprovacao_nivel3_obrigatoria');
END;

CREATE TRIGGER IF NOT EXISTS trg_agenda_scripts_aprovador_admin_upd
BEFORE UPDATE OF estado_aprovacao, hash_exec_sha256, aprov_selo_hmac, aprovado_por, desafio_n3_id, desafio_n3_hash ON agenda_scripts
WHEN NEW.estado_aprovacao = 'aprovado'
 AND NOT (
     OLD.estado_aprovacao = 'aprovado'
     AND OLD.desafio_n3_id IS NOT NULL
     AND NEW.desafio_n3_id IS NULL
     AND NEW.desafio_n3_hash = OLD.desafio_n3_hash
     AND NEW.hash_exec_sha256 = OLD.hash_exec_sha256
     AND NEW.aprov_selo_hmac = OLD.aprov_selo_hmac
     AND NEW.aprovado_por = OLD.aprovado_por
 )
 AND (
     NEW.desafio_n3_id IS NULL
     OR NOT EXISTS (
         SELECT 1
           FROM auth_contas c
           JOIN auth_desafios d ON d.id = NEW.desafio_n3_id
          WHERE c.pessoa = NEW.aprovado_por
            AND c.papel = 'administrador'
            AND c.escopo_acesso = 'completo'
            AND c.estado = 'ativa'
            AND d.tipo = 'admin_nivel3'
            AND d.estado = 'consumido'
            AND d.pessoa = NEW.aprovado_por
            AND d.acao_hash_sha256 = NEW.desafio_n3_hash
     )
 )
BEGIN
    SELECT RAISE(ABORT, 'script.aprovacao_nivel3_obrigatoria');
END;

-- 4. Histórico transacional de execuções com chave de disparo única por janela
CREATE TABLE IF NOT EXISTS agenda_execucoes_hist (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    item_id             TEXT NOT NULL REFERENCES agenda_itens(id) ON DELETE CASCADE,
    chave_disparo       TEXT NOT NULL CHECK (length(chave_disparo) BETWEEN 4 AND 160),
    fencing_token       INTEGER NOT NULL CHECK (fencing_token >= 1),
    origem_disparo      TEXT NOT NULL CHECK (origem_disparo IN (
                            'cron', 'manual', 'evento', 'webhook',
                            'misfire', 'retomada_limite', 'retomada_no', 'app_timer'
                        )),
    autoridade          TEXT NOT NULL DEFAULT 'rotina' CHECK (autoridade IN ('rotina', 'app')),
    estado              TEXT NOT NULL DEFAULT 'rodando' CHECK (estado IN (
                            'rodando', 'ok', 'vazia', 'falhou', 'timeout',
                            'cancelada', 'pulada_atraso', 'interrompida', 'sem_aprovacao'
                        )),
    codigo_saida        INTEGER,
    juntados            INTEGER NOT NULL DEFAULT 1 CHECK (juntados >= 1),
    sessao_id           TEXT,
    no_id               TEXT,
    resumo_redigido     TEXT NOT NULL DEFAULT '' CHECK (length(CAST(resumo_redigido AS BLOB)) <= 8192),
    aviso_emitido       INTEGER NOT NULL DEFAULT 0 CHECK (aviso_emitido IN (0, 1)),
    inicio_em           INTEGER NOT NULL,
    fim_em              INTEGER,
    duracao_ms          INTEGER CHECK (duracao_ms IS NULL OR duracao_ms >= 0),
    UNIQUE (item_id, chave_disparo),
    CHECK (origem_disparo != 'webhook' OR autoridade = 'app'),
    CHECK (fim_em IS NULL OR fim_em >= inicio_em)
);

CREATE INDEX IF NOT EXISTS idx_agenda_exec_item_inicio ON agenda_execucoes_hist(item_id, inicio_em DESC);

CREATE INDEX IF NOT EXISTS idx_agenda_exec_estado      ON agenda_execucoes_hist(estado, inicio_em);

-- 10. Controle de idempotência da importação e lotes da virada N6 (C6-25, C6-27)
CREATE TABLE IF NOT EXISTS agenda_migracao_estado (
    origem_tipo         TEXT NOT NULL CHECK (origem_tipo IN (
                            'rotina_md', 'rotina_so', 'script_crontab', 'agendado', 'app_timer', 'webhook'
                        )),
    origem_chave        TEXT NOT NULL CHECK (length(origem_chave) BETWEEN 1 AND 160),
    item_id             TEXT NOT NULL REFERENCES agenda_itens(id) ON DELETE CASCADE,
    lote_virada         INTEGER NOT NULL DEFAULT 0 CHECK (lote_virada BETWEEN 0 AND 3),
    hash_origem_sha256  TEXT NOT NULL CHECK (length(hash_origem_sha256) = 64),
    importado_em        INTEGER NOT NULL,
    PRIMARY KEY (origem_tipo, origem_chave)
);

CREATE INDEX IF NOT EXISTS idx_agenda_mig_lote ON agenda_migracao_estado(lote_virada, item_id);

-- =============================================================================
-- CADERNO-11 (rede e tráfego) · fonte: crates/regras/src/c11/repositorio.rs
-- =============================================================================

-- 1. Configuração (linha única)
CREATE TABLE IF NOT EXISTS rede_config (
    id                       INTEGER PRIMARY KEY CHECK (id = 1),
    contagem_ligada          INTEGER NOT NULL DEFAULT 1 CHECK (contagem_ligada IN (0, 1)),
    intervalo_coleta_s       INTEGER NOT NULL DEFAULT 10 CHECK (intervalo_coleta_s BETWEEN 5 AND 60),
    interface_wan            TEXT NOT NULL DEFAULT ''
                             CHECK (length(interface_wan) <= 15 AND interface_wan NOT GLOB '*[^a-zA-Z0-9._-]*'),
    gestao_firewall          TEXT NOT NULL DEFAULT 'somente_leitura'
                             CHECK (gestao_firewall IN ('somente_leitura', 'ufw', 'nft_proprio')),
    porta_emergencia         INTEGER NOT NULL DEFAULT 22 CHECK (porta_emergencia BETWEEN 1 AND 65535),
    emergencia_origens_json  TEXT NOT NULL DEFAULT '["qualquer"]'
                             CHECK (json_valid(emergencia_origens_json)
                                    AND json_type(emergencia_origens_json) = 'array'
                                    AND json_array_length(emergencia_origens_json) BETWEEN 1 AND 16
                                    AND (json_array_length(emergencia_origens_json) = 1
                                         OR instr(emergencia_origens_json, '"qualquer"') = 0)),
    prazo_reversao_s         INTEGER NOT NULL DEFAULT 90 CHECK (prazo_reversao_s BETWEEN 30 AND 180),
    banda_ligada             INTEGER NOT NULL DEFAULT 0 CHECK (banda_ligada IN (0, 1)),
    link_subida_kbit         INTEGER CHECK (link_subida_kbit IS NULL OR link_subida_kbit BETWEEN 10000 AND 100000000),
    link_descida_kbit        INTEGER CHECK (link_descida_kbit IS NULL OR link_descida_kbit BETWEEN 10000 AND 100000000),
    escudo_l7                TEXT NOT NULL DEFAULT 'desligado' CHECK (escudo_l7 IN ('desligado', 'observar', 'ligado')),
    escudo_l7_por_min        INTEGER NOT NULL DEFAULT 1200 CHECK (escudo_l7_por_min BETWEEN 60 AND 60000),
    escudo_l7_por_hora       INTEGER NOT NULL DEFAULT 20000 CHECK (escudo_l7_por_hora BETWEEN 600 AND 1000000),
    escudo_l4                TEXT NOT NULL DEFAULT 'desligado' CHECK (escudo_l4 IN ('desligado', 'observar', 'ligado')),
    escudo_l4_novas_por_min  INTEGER NOT NULL DEFAULT 30 CHECK (escudo_l4_novas_por_min BETWEEN 5 AND 6000),
    cota_mensal_bytes        INTEGER CHECK (cota_mensal_bytes IS NULL OR cota_mensal_bytes >= 1073741824),
    cota_direcao             TEXT NOT NULL DEFAULT 'saida' CHECK (cota_direcao IN ('saida', 'entrada', 'soma')),
    cota_dia_inicio          INTEGER NOT NULL DEFAULT 1 CHECK (cota_dia_inicio BETWEEN 1 AND 28),
    cota_fuso                TEXT NOT NULL DEFAULT 'UTC' CHECK (length(cota_fuso) BETWEEN 1 AND 64),
    cota_acao                TEXT NOT NULL DEFAULT 'avisar' CHECK (cota_acao IN ('avisar', 'limitar_pesado')),
    cota_limitar_kbit        INTEGER NOT NULL DEFAULT 10000 CHECK (cota_limitar_kbit BETWEEN 1000 AND 100000000),
    pico_piso_kbit           INTEGER NOT NULL DEFAULT 50000 CHECK (pico_piso_kbit BETWEEN 1000 AND 100000000),
    politica_versao          INTEGER NOT NULL DEFAULT 0 CHECK (politica_versao >= 0),
    etag                     TEXT NOT NULL DEFAULT '',
    atualizado_em            INTEGER NOT NULL,
    CHECK (banda_ligada = 0 OR (link_subida_kbit IS NOT NULL AND link_descida_kbit IS NOT NULL)),
    CHECK (cota_acao = 'avisar' OR banda_ligada = 1),
    CHECK ((gestao_firewall = 'somente_leitura' AND banda_ligada = 0) OR interface_wan != ''),
    CHECK (escudo_l7_por_hora >= escudo_l7_por_min)
);

INSERT INTO rede_config (id, atualizado_em) VALUES (1, 0) ON CONFLICT(id) DO NOTHING;

-- 2. Versões da política (imutáveis, crescentes)
CREATE TABLE IF NOT EXISTS rede_politica_versoes (
    versao          INTEGER PRIMARY KEY CHECK (versao >= 1),
    hash_sha256     TEXT NOT NULL UNIQUE
                    CHECK (length(hash_sha256) = 64 AND hash_sha256 NOT GLOB '*[^0-9a-f]*'),
    documento_json  TEXT NOT NULL
                    CHECK (json_valid(documento_json) AND length(CAST(documento_json AS BLOB)) <= 262144),
    motivo          TEXT NOT NULL CHECK (motivo IN ('gestao', 'portas', 'emergencia', 'banda_raiz', 'banda_itens',
                                                    'bloqueio_amplo', 'exposicao', 'unidades', 'receita_firewall')),
    criado_por      TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    criado_em       INTEGER NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_rede_politica_crescente
BEFORE INSERT ON rede_politica_versoes
WHEN NEW.versao <= COALESCE((SELECT MAX(versao) FROM rede_politica_versoes), 0)
BEGIN
    SELECT RAISE(ABORT, 'rede.versao_nao_crescente');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_politica_imutavel
BEFORE UPDATE ON rede_politica_versoes
BEGIN
    SELECT RAISE(ABORT, 'rede.politica_imutavel');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_politica_aplicada_fica
BEFORE DELETE ON rede_politica_versoes
WHEN OLD.versao = (SELECT politica_versao FROM rede_config WHERE id = 1)
BEGIN
    SELECT RAISE(ABORT, 'rede.politica_aplicada');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_config_versao_existe
BEFORE UPDATE OF politica_versao ON rede_config
WHEN NEW.politica_versao != 0
 AND NOT EXISTS (SELECT 1 FROM rede_politica_versoes WHERE versao = NEW.politica_versao)
BEGIN
    SELECT RAISE(ABORT, 'rede.versao_inexistente');
END;

-- 3. Alterações em duas fases (no máximo uma aberta)
CREATE TABLE IF NOT EXISTS rede_alteracoes (
    id                      TEXT PRIMARY KEY CHECK (length(id) BETWEEN 16 AND 64),
    tipo                    TEXT NOT NULL CHECK (tipo IN ('gestao', 'portas', 'emergencia', 'banda_raiz',
                                                          'bloqueio_amplo', 'receita_firewall')),
    versao_anterior         INTEGER NOT NULL CHECK (versao_anterior >= 0),
    versao_nova             INTEGER NOT NULL REFERENCES rede_politica_versoes(versao) ON DELETE RESTRICT,
    estado                  TEXT NOT NULL DEFAULT 'aguardando_confirmacao'
                            CHECK (estado IN ('aguardando_confirmacao', 'confirmada', 'revertida_timeout',
                                              'cancelada', 'falhou')),
    token_confirmacao_hash  TEXT NOT NULL UNIQUE CHECK (length(token_confirmacao_hash) = 64),
    exige_prova_ssh         INTEGER NOT NULL DEFAULT 0 CHECK (exige_prova_ssh IN (0, 1)),
    prova_ok                INTEGER NOT NULL DEFAULT 0 CHECK (prova_ok IN (0, 1)),
    prova_origem            TEXT CHECK (prova_origem IS NULL OR length(prova_origem) BETWEEN 2 AND 45),
    aplicacao_ok            INTEGER NOT NULL DEFAULT 0 CHECK (aplicacao_ok IN (0, 1)),
    ajudante_operacao_id    TEXT REFERENCES ajudante_operacoes(id_operacao) ON DELETE SET NULL,
    solicitante_pessoa      TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    desafio_n3_id           TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    desafio_n3_hash         TEXT NOT NULL CHECK (length(desafio_n3_hash) = 64),
    aplicada_em             INTEGER NOT NULL,
    confirma_ate            INTEGER NOT NULL,
    concluida_em            INTEGER,
    erro_sanitizado         TEXT NOT NULL DEFAULT '' CHECK (length(CAST(erro_sanitizado AS BLOB)) <= 400),
    CHECK (confirma_ate >= aplicada_em + 30 AND confirma_ate <= aplicada_em + 180),
    CHECK (versao_nova > versao_anterior),
    CHECK (tipo NOT IN ('emergencia', 'gestao', 'receita_firewall') OR exige_prova_ssh = 1),
    CHECK (prova_ok = 0 OR (exige_prova_ssh = 1 AND prova_origem IS NOT NULL)),
    CHECK (estado != 'confirmada' OR exige_prova_ssh = 0 OR prova_ok = 1),
    CHECK (estado != 'confirmada' OR aplicacao_ok = 1),
    CHECK ((estado = 'aguardando_confirmacao') = (concluida_em IS NULL))
);

CREATE INDEX IF NOT EXISTS idx_rede_alteracoes_aplicada ON rede_alteracoes(aplicada_em DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_rede_alteracoes_uma_aberta
    ON rede_alteracoes(estado) WHERE estado = 'aguardando_confirmacao';

CREATE TRIGGER IF NOT EXISTS trg_rede_alteracoes_so_admin
BEFORE INSERT ON rede_alteracoes
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.solicitante_pessoa AND papel = 'administrador'
       AND escopo_acesso = 'completo' AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'rede.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_alteracoes_imutaveis
BEFORE UPDATE OF id, tipo, versao_anterior, versao_nova, token_confirmacao_hash, exige_prova_ssh,
                 solicitante_pessoa, desafio_n3_hash, aplicada_em, confirma_ate
ON rede_alteracoes
WHEN NEW.id IS NOT OLD.id OR NEW.tipo IS NOT OLD.tipo
  OR NEW.versao_anterior IS NOT OLD.versao_anterior OR NEW.versao_nova IS NOT OLD.versao_nova
  OR NEW.token_confirmacao_hash IS NOT OLD.token_confirmacao_hash
  OR NEW.exige_prova_ssh IS NOT OLD.exige_prova_ssh
  OR NEW.solicitante_pessoa IS NOT OLD.solicitante_pessoa OR NEW.desafio_n3_hash IS NOT OLD.desafio_n3_hash
  OR NEW.aplicada_em IS NOT OLD.aplicada_em OR NEW.confirma_ate IS NOT OLD.confirma_ate
BEGIN
    SELECT RAISE(ABORT, 'rede.alteracao_campos_imutaveis');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_alteracoes_terminal
BEFORE UPDATE OF estado, prova_ok, prova_origem, aplicacao_ok, concluida_em, erro_sanitizado ON rede_alteracoes
WHEN OLD.estado != 'aguardando_confirmacao'
BEGIN
    SELECT RAISE(ABORT, 'rede.alteracao_terminal');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_alteracoes_aplicacao_nao_volta
BEFORE UPDATE OF aplicacao_ok ON rede_alteracoes
WHEN OLD.aplicacao_ok = 1 AND NEW.aplicacao_ok = 0
BEGIN
    SELECT RAISE(ABORT, 'rede.aplicacao_ja_registrada');
END;

-- 4. Portas: lista embutida de portas restritas e regras do núcleo
CREATE TABLE IF NOT EXISTS rede_portas_restritas (
    porta_inicio  INTEGER NOT NULL CHECK (porta_inicio BETWEEN 1 AND 65535),
    porta_fim     INTEGER NOT NULL CHECK (porta_fim BETWEEN 1 AND 65535),
    nivel         TEXT NOT NULL CHECK (nivel IN ('nunca', 'so_origem_restrita')),
    rotulo        TEXT NOT NULL CHECK (length(rotulo) BETWEEN 1 AND 80),
    PRIMARY KEY (porta_inicio, porta_fim),
    CHECK (porta_fim >= porta_inicio)
);

INSERT INTO rede_portas_restritas (porta_inicio, porta_fim, nivel, rotulo) VALUES
    (2375, 2375, 'nunca', 'API de contêiner sem TLS'),
    (4243, 4243, 'nunca', 'API de contêiner sem TLS, porta alternativa'),
    (2379, 2380, 'nunca', 'etcd'),
    (10250, 10250, 'nunca', 'kubelet'),
    (10255, 10255, 'nunca', 'kubelet somente leitura'),
    (111, 111, 'so_origem_restrita', 'rpcbind'),
    (445, 445, 'so_origem_restrita', 'compartilhamento de arquivos SMB'),
    (873, 873, 'so_origem_restrita', 'rsync'),
    (2049, 2049, 'so_origem_restrita', 'NFS'),
    (2181, 2181, 'so_origem_restrita', 'ZooKeeper'),
    (5900, 5900, 'so_origem_restrita', 'tela remota VNC'),
    (8088, 8088, 'so_origem_restrita', 'YARN'),
    (8983, 8983, 'so_origem_restrita', 'Solr'),
    (9092, 9092, 'so_origem_restrita', 'Kafka'),
    (1433, 1433, 'so_origem_restrita', 'SQL Server'),
    (1521, 1521, 'so_origem_restrita', 'Oracle Database'),
    (2376, 2376, 'so_origem_restrita', 'API de contêiner com TLS'),
    (3306, 3306, 'so_origem_restrita', 'MySQL e MariaDB'),
    (5432, 5432, 'so_origem_restrita', 'PostgreSQL'),
    (5601, 5601, 'so_origem_restrita', 'painel de busca e análise'),
    (5984, 5984, 'so_origem_restrita', 'CouchDB'),
    (6379, 6379, 'so_origem_restrita', 'Redis'),
    (6443, 6443, 'so_origem_restrita', 'API de orquestrador de contêineres'),
    (7000, 7001, 'so_origem_restrita', 'Cassandra entre nós'),
    (8086, 8086, 'so_origem_restrita', 'InfluxDB'),
    (8200, 8200, 'so_origem_restrita', 'cofre de segredos'),
    (8500, 8500, 'so_origem_restrita', 'Consul'),
    (9042, 9042, 'so_origem_restrita', 'Cassandra'),
    (9090, 9090, 'so_origem_restrita', 'Prometheus'),
    (9200, 9200, 'so_origem_restrita', 'Elasticsearch e OpenSearch'),
    (9300, 9300, 'so_origem_restrita', 'Elasticsearch e OpenSearch entre nós'),
    (11211, 11211, 'so_origem_restrita', 'Memcached'),
    (15672, 15672, 'so_origem_restrita', 'painel de fila de mensagens'),
    (26257, 26257, 'so_origem_restrita', 'CockroachDB'),
    (27017, 27019, 'so_origem_restrita', 'MongoDB')
ON CONFLICT(porta_inicio, porta_fim) DO NOTHING;

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_restritas_sem_upd
BEFORE UPDATE ON rede_portas_restritas
BEGIN
    SELECT RAISE(ABORT, 'rede.lista_embutida');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_restritas_sem_del
BEFORE DELETE ON rede_portas_restritas
BEGIN
    SELECT RAISE(ABORT, 'rede.lista_embutida');
END;

CREATE TABLE IF NOT EXISTS rede_portas (
    id               TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    acao             TEXT NOT NULL CHECK (acao IN ('abrir', 'fechar')),
    gancho           TEXT NOT NULL DEFAULT 'entrada' CHECK (gancho IN ('entrada', 'antes_do_nat')),
    proto            TEXT NOT NULL CHECK (proto IN ('tcp', 'udp')),
    porta_inicio     INTEGER NOT NULL CHECK (porta_inicio BETWEEN 1 AND 65535),
    porta_fim        INTEGER NOT NULL CHECK (porta_fim BETWEEN 1 AND 65535),
    origens_json     TEXT NOT NULL
                     CHECK (json_valid(origens_json) AND json_type(origens_json) = 'array'
                            AND json_array_length(origens_json) <= 16),
    origem_qualquer  INTEGER NOT NULL CHECK (origem_qualquer IN (0, 1)),
    motor            TEXT NOT NULL CHECK (motor IN ('ufw', 'nft_proprio', 'tabela_propria')),
    comentario       TEXT NOT NULL DEFAULT '' CHECK (length(comentario) <= 80 AND comentario NOT GLOB '*[^ -~]*'),
    estado           TEXT NOT NULL DEFAULT 'pendente' CHECK (estado IN ('pendente', 'ativa', 'removida')),
    alteracao_id     TEXT REFERENCES rede_alteracoes(id) ON DELETE SET NULL,
    criado_por       TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    desafio_n3_hash  TEXT NOT NULL CHECK (length(desafio_n3_hash) = 64),
    criado_em        INTEGER NOT NULL,
    removida_em      INTEGER,
    CHECK (porta_fim >= porta_inicio AND porta_fim - porta_inicio < 100),
    CHECK ((origem_qualquer = 1) = (json_array_length(origens_json) = 1
                                    AND json_extract(origens_json, '$[0]') = 'qualquer')),
    CHECK (json_array_length(origens_json) = 1 OR instr(origens_json, '"qualquer"') = 0),
    CHECK (acao = 'abrir' OR origem_qualquer = 0),
    CHECK (acao = 'fechar' OR json_array_length(origens_json) >= 1),
    CHECK ((acao = 'abrir') = (motor IN ('ufw', 'nft_proprio'))),
    CHECK (gancho = 'entrada' OR acao = 'fechar'),
    CHECK ((estado = 'removida') = (removida_em IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS idx_rede_portas_estado ON rede_portas(estado, proto, porta_inicio);

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_so_admin
BEFORE INSERT ON rede_portas
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.criado_por AND papel = 'administrador'
       AND escopo_acesso = 'completo' AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'rede.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_origens_validas
BEFORE INSERT ON rede_portas
WHEN NEW.origem_qualquer = 0 AND EXISTS (
    SELECT 1 FROM json_each(NEW.origens_json)
     WHERE type != 'text'
        OR value = 'qualquer'
        OR instr(value, '/') = 0
        OR substr(value, instr(value, '/') + 1) = ''
        OR substr(value, instr(value, '/') + 1) GLOB '*[^0-9]*'
        OR CAST(substr(value, instr(value, '/') + 1) AS INTEGER) = 0
        OR (instr(value, ':') = 0 AND CAST(substr(value, instr(value, '/') + 1) AS INTEGER) > 32)
        OR (instr(value, ':') > 0 AND CAST(substr(value, instr(value, '/') + 1) AS INTEGER) > 128)
)
BEGIN
    SELECT RAISE(ABORT, 'rede.origem_invalida');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_proibidas
BEFORE INSERT ON rede_portas
WHEN NEW.acao = 'abrir' AND EXISTS (
    SELECT 1 FROM rede_portas_restritas r
     WHERE r.nivel = 'nunca' AND NEW.porta_inicio <= r.porta_fim AND NEW.porta_fim >= r.porta_inicio
)
BEGIN
    SELECT RAISE(ABORT, 'rede.porta_proibida');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_so_origem_restrita
BEFORE INSERT ON rede_portas
WHEN NEW.acao = 'abrir'
 AND (NEW.origem_qualquer = 1
      OR EXISTS (
          SELECT 1 FROM json_each(NEW.origens_json)
           WHERE type = 'text' AND instr(value, '/') > 0
             AND substr(value, instr(value, '/') + 1) != ''
             AND substr(value, instr(value, '/') + 1) NOT GLOB '*[^0-9]*'
             AND ((instr(value, ':') = 0 AND CAST(substr(value, instr(value, '/') + 1) AS INTEGER) < 8)
               OR (instr(value, ':') > 0 AND CAST(substr(value, instr(value, '/') + 1) AS INTEGER) < 32))
      ))
 AND EXISTS (
    SELECT 1 FROM rede_portas_restritas r
     WHERE r.nivel = 'so_origem_restrita' AND NEW.porta_inicio <= r.porta_fim AND NEW.porta_fim >= r.porta_inicio
)
BEGIN
    SELECT RAISE(ABORT, 'rede.porta_so_origem_restrita');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_emergencia
BEFORE INSERT ON rede_portas
WHEN NEW.acao = 'fechar' AND NEW.proto = 'tcp' AND EXISTS (
    SELECT 1 FROM rede_config c
     WHERE c.id = 1 AND c.porta_emergencia BETWEEN NEW.porta_inicio AND NEW.porta_fim
)
BEGIN
    SELECT RAISE(ABORT, 'rede.usar_fluxo_emergencia');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_imutaveis
BEFORE UPDATE OF id, acao, gancho, proto, porta_inicio, porta_fim, origens_json, origem_qualquer,
                 motor, comentario, criado_por, desafio_n3_hash, criado_em
ON rede_portas
WHEN NEW.id IS NOT OLD.id OR NEW.acao IS NOT OLD.acao OR NEW.gancho IS NOT OLD.gancho
  OR NEW.proto IS NOT OLD.proto OR NEW.porta_inicio IS NOT OLD.porta_inicio OR NEW.porta_fim IS NOT OLD.porta_fim
  OR NEW.origens_json IS NOT OLD.origens_json OR NEW.origem_qualquer IS NOT OLD.origem_qualquer
  OR NEW.motor IS NOT OLD.motor OR NEW.comentario IS NOT OLD.comentario OR NEW.criado_por IS NOT OLD.criado_por
  OR NEW.desafio_n3_hash IS NOT OLD.desafio_n3_hash OR NEW.criado_em IS NOT OLD.criado_em
BEGIN
    SELECT RAISE(ABORT, 'rede.porta_campos_imutaveis');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_removida_terminal
BEFORE UPDATE OF estado, removida_em ON rede_portas
WHEN OLD.estado = 'removida'
BEGIN
    SELECT RAISE(ABORT, 'rede.porta_removida');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_config_emergencia_coberta
BEFORE UPDATE OF porta_emergencia ON rede_config
WHEN EXISTS (
    SELECT 1 FROM rede_portas p
     WHERE p.acao = 'fechar' AND p.proto = 'tcp' AND p.estado != 'removida'
       AND NEW.porta_emergencia BETWEEN p.porta_inicio AND p.porta_fim
)
BEGIN
    SELECT RAISE(ABORT, 'rede.emergencia_coberta_por_fechar');
END;

-- 5. Faixas reservadas (lista embutida), proteções e bloqueios
CREATE TABLE IF NOT EXISTS rede_faixas_reservadas (
    familia     INTEGER NOT NULL CHECK (familia IN (4, 6)),
    inicio_hex  TEXT NOT NULL,
    fim_hex     TEXT NOT NULL,
    escopo      TEXT NOT NULL CHECK (escopo IN ('sempre', 'auto_e_sem_n3')),
    rotulo      TEXT NOT NULL CHECK (length(rotulo) BETWEEN 1 AND 80),
    PRIMARY KEY (familia, inicio_hex),
    CHECK ((familia = 4 AND length(inicio_hex) = 8 AND length(fim_hex) = 8)
        OR (familia = 6 AND length(inicio_hex) = 32 AND length(fim_hex) = 32)),
    CHECK (inicio_hex <= fim_hex AND inicio_hex NOT GLOB '*[^0-9a-f]*' AND fim_hex NOT GLOB '*[^0-9a-f]*')
);

INSERT INTO rede_faixas_reservadas (familia, inicio_hex, fim_hex, escopo, rotulo) VALUES
    (4, '00000000', '00ffffff', 'sempre', '0.0.0.0/8'),
    (4, '7f000000', '7fffffff', 'sempre', '127.0.0.0/8, laço'),
    (4, 'a9fe0000', 'a9feffff', 'sempre', '169.254.0.0/16, link local'),
    (4, 'e0000000', 'ffffffff', 'sempre', '224.0.0.0/3, multicast e reservado'),
    (4, '0a000000', '0affffff', 'auto_e_sem_n3', '10.0.0.0/8'),
    (4, '64400000', '647fffff', 'auto_e_sem_n3', '100.64.0.0/10'),
    (4, 'ac100000', 'ac1fffff', 'auto_e_sem_n3', '172.16.0.0/12'),
    (4, 'c0a80000', 'c0a8ffff', 'auto_e_sem_n3', '192.168.0.0/16'),
    (6, '00000000000000000000000000000000', '00000000000000000000000000000001', 'sempre', '::/127'),
    (6, '00000000000000000000ffff00000000', '00000000000000000000ffffffffffff', 'sempre', '::ffff:0:0/96, IPv4 mapeado'),
    (6, 'fe800000000000000000000000000000', 'febfffffffffffffffffffffffffffff', 'sempre', 'fe80::/10, link local'),
    (6, 'ff000000000000000000000000000000', 'ffffffffffffffffffffffffffffffff', 'sempre', 'ff00::/8, multicast'),
    (6, 'fc000000000000000000000000000000', 'fdffffffffffffffffffffffffffffff', 'auto_e_sem_n3', 'fc00::/7')
ON CONFLICT(familia, inicio_hex) DO NOTHING;

CREATE TRIGGER IF NOT EXISTS trg_rede_faixas_reservadas_sem_upd
BEFORE UPDATE ON rede_faixas_reservadas
BEGIN
    SELECT RAISE(ABORT, 'rede.lista_embutida');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_faixas_reservadas_sem_del
BEFORE DELETE ON rede_faixas_reservadas
BEGIN
    SELECT RAISE(ABORT, 'rede.lista_embutida');
END;

CREATE TABLE IF NOT EXISTS rede_protegidos (
    id          TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    cidr        TEXT NOT NULL CHECK (length(cidr) BETWEEN 3 AND 43),
    familia     INTEGER NOT NULL CHECK (familia IN (4, 6)),
    prefixo     INTEGER NOT NULL,
    inicio_hex  TEXT NOT NULL,
    fim_hex     TEXT NOT NULL,
    motivo      TEXT NOT NULL CHECK (length(motivo) BETWEEN 1 AND 120),
    criado_por  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    criado_em   INTEGER NOT NULL,
    UNIQUE (familia, inicio_hex, fim_hex),
    CHECK ((familia = 4 AND prefixo BETWEEN 8 AND 32 AND length(inicio_hex) = 8 AND length(fim_hex) = 8)
        OR (familia = 6 AND prefixo BETWEEN 16 AND 128 AND length(inicio_hex) = 32 AND length(fim_hex) = 32)),
    CHECK (inicio_hex <= fim_hex AND inicio_hex NOT GLOB '*[^0-9a-f]*' AND fim_hex NOT GLOB '*[^0-9a-f]*')
);

CREATE TRIGGER IF NOT EXISTS trg_rede_protegidos_so_admin
BEFORE INSERT ON rede_protegidos
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.criado_por AND papel = 'administrador'
       AND escopo_acesso = 'completo' AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'rede.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_protegidos_teto
BEFORE INSERT ON rede_protegidos
WHEN (SELECT COUNT(*) FROM rede_protegidos) >= 1024
BEGIN
    SELECT RAISE(ABORT, 'rede.protegidos_maximo');
END;

CREATE TABLE IF NOT EXISTS rede_bloqueios (
    id               TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    cidr             TEXT NOT NULL CHECK (length(cidr) BETWEEN 3 AND 43),
    familia          INTEGER NOT NULL CHECK (familia IN (4, 6)),
    prefixo          INTEGER NOT NULL,
    inicio_hex       TEXT NOT NULL,
    fim_hex          TEXT NOT NULL,
    camada           TEXT NOT NULL CHECK (camada IN ('l4', 'l7', 'ambas')),
    origem           TEXT NOT NULL CHECK (origem IN ('manual', 'auto_l4', 'auto_l7')),
    motivo           TEXT NOT NULL CHECK (length(motivo) BETWEEN 1 AND 200),
    criado_por       TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    desafio_n3_hash  TEXT CHECK (desafio_n3_hash IS NULL OR length(desafio_n3_hash) = 64),
    criado_em        INTEGER NOT NULL,
    expira_em        INTEGER,
    removido_em      INTEGER,
    removido_por     TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    alteracao_id     TEXT REFERENCES rede_alteracoes(id) ON DELETE SET NULL,
    CHECK ((familia = 4 AND prefixo BETWEEN 8 AND 32 AND length(inicio_hex) = 8 AND length(fim_hex) = 8)
        OR (familia = 6 AND prefixo BETWEEN 16 AND 128 AND length(inicio_hex) = 32 AND length(fim_hex) = 32)),
    CHECK (inicio_hex <= fim_hex AND inicio_hex NOT GLOB '*[^0-9a-f]*' AND fim_hex NOT GLOB '*[^0-9a-f]*'),
    CHECK ((origem = 'manual') = (criado_por IS NOT NULL)),
    CHECK (origem = 'manual' OR (desafio_n3_hash IS NULL AND expira_em IS NOT NULL
                                 AND expira_em <= criado_em + 86400
                                 AND ((familia = 4 AND prefixo = 32) OR (familia = 6 AND prefixo >= 64)))),
    CHECK (origem != 'auto_l4' OR camada = 'l4'),
    CHECK (origem != 'auto_l7' OR camada = 'l7'),
    CHECK (expira_em IS NULL OR expira_em > criado_em),
    CHECK (expira_em IS NOT NULL OR desafio_n3_hash IS NOT NULL),
    CHECK (expira_em IS NULL OR expira_em <= criado_em + 31536000),
    CHECK (desafio_n3_hash IS NOT NULL OR origem != 'manual'
           OR ((familia = 4 AND prefixo >= 24) OR (familia = 6 AND prefixo >= 48))),
    CHECK (desafio_n3_hash IS NOT NULL OR origem != 'manual' OR expira_em <= criado_em + 604800),
    CHECK (removido_por IS NULL OR removido_em IS NOT NULL)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_rede_bloqueios_ativo_unico
    ON rede_bloqueios(familia, inicio_hex, fim_hex, camada) WHERE removido_em IS NULL;

CREATE INDEX IF NOT EXISTS idx_rede_bloqueios_expira ON rede_bloqueios(expira_em) WHERE removido_em IS NULL;

CREATE INDEX IF NOT EXISTS idx_rede_bloqueios_alteracao ON rede_bloqueios(alteracao_id) WHERE alteracao_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_rede_bloqueios_origem_criado
    ON rede_bloqueios(origem, criado_em) WHERE origem IN ('auto_l4', 'auto_l7');

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_amplo_na_alteracao
BEFORE INSERT ON rede_bloqueios
WHEN ((NEW.familia = 4 AND NEW.prefixo < 24) OR (NEW.familia = 6 AND NEW.prefixo < 48))
 AND NOT EXISTS (
    SELECT 1 FROM rede_alteracoes a
     WHERE a.id = NEW.alteracao_id AND a.tipo = 'bloqueio_amplo' AND a.estado = 'aguardando_confirmacao'
)
BEGIN
    SELECT RAISE(ABORT, 'rede.bloqueio_amplo_sem_alteracao');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_manual_admin
BEFORE INSERT ON rede_bloqueios
WHEN NEW.origem = 'manual' AND NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.criado_por AND papel = 'administrador'
       AND escopo_acesso = 'completo' AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'rede.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_reservada
BEFORE INSERT ON rede_bloqueios
WHEN EXISTS (
    SELECT 1 FROM rede_faixas_reservadas r
     WHERE r.familia = NEW.familia
       AND NEW.inicio_hex <= r.fim_hex AND NEW.fim_hex >= r.inicio_hex
       AND (r.escopo = 'sempre' OR NEW.origem != 'manual' OR NEW.desafio_n3_hash IS NULL)
)
BEGIN
    SELECT RAISE(ABORT, 'rede.bloqueio_faixa_reservada');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_protegido
BEFORE INSERT ON rede_bloqueios
WHEN EXISTS (
    SELECT 1 FROM rede_protegidos p
     WHERE p.familia = NEW.familia AND NEW.inicio_hex <= p.fim_hex AND NEW.fim_hex >= p.inicio_hex
)
BEGIN
    SELECT RAISE(ABORT, 'rede.bloqueio_cobre_protegido');
END;

-- Teto de entradas ativas por contador mantido na escrita (sem COUNT a cada inserção)
CREATE TABLE IF NOT EXISTS rede_contadores (
    nome   TEXT PRIMARY KEY CHECK (nome IN ('bloqueios_ativos')),
    valor  INTEGER NOT NULL CHECK (valor >= 0)
);

INSERT INTO rede_contadores (nome, valor) VALUES ('bloqueios_ativos', 0) ON CONFLICT(nome) DO NOTHING;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_teto
BEFORE INSERT ON rede_bloqueios
WHEN NEW.removido_em IS NULL
 AND (SELECT valor FROM rede_contadores WHERE nome = 'bloqueios_ativos') >= 65536
BEGIN
    SELECT RAISE(ABORT, 'rede.bloqueios_maximo');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_conta_ins
AFTER INSERT ON rede_bloqueios
WHEN NEW.removido_em IS NULL
BEGIN
    UPDATE rede_contadores SET valor = valor + 1 WHERE nome = 'bloqueios_ativos';
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_conta_fim
AFTER UPDATE OF removido_em ON rede_bloqueios
WHEN OLD.removido_em IS NULL AND NEW.removido_em IS NOT NULL
BEGIN
    UPDATE rede_contadores SET valor = valor - 1 WHERE nome = 'bloqueios_ativos';
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_imutaveis
BEFORE UPDATE OF id, cidr, familia, prefixo, inicio_hex, fim_hex, camada, origem, motivo,
                 criado_por, desafio_n3_hash, criado_em
ON rede_bloqueios
WHEN NEW.id IS NOT OLD.id OR NEW.cidr IS NOT OLD.cidr OR NEW.familia IS NOT OLD.familia
  OR NEW.prefixo IS NOT OLD.prefixo OR NEW.inicio_hex IS NOT OLD.inicio_hex OR NEW.fim_hex IS NOT OLD.fim_hex
  OR NEW.camada IS NOT OLD.camada OR NEW.origem IS NOT OLD.origem OR NEW.motivo IS NOT OLD.motivo
  OR NEW.criado_por IS NOT OLD.criado_por OR NEW.desafio_n3_hash IS NOT OLD.desafio_n3_hash
  OR NEW.criado_em IS NOT OLD.criado_em
BEGIN
    SELECT RAISE(ABORT, 'rede.bloqueio_campos_imutaveis');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_encerrado
BEFORE UPDATE OF expira_em, removido_em, removido_por ON rede_bloqueios
WHEN OLD.removido_em IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'rede.bloqueio_encerrado');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_ativo_nao_apaga
BEFORE DELETE ON rede_bloqueios
WHEN OLD.removido_em IS NULL
BEGIN
    SELECT RAISE(ABORT, 'rede.bloqueio_ativo_nao_apaga');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_protegidos_encerra_bloqueios
AFTER INSERT ON rede_protegidos
BEGIN
    UPDATE rede_bloqueios
       SET removido_em = NEW.criado_em, removido_por = NEW.criado_por
     WHERE removido_em IS NULL AND familia = NEW.familia
       AND inicio_hex <= NEW.fim_hex AND fim_hex >= NEW.inicio_hex;
END;

-- 6. Banda: classes fixas e limites por item
CREATE TABLE IF NOT EXISTS rede_classes (
    classe         TEXT PRIMARY KEY CHECK (classe IN ('interativo', 'servicos', 'agentes', 'pesado', 'outros')),
    garantia_pct   INTEGER NOT NULL CHECK (garantia_pct BETWEEN 1 AND 90),
    teto_pct       INTEGER NOT NULL CHECK (teto_pct BETWEEN 5 AND 100),
    prioridade     INTEGER NOT NULL CHECK (prioridade BETWEEN 0 AND 7),
    atualizado_em  INTEGER NOT NULL,
    CHECK (teto_pct >= garantia_pct),
    CHECK (classe != 'interativo' OR (garantia_pct >= 10 AND teto_pct = 100 AND prioridade = 0)),
    CHECK (classe = 'interativo' OR prioridade >= 1)
);

INSERT INTO rede_classes (classe, garantia_pct, teto_pct, prioridade, atualizado_em) VALUES
    ('interativo', 20, 100, 0, 0),
    ('servicos',   30, 100, 2, 0),
    ('agentes',    25, 100, 3, 0),
    ('outros',     15, 100, 4, 0),
    ('pesado',     10,  60, 6, 0)
ON CONFLICT(classe) DO NOTHING;

CREATE TRIGGER IF NOT EXISTS trg_rede_classes_soma
AFTER UPDATE OF garantia_pct ON rede_classes
WHEN (SELECT SUM(garantia_pct) FROM rede_classes) > 100
BEGIN
    SELECT RAISE(ABORT, 'rede.garantias_acima_de_100');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_config_interativo_piso
BEFORE UPDATE OF banda_ligada, link_subida_kbit, link_descida_kbit ON rede_config
WHEN NEW.banda_ligada = 1 AND EXISTS (
    SELECT 1 FROM rede_classes
     WHERE classe = 'interativo'
       AND (NEW.link_subida_kbit * garantia_pct < 200000
         OR NEW.link_descida_kbit * garantia_pct < 200000)
)
BEGIN
    SELECT RAISE(ABORT, 'rede.interativo_abaixo_do_piso');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_classes_interativo_piso
AFTER UPDATE OF garantia_pct ON rede_classes
WHEN NEW.classe = 'interativo' AND EXISTS (
    SELECT 1 FROM rede_config
     WHERE id = 1 AND banda_ligada = 1
       AND (link_subida_kbit * NEW.garantia_pct < 200000
         OR link_descida_kbit * NEW.garantia_pct < 200000)
)
BEGIN
    SELECT RAISE(ABORT, 'rede.interativo_abaixo_do_piso');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_classes_fixas
BEFORE DELETE ON rede_classes
BEGIN
    SELECT RAISE(ABORT, 'rede.classe_fixa');
END;

CREATE TABLE IF NOT EXISTS rede_limites (
    id                 TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    alvo_tipo          TEXT NOT NULL CHECK (alvo_tipo IN ('app', 'publicado', 'conteiner', 'unidade', 'pessoa', 'porta_local')),
    alvo_ref           TEXT NOT NULL CHECK (length(alvo_ref) BETWEEN 1 AND 128 AND alvo_ref NOT GLOB '*[^a-zA-Z0-9@._:-]*'),
    classe             TEXT NOT NULL REFERENCES rede_classes(classe) ON DELETE RESTRICT,
    teto_saida_kbit    INTEGER CHECK (teto_saida_kbit IS NULL OR teto_saida_kbit BETWEEN 256 AND 100000000),
    teto_entrada_kbit  INTEGER CHECK (teto_entrada_kbit IS NULL OR teto_entrada_kbit BETWEEN 256 AND 100000000),
    cota_mensal_bytes  INTEGER CHECK (cota_mensal_bytes IS NULL OR cota_mensal_bytes >= 104857600),
    cota_acao          TEXT NOT NULL DEFAULT 'avisar' CHECK (cota_acao IN ('avisar', 'limitar')),
    cota_limitar_kbit  INTEGER CHECK (cota_limitar_kbit IS NULL OR cota_limitar_kbit BETWEEN 256 AND 100000000),
    criado_por         TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    criado_em          INTEGER NOT NULL,
    atualizado_em      INTEGER NOT NULL,
    UNIQUE (alvo_tipo, alvo_ref),
    CHECK (classe != 'interativo'),
    CHECK (cota_acao = 'avisar' OR (cota_mensal_bytes IS NOT NULL AND cota_limitar_kbit IS NOT NULL)),
    CHECK (alvo_tipo != 'porta_local'
           OR ((alvo_ref GLOB 'tcp:[1-9]*' OR alvo_ref GLOB 'udp:[1-9]*')
               AND substr(alvo_ref, 5) NOT GLOB '*[^0-9]*'
               AND CAST(substr(alvo_ref, 5) AS INTEGER) BETWEEN 1 AND 65535))
);

CREATE TRIGGER IF NOT EXISTS trg_rede_limites_so_admin
BEFORE INSERT ON rede_limites
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.criado_por AND papel = 'administrador'
       AND escopo_acesso = 'completo' AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'rede.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_limites_teto
BEFORE INSERT ON rede_limites
WHEN (SELECT COUNT(*) FROM rede_limites) >= 64
BEGIN
    SELECT RAISE(ABORT, 'rede.limites_maximo');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_limites_emergencia
BEFORE INSERT ON rede_limites
WHEN NEW.alvo_tipo = 'porta_local' AND substr(NEW.alvo_ref, 1, 4) = 'tcp:'
 AND CAST(substr(NEW.alvo_ref, 5) AS INTEGER) = (SELECT porta_emergencia FROM rede_config WHERE id = 1)
BEGIN
    SELECT RAISE(ABORT, 'rede.item_interativo');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_limites_emergencia_upd
BEFORE UPDATE OF alvo_tipo, alvo_ref ON rede_limites
WHEN NEW.alvo_tipo = 'porta_local' AND substr(NEW.alvo_ref, 1, 4) = 'tcp:'
 AND CAST(substr(NEW.alvo_ref, 5) AS INTEGER) = (SELECT porta_emergencia FROM rede_config WHERE id = 1)
BEGIN
    SELECT RAISE(ABORT, 'rede.item_interativo');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_config_emergencia_em_limites
BEFORE UPDATE OF porta_emergencia ON rede_config
WHEN EXISTS (
    SELECT 1 FROM rede_limites l
     WHERE l.alvo_tipo = 'porta_local' AND substr(l.alvo_ref, 1, 4) = 'tcp:'
       AND CAST(substr(l.alvo_ref, 5) AS INTEGER) = NEW.porta_emergencia
)
BEGIN
    SELECT RAISE(ABORT, 'rede.item_interativo');
END;

-- 7. Marco da interface WAN (total do mês exato entre religadas do servico)
CREATE TABLE IF NOT EXISTS rede_marcos_interface (
    interface   TEXT PRIMARY KEY
                CHECK (length(interface) BETWEEN 1 AND 15 AND interface NOT GLOB '*[^a-zA-Z0-9._-]*'),
    boot_id     TEXT NOT NULL CHECK (length(boot_id) = 36),
    rx_bytes    INTEGER NOT NULL CHECK (rx_bytes >= 0),
    tx_bytes    INTEGER NOT NULL CHECK (tx_bytes >= 0),
    gravado_em  INTEGER NOT NULL
);

-- 8. Controle atômico de emissão dos resumos diários do escudo (`C11-26`)
CREATE TABLE IF NOT EXISTS rede_escudo_resumos_emitidos (
    dia_utc            INTEGER NOT NULL CHECK (dia_utc >= 0 AND dia_utc % 86400 = 0),
    origem             TEXT NOT NULL CHECK (origem IN ('auto_l4', 'auto_l7')),
    total_bloqueios    INTEGER NOT NULL CHECK (total_bloqueios >= 0),
    origens_distintas  INTEGER NOT NULL CHECK (origens_distintas >= 0),
    emitido_em         INTEGER NOT NULL,
    PRIMARY KEY (dia_utc, origem)
);

-- =============================================================================
-- CADERNO-7 (navegador, CDP, WARP, extensão) · fonte: crates/navegadores/src/c7/repositorio.rs
-- =============================================================================

-- 1. Perfis gerenciados de navegador no nó (persistente 0700 vs efêmero limpo NAV-03)
CREATE TABLE IF NOT EXISTS navegador_perfis (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    area_id             TEXT REFERENCES areas(id) ON DELETE SET NULL,
    tipo                TEXT NOT NULL CHECK (tipo IN (
                            'persistente_pessoa',
                            'persistente_funcionario',
                            'persistente_site',
                            'efemero'
                        )),
    motor               TEXT NOT NULL DEFAULT 'chrome' CHECK (motor IN ('chrome', 'cloak')),
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    funcionario_id      INTEGER,
    site_id             INTEGER REFERENCES navegadores_site(id) ON DELETE CASCADE,
    no_id               TEXT REFERENCES nos_usuarios_so(no_id) ON DELETE SET NULL,
    dir_rel             TEXT NOT NULL
                        CHECK (
                            length(dir_rel) BETWEEN 1 AND 240
                            AND substr(dir_rel, 1, 1) != '/'
                            AND instr(dir_rel, '..') = 0
                            AND instr(dir_rel, '\') = 0
                        ),
    estado              TEXT NOT NULL DEFAULT 'desligado'
                        CHECK (estado IN ('desligado', 'iniciando', 'ligado', 'encerrando', 'erro')),
    max_abas            INTEGER NOT NULL DEFAULT 8 CHECK (max_abas BETWEEN 1 AND 8),
    ocioso_min          INTEGER NOT NULL DEFAULT 15 CHECK (ocioso_min BETWEEN 2 AND 120),
    abas_abertas_qtd    INTEGER NOT NULL DEFAULT 0 CHECK (abas_abertas_qtd BETWEEN 0 AND 8),
    abas_salvas_json    TEXT NOT NULL DEFAULT '[]',
    semente_fp_sha256   TEXT NOT NULL DEFAULT ''
                        CHECK (semente_fp_sha256 = '' OR length(semente_fp_sha256) = 64),
    ultimo_uso_em       INTEGER,
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    CHECK (tipo != 'efemero' OR (abas_salvas_json = '[]' AND ocioso_min <= 10)),
    CHECK (tipo != 'persistente_site' OR site_id IS NOT NULL),
    CHECK (tipo != 'persistente_funcionario' OR funcionario_id IS NOT NULL),
    CHECK (abas_abertas_qtd <= max_abas)
);

CREATE INDEX IF NOT EXISTS idx_nav_perfis_pessoa_estado ON navegador_perfis(pessoa, estado);

CREATE INDEX IF NOT EXISTS idx_nav_perfis_no            ON navegador_perfis(no_id) WHERE no_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_nav_perfis_site          ON navegador_perfis(site_id) WHERE site_id IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_nav_perfis_bloqueia_so_apps_ins
BEFORE INSERT ON navegador_perfis
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_perfis_bloqueia_so_apps_upd
BEFORE UPDATE OF pessoa ON navegador_perfis
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_perfis_exige_conta_ativa_ins
BEFORE INSERT ON navegador_perfis
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'conta.inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_perfis_exige_conta_ativa_upd
BEFORE UPDATE OF pessoa ON navegador_perfis
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'conta.inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_perfis_isolamento_a7_ins
BEFORE INSERT ON navegador_perfis
WHEN NEW.no_id IS NOT NULL
 AND NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_perfis_isolamento_a7_upd
BEFORE UPDATE OF no_id, pessoa ON navegador_perfis
WHEN NEW.no_id IS NOT NULL
 AND NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

-- 2. Contadores mantidos na escrita por pessoa (zero COUNT(*) em leitura de tela)
CREATE TABLE IF NOT EXISTS navegador_contadores (
    pessoa                      TEXT PRIMARY KEY REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    ajudas_abertas              INTEGER NOT NULL DEFAULT 0 CHECK (ajudas_abertas >= 0),
    consentimentos_pendentes    INTEGER NOT NULL DEFAULT 0 CHECK (consentimentos_pendentes >= 0),
    sessoes_cdp_ativas          INTEGER NOT NULL DEFAULT 0 CHECK (sessoes_cdp_ativas >= 0),
    atualizado_em               INTEGER NOT NULL
);

-- 3. Pedidos de intervenção humana no navegador (pedir_ajuda_navegador, NAV-06, Push neutro)
CREATE TABLE IF NOT EXISTS navegador_ajudas (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    origem_tipo         TEXT NOT NULL CHECK (origem_tipo IN (
                            'perfil_cdp', 'funcionario', 'site', 'extensao', 'pc_chrome', 'nuvem'
                        )),
    perfil_id           TEXT REFERENCES navegador_perfis(id) ON DELETE SET NULL,
    chrome_sessao_id    INTEGER REFERENCES chrome_sessoes(id) ON DELETE SET NULL,
    no_id               TEXT REFERENCES nos_usuarios_so(no_id) ON DELETE SET NULL,
    conversa_id         INTEGER,
    motivo              TEXT NOT NULL CHECK (length(CAST(motivo AS BLOB)) BETWEEN 1 AND 500),
    host_alvo           TEXT NOT NULL DEFAULT ''
                        CHECK (
                            length(host_alvo) <= 253
                            AND instr(host_alvo, '?') = 0
                            AND instr(host_alvo, '#') = 0
                            AND instr(host_alvo, '://') = 0
                        ),
    ref_push            TEXT NOT NULL UNIQUE CHECK (length(ref_push) >= 32),
    estado              TEXT NOT NULL DEFAULT 'aberta'
                        CHECK (estado IN ('aberta', 'assumida', 'devolvida', 'recusada', 'expirada')),
    recado_pessoa       TEXT NOT NULL DEFAULT '' CHECK (length(CAST(recado_pessoa AS BLOB)) <= 500),
    sinais_texto_json   TEXT NOT NULL DEFAULT '[]',
    purga_liberada      INTEGER NOT NULL DEFAULT 0 CHECK (purga_liberada IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    resolvido_em        INTEGER,
    expira_em           INTEGER NOT NULL,
    CHECK (expira_em > criado_em),
    CHECK ((estado IN ('devolvida', 'recusada', 'expirada')) = (resolvido_em IS NOT NULL)),
    CHECK (purga_liberada = 0 OR estado IN ('devolvida', 'recusada', 'expirada'))
);

CREATE INDEX IF NOT EXISTS idx_nav_ajudas_pessoa_estado ON navegador_ajudas(pessoa, estado, criado_em DESC);

CREATE INDEX IF NOT EXISTS idx_nav_ajudas_expira        ON navegador_ajudas(expira_em) WHERE estado IN ('aberta', 'assumida');

CREATE INDEX IF NOT EXISTS idx_nav_ajudas_purga         ON navegador_ajudas(resolvido_em) WHERE estado IN ('devolvida', 'recusada', 'expirada');

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_bloqueia_so_apps_ins
BEFORE INSERT ON navegador_ajudas
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_bloqueia_so_apps_upd
BEFORE UPDATE OF pessoa ON navegador_ajudas
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_exige_conta_ativa_ins
BEFORE INSERT ON navegador_ajudas
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'conta.inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_exige_conta_ativa_upd
BEFORE UPDATE OF pessoa ON navegador_ajudas
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'conta.inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_isolamento_a7_ins
BEFORE INSERT ON navegador_ajudas
WHEN NEW.no_id IS NOT NULL
 AND NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_isolamento_a7_upd
BEFORE UPDATE OF no_id, pessoa ON navegador_ajudas
WHEN NEW.no_id IS NOT NULL
 AND NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_terminal
BEFORE UPDATE OF estado ON navegador_ajudas
WHEN OLD.estado IN ('devolvida', 'recusada', 'expirada')
 AND NEW.estado != OLD.estado
BEGIN
    SELECT RAISE(ABORT, 'navegador.ajuda_ja_encerrada');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_protege_terminal_del
BEFORE DELETE ON navegador_ajudas
WHEN OLD.estado IN ('devolvida', 'recusada', 'expirada')
 AND OLD.purga_liberada = 0
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.pessoa)
BEGIN
    SELECT RAISE(ABORT, 'navegador.ajuda_ja_encerrada');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_cont_ins
AFTER INSERT ON navegador_ajudas
WHEN NEW.estado IN ('aberta', 'assumida')
BEGIN
    INSERT INTO navegador_contadores (pessoa, ajudas_abertas, consentimentos_pendentes, sessoes_cdp_ativas, atualizado_em)
    VALUES (NEW.pessoa, 1, 0, 0, NEW.criado_em)
    ON CONFLICT(pessoa) DO UPDATE SET
        ajudas_abertas = navegador_contadores.ajudas_abertas + 1,
        atualizado_em  = excluded.atualizado_em;
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_cont_upd
AFTER UPDATE OF estado ON navegador_ajudas
WHEN (OLD.estado IN ('aberta', 'assumida')) != (NEW.estado IN ('aberta', 'assumida'))
BEGIN
    UPDATE navegador_contadores
       SET ajudas_abertas = MAX(0, ajudas_abertas + CASE WHEN NEW.estado IN ('aberta', 'assumida') THEN 1 ELSE -1 END),
           atualizado_em  = COALESCE(NEW.resolvido_em, NEW.criado_em)
     WHERE pessoa = NEW.pessoa;
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_ajudas_cont_del
AFTER DELETE ON navegador_ajudas
WHEN OLD.estado IN ('aberta', 'assumida')
BEGIN
    UPDATE navegador_contadores
       SET ajudas_abertas = MAX(0, ajudas_abertas - 1),
           atualizado_em  = OLD.criado_em
     WHERE pessoa = OLD.pessoa;
END;

-- 4. Sessões vivas de visualização e controle CDP ao vivo (PS-N3, PS-N5, S-23)
CREATE TABLE IF NOT EXISTS navegador_sessoes_cdp (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    perfil_id           TEXT NOT NULL REFERENCES navegador_perfis(id) ON DELETE CASCADE,
    dono_pessoa         TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    area_id             TEXT REFERENCES areas(id) ON DELETE SET NULL,
    modo_controle       TEXT NOT NULL DEFAULT 'observar' CHECK (modo_controle IN ('observar', 'assumido')),
    superficie          TEXT NOT NULL DEFAULT 'desktop' CHECK (superficie IN ('desktop', 'mobile', 'web')),
    estado              TEXT NOT NULL DEFAULT 'ativa' CHECK (estado IN ('ativa', 'pausada', 'encerrada')),
    fps_alvo            INTEGER NOT NULL DEFAULT 12 CHECK (fps_alvo BETWEEN 0 AND 12),
    largura             INTEGER NOT NULL DEFAULT 1280 CHECK (largura BETWEEN 320 AND 2560),
    altura              INTEGER NOT NULL DEFAULT 800 CHECK (altura BETWEEN 320 AND 1600),
    dpr_x100            INTEGER NOT NULL DEFAULT 100 CHECK (dpr_x100 BETWEEN 100 AND 200),
    assinantes_qtd      INTEGER NOT NULL DEFAULT 0 CHECK (assinantes_qtd >= 0),
    ajuda_id            TEXT REFERENCES navegador_ajudas(id) ON DELETE SET NULL,
    purga_liberada      INTEGER NOT NULL DEFAULT 0 CHECK (purga_liberada IN (0, 1)),
    iniciada_em         INTEGER NOT NULL,
    ultima_entrada_em   INTEGER,
    expira_em           INTEGER NOT NULL,
    encerrada_em        INTEGER,
    CHECK (expira_em > iniciada_em AND expira_em <= iniciada_em + 28800),
    CHECK ((estado = 'encerrada') = (encerrada_em IS NOT NULL)),
    CHECK (purga_liberada = 0 OR estado = 'encerrada')
);

CREATE INDEX IF NOT EXISTS idx_nav_sess_cdp_dono   ON navegador_sessoes_cdp(dono_pessoa, estado);

CREATE INDEX IF NOT EXISTS idx_nav_sess_cdp_perfil ON navegador_sessoes_cdp(perfil_id, estado);

CREATE INDEX IF NOT EXISTS idx_nav_sess_cdp_expira ON navegador_sessoes_cdp(expira_em) WHERE estado != 'encerrada';

CREATE INDEX IF NOT EXISTS idx_nav_sess_cdp_purga  ON navegador_sessoes_cdp(encerrada_em) WHERE estado = 'encerrada';

CREATE TRIGGER IF NOT EXISTS trg_nav_sess_cdp_dono_ins
BEFORE INSERT ON navegador_sessoes_cdp
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.dono_pessoa AND (escopo_acesso = 'so_apps' OR estado != 'ativa'))
  OR NOT EXISTS (SELECT 1 FROM navegador_perfis p WHERE p.id = NEW.perfil_id AND p.pessoa = NEW.dono_pessoa)
BEGIN
    SELECT RAISE(ABORT, 'navegador.somente_dono');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_sess_cdp_dono_upd
BEFORE UPDATE OF dono_pessoa, perfil_id ON navegador_sessoes_cdp
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.dono_pessoa AND (escopo_acesso = 'so_apps' OR estado != 'ativa'))
  OR NOT EXISTS (SELECT 1 FROM navegador_perfis p WHERE p.id = NEW.perfil_id AND p.pessoa = NEW.dono_pessoa)
BEGIN
    SELECT RAISE(ABORT, 'navegador.somente_dono');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_sess_cdp_terminal
BEFORE UPDATE OF estado ON navegador_sessoes_cdp
WHEN OLD.estado = 'encerrada' AND NEW.estado != 'encerrada'
BEGIN
    SELECT RAISE(ABORT, 'navegador.sessao_encerrada');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_sess_cdp_protege_terminal_del
BEFORE DELETE ON navegador_sessoes_cdp
WHEN OLD.estado = 'encerrada'
 AND OLD.purga_liberada = 0
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.dono_pessoa)
 AND EXISTS (SELECT 1 FROM navegador_perfis WHERE id = OLD.perfil_id)
BEGIN
    SELECT RAISE(ABORT, 'navegador.sessao_encerrada');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_sess_cdp_cont_ins
AFTER INSERT ON navegador_sessoes_cdp
WHEN NEW.estado IN ('ativa', 'pausada')
BEGIN
    INSERT INTO navegador_contadores (pessoa, ajudas_abertas, consentimentos_pendentes, sessoes_cdp_ativas, atualizado_em)
    VALUES (NEW.dono_pessoa, 0, 0, 1, NEW.iniciada_em)
    ON CONFLICT(pessoa) DO UPDATE SET
        sessoes_cdp_ativas = navegador_contadores.sessoes_cdp_ativas + 1,
        atualizado_em      = excluded.atualizado_em;
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_sess_cdp_cont_upd
AFTER UPDATE OF estado ON navegador_sessoes_cdp
WHEN (OLD.estado IN ('ativa', 'pausada')) != (NEW.estado IN ('ativa', 'pausada'))
BEGIN
    UPDATE navegador_contadores
       SET sessoes_cdp_ativas = MAX(0, sessoes_cdp_ativas + CASE WHEN NEW.estado IN ('ativa', 'pausada') THEN 1 ELSE -1 END),
           atualizado_em      = COALESCE(NEW.encerrada_em, NEW.iniciada_em)
     WHERE pessoa = NEW.dono_pessoa;
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_sess_cdp_cont_del
AFTER DELETE ON navegador_sessoes_cdp
WHEN OLD.estado IN ('ativa', 'pausada')
BEGIN
    UPDATE navegador_contadores
       SET sessoes_cdp_ativas = MAX(0, sessoes_cdp_ativas - 1),
           atualizado_em      = OLD.iniciada_em
     WHERE pessoa = OLD.dono_pessoa;
END;

-- 5. Configuração e estado vivo do Proxy SOCKS5 local WARP (singleton id = 1, bind estritamente loopback!)
CREATE TABLE IF NOT EXISTS proxy_warp_config (
    id                      INTEGER PRIMARY KEY CHECK (id = 1),
    habilitado              INTEGER NOT NULL DEFAULT 1 CHECK (habilitado IN (0, 1)),
    bind_host               TEXT NOT NULL DEFAULT '127.0.0.1'
                            CHECK (bind_host IN ('127.0.0.1', '::1')),
    bind_porta              INTEGER NOT NULL DEFAULT 40100 CHECK (bind_porta BETWEEN 1024 AND 65535),
    estado                  TEXT NOT NULL DEFAULT 'desligado'
                            CHECK (estado IN ('desligado', 'iniciando', 'saudavel', 'degradado', 'vazamento_ip', 'indisponivel')),
    url_sonda               TEXT NOT NULL DEFAULT 'https://cloudflare.com/cdn-cgi/trace'
                            CHECK (url_sonda LIKE 'https://%' AND instr(url_sonda, '@') = 0 AND length(url_sonda) <= 512),
    intervalo_sonda_s       INTEGER NOT NULL DEFAULT 180 CHECK (intervalo_sonda_s BETWEEN 60 AND 900),
    ultimo_ip_saida         TEXT NOT NULL DEFAULT '' CHECK (length(ultimo_ip_saida) <= 64),
    ip_direto_host          TEXT NOT NULL DEFAULT '' CHECK (length(ip_direto_host) <= 64),
    latencia_ms             INTEGER CHECK (latencia_ms IS NULL OR latencia_ms >= 0),
    falhas_seguidas         INTEGER NOT NULL DEFAULT 0 CHECK (falhas_seguidas >= 0),
    ultimo_reinicio_em      INTEGER,
    ultimo_recadastro_em    INTEGER,
    recadastro_origem       TEXT NOT NULL DEFAULT 'vigia_saude_warp'
                            CHECK (recadastro_origem IN ('vigia_saude_warp', 'nivel3_direto')),
    ultima_sonda_em         INTEGER,
    etag                    TEXT NOT NULL DEFAULT '',
    atualizado_em           INTEGER NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_proxy_warp_sem_vazamento_saudavel_ins
BEFORE INSERT ON proxy_warp_config
WHEN NEW.estado = 'saudavel'
 AND (NEW.ultimo_ip_saida = '' OR (NEW.ip_direto_host != '' AND NEW.ultimo_ip_saida = NEW.ip_direto_host))
BEGIN
    SELECT RAISE(ABORT, 'proxy.warp_vazamento_ip');
END;

CREATE TRIGGER IF NOT EXISTS trg_proxy_warp_sem_vazamento_saudavel_upd
BEFORE UPDATE OF estado, ultimo_ip_saida, ip_direto_host ON proxy_warp_config
WHEN NEW.estado = 'saudavel'
 AND (NEW.ultimo_ip_saida = '' OR (NEW.ip_direto_host != '' AND NEW.ultimo_ip_saida = NEW.ip_direto_host))
BEGIN
    SELECT RAISE(ABORT, 'proxy.warp_vazamento_ip');
END;

CREATE TRIGGER IF NOT EXISTS trg_proxy_warp_cooldown_recadastro
BEFORE UPDATE OF ultimo_recadastro_em ON proxy_warp_config
WHEN OLD.ultimo_recadastro_em IS NOT NULL
 AND NEW.recadastro_origem = 'vigia_saude_warp'
 AND (
     NEW.ultimo_recadastro_em IS NULL
     OR (NEW.ultimo_recadastro_em != OLD.ultimo_recadastro_em AND NEW.ultimo_recadastro_em < OLD.ultimo_recadastro_em + 21600)
 )
BEGIN
    SELECT RAISE(ABORT, 'proxy.warp_cooldown_recadastro');
END;

CREATE TRIGGER IF NOT EXISTS trg_proxy_warp_config_protege_singleton_del
BEFORE DELETE ON proxy_warp_config
WHEN OLD.id = 1
BEGIN
    SELECT RAISE(ABORT, 'proxy.warp_config_protegida');
END;

-- 6. Trilha de operações do Ajudante para WARP e binários de navegador (emenda C3-29/C3-31, sem FK RESTRICT!)
CREATE TABLE IF NOT EXISTS proxy_warp_ajudante_ops (
    id_operacao         TEXT PRIMARY KEY CHECK (length(id_operacao) BETWEEN 16 AND 128),
    acao                TEXT NOT NULL CHECK (acao IN (
                            'proxy_warp_iniciar',
                            'proxy_warp_parar',
                            'proxy_warp_reiniciar',
                            'proxy_warp_recadastrar',
                            'navegador_runtime_instalar',
                            'navegador_runtime_atualizar'
                        )),
    origem_autorizacao  TEXT NOT NULL CHECK (origem_autorizacao IN ('nivel3_direto', 'vigia_saude_warp')),
    solicitante_pessoa  TEXT REFERENCES auth_contas(pessoa) ON DELETE SET NULL,
    desafio_n3_id       TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    desafio_n3_hash     TEXT CHECK (desafio_n3_hash IS NULL OR length(desafio_n3_hash) = 64),
    estado              TEXT NOT NULL DEFAULT 'pendente'
                        CHECK (estado IN ('pendente', 'concluida', 'recusada', 'falhou')),
    resumo_sanitizado   TEXT NOT NULL DEFAULT '' CHECK (length(CAST(resumo_sanitizado AS BLOB)) <= 400),
    criado_em           INTEGER NOT NULL,
    concluido_em        INTEGER,
    CHECK (origem_autorizacao != 'vigia_saude_warp' OR acao IN ('proxy_warp_reiniciar', 'proxy_warp_recadastrar')),
    CHECK (origem_autorizacao != 'nivel3_direto' OR (solicitante_pessoa IS NOT NULL AND desafio_n3_hash IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS idx_warp_aj_ops_criado ON proxy_warp_ajudante_ops(criado_em DESC);

-- 7. Regras de roteamento de saída por pessoa e domínio registrável (NAV-07, NAV-09)
CREATE TABLE IF NOT EXISTS navegador_rotas_saida (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    dominio_registravel TEXT NOT NULL
                        CHECK (
                            length(dominio_registravel) BETWEEN 4 AND 253
                            AND dominio_registravel = lower(dominio_registravel)
                            AND instr(dominio_registravel, '.') > 1
                            AND instr(dominio_registravel, '://') = 0
                            AND instr(dominio_registravel, '/') = 0
                            AND dominio_registravel NOT IN ('localhost', 'com.br', 'net.br', 'org.br', 'co.uk')
                            AND dominio_registravel NOT LIKE '%.localhost'
                            AND dominio_registravel NOT LIKE '%.local'
                            AND dominio_registravel NOT LIKE '%.internal'
                            AND dominio_registravel NOT LIKE '%.arpa'
                        ),
    preferencia         TEXT NOT NULL DEFAULT 'warp'
                        CHECK (preferencia IN ('pc_depois_warp', 'warp', 'pc', 'direto')),
    no_id               TEXT REFERENCES nos_usuarios_so(no_id) ON DELETE SET NULL,
    exigir_proxy        INTEGER NOT NULL DEFAULT 0 CHECK (exigir_proxy IN (0, 1)),
    incluir_subdominios INTEGER NOT NULL DEFAULT 1 CHECK (incluir_subdominios IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    UNIQUE (pessoa, dominio_registravel),
    CHECK (preferencia != 'pc' OR no_id IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_nav_rotas_pessoa ON navegador_rotas_saida(pessoa);

CREATE TRIGGER IF NOT EXISTS trg_nav_rotas_bloqueia_so_apps_ins
BEFORE INSERT ON navegador_rotas_saida
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_rotas_bloqueia_so_apps_upd
BEFORE UPDATE OF pessoa ON navegador_rotas_saida
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_rotas_exige_conta_ativa_ins
BEFORE INSERT ON navegador_rotas_saida
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'conta.inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_rotas_exige_conta_ativa_upd
BEFORE UPDATE OF pessoa ON navegador_rotas_saida
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'conta.inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_rotas_isolamento_a7_ins
BEFORE INSERT ON navegador_rotas_saida
WHEN NEW.no_id IS NOT NULL
 AND NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_nav_rotas_isolamento_a7_upd
BEFORE UPDATE OF no_id, pessoa ON navegador_rotas_saida
WHEN NEW.no_id IS NOT NULL
 AND NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

-- 8. Preferências de proxy e Chrome no computador pareado (PC-08, PC-09, PC-12, A7)
CREATE TABLE IF NOT EXISTS no_proxy_preferencias (
    pessoa                      TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    no_id                       TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    modo_navegador              TEXT NOT NULL DEFAULT 'lista_sites'
                                CHECK (modo_navegador IN ('lista_sites', 'todos_sites')),
    permitir_sem_perguntar      INTEGER NOT NULL DEFAULT 0 CHECK (permitir_sem_perguntar IN (0, 1)),
    permitir_chrome_em_rotina   INTEGER NOT NULL DEFAULT 0 CHECK (permitir_chrome_em_rotina IN (0, 1)),
    proxy_habilitado_no_pc      INTEGER NOT NULL DEFAULT 1 CHECK (proxy_habilitado_no_pc IN (0, 1)),
    atualizado_em               INTEGER NOT NULL,
    PRIMARY KEY (pessoa, no_id)
);

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_pref_a7_ins
BEFORE INSERT ON no_proxy_preferencias
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_pref_a7_upd
BEFORE UPDATE OF no_id, pessoa ON no_proxy_preferencias
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

-- 9. Consentimentos granulares por (pessoa, no_id, dominio_registravel, recurso) (PC-08, A7)
CREATE TABLE IF NOT EXISTS no_proxy_consentimentos (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    no_id               TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    dominio_registravel TEXT NOT NULL
                        CHECK (
                            length(dominio_registravel) BETWEEN 4 AND 253
                            AND dominio_registravel = lower(dominio_registravel)
                            AND instr(dominio_registravel, '.') > 1
                            AND instr(dominio_registravel, '://') = 0
                            AND instr(dominio_registravel, '/') = 0
                            AND dominio_registravel NOT IN ('localhost', 'com.br', 'net.br', 'org.br', 'co.uk')
                            AND dominio_registravel NOT LIKE '%.localhost'
                            AND dominio_registravel NOT LIKE '%.local'
                            AND dominio_registravel NOT LIKE '%.internal'
                            AND dominio_registravel NOT LIKE '%.arpa'
                        ),
    recurso             TEXT NOT NULL CHECK (recurso IN ('proxy_pc', 'chrome_pc')),
    decisao             TEXT NOT NULL CHECK (decisao IN ('desta_vez', 'sempre', 'negar')),
    aprovado_por_ator   TEXT NOT NULL DEFAULT 'pessoa' CHECK (aprovado_por_ator = 'pessoa'),
    origem_decisao      TEXT NOT NULL CHECK (origem_decisao IN ('pessoa_tela', 'pessoa_por_ti')),
    conversa_id         INTEGER,
    expira_em           INTEGER,
    revogado_em         INTEGER,
    purga_liberada      INTEGER NOT NULL DEFAULT 0 CHECK (purga_liberada IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    CHECK (
        (decisao = 'desta_vez' AND conversa_id IS NOT NULL AND expira_em IS NOT NULL AND expira_em > criado_em AND expira_em <= criado_em + 43200)
        OR (decisao IN ('sempre', 'negar') AND expira_em IS NULL)
    ),
    CHECK (purga_liberada = 0 OR revogado_em IS NOT NULL)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_no_proxy_cons_ativo_perm
    ON no_proxy_consentimentos(pessoa, no_id, dominio_registravel, recurso)
    WHERE decisao IN ('sempre', 'negar') AND revogado_em IS NULL;

CREATE INDEX IF NOT EXISTS idx_no_proxy_cons_expira
    ON no_proxy_consentimentos(expira_em)
    WHERE expira_em IS NOT NULL AND revogado_em IS NULL;

CREATE INDEX IF NOT EXISTS idx_no_proxy_cons_purga
    ON no_proxy_consentimentos(revogado_em)
    WHERE revogado_em IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_cons_a7_ins
BEFORE INSERT ON no_proxy_consentimentos
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_cons_a7_upd
BEFORE UPDATE OF no_id, pessoa ON no_proxy_consentimentos
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_cons_revogacao_irreversivel
BEFORE UPDATE OF revogado_em ON no_proxy_consentimentos
WHEN OLD.revogado_em IS NOT NULL AND NEW.revogado_em IS NULL
BEGIN
    SELECT RAISE(ABORT, 'proxy.consentimento_revogado');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_cons_protege_revogado_del
BEFORE DELETE ON no_proxy_consentimentos
WHEN OLD.revogado_em IS NOT NULL
 AND OLD.purga_liberada = 0
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.pessoa)
 AND EXISTS (SELECT 1 FROM nos_usuarios_so WHERE no_id = OLD.no_id)
BEGIN
    SELECT RAISE(ABORT, 'proxy.consentimento_revogado');
END;

-- 10. Pedidos pendentes de aprovação de domínio inédito no PC (conversa e rotina pausada)
CREATE TABLE IF NOT EXISTS no_proxy_pedidos (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    no_id               TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    dominio_registravel TEXT NOT NULL
                        CHECK (
                            length(dominio_registravel) BETWEEN 4 AND 253
                            AND dominio_registravel = lower(dominio_registravel)
                            AND instr(dominio_registravel, '.') > 1
                            AND instr(dominio_registravel, '://') = 0
                            AND instr(dominio_registravel, '/') = 0
                        ),
    recurso             TEXT NOT NULL CHECK (recurso IN ('proxy_pc', 'chrome_pc')),
    origem              TEXT NOT NULL CHECK (origem IN ('conversa', 'rotina')),
    conversa_id         INTEGER,
    rotina_execucao_id  TEXT,
    motivo              TEXT NOT NULL DEFAULT '' CHECK (length(CAST(motivo AS BLOB)) <= 300),
    ref_push            TEXT NOT NULL UNIQUE CHECK (length(ref_push) >= 32),
    estado              TEXT NOT NULL DEFAULT 'pendente'
                        CHECK (estado IN ('pendente', 'aprovado_desta_vez', 'aprovado_sempre', 'negado', 'expirado')),
    consentimento_id    TEXT REFERENCES no_proxy_consentimentos(id) ON DELETE SET NULL,
    purga_liberada      INTEGER NOT NULL DEFAULT 0 CHECK (purga_liberada IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    decidido_em         INTEGER,
    expira_em           INTEGER NOT NULL,
    CHECK (expira_em > criado_em),
    CHECK ((estado != 'pendente') = (decidido_em IS NOT NULL)),
    CHECK (origem != 'rotina' OR estado != 'aprovado_desta_vez'),
    CHECK (purga_liberada = 0 OR estado != 'pendente')
);

CREATE INDEX IF NOT EXISTS idx_no_proxy_ped_pessoa_estado ON no_proxy_pedidos(pessoa, estado, criado_em DESC);

CREATE INDEX IF NOT EXISTS idx_no_proxy_ped_expira        ON no_proxy_pedidos(expira_em) WHERE estado = 'pendente';

CREATE INDEX IF NOT EXISTS idx_no_proxy_ped_purga         ON no_proxy_pedidos(decidido_em) WHERE estado != 'pendente';

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_ped_a7_ins
BEFORE INSERT ON no_proxy_pedidos
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_ped_a7_upd
BEFORE UPDATE OF no_id, pessoa, estado ON no_proxy_pedidos
WHEN NEW.estado IN ('pendente', 'aprovado_desta_vez', 'aprovado_sempre')
 AND NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_ped_terminal
BEFORE UPDATE OF estado ON no_proxy_pedidos
WHEN OLD.estado != 'pendente' AND NEW.estado != OLD.estado
BEGIN
    SELECT RAISE(ABORT, 'proxy.pedido_ja_decidido');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_ped_protege_terminal_del
BEFORE DELETE ON no_proxy_pedidos
WHEN OLD.estado != 'pendente'
 AND OLD.purga_liberada = 0
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.pessoa)
 AND EXISTS (SELECT 1 FROM nos_usuarios_so WHERE no_id = OLD.no_id)
BEGIN
    SELECT RAISE(ABORT, 'proxy.pedido_ja_decidido');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_ped_cont_ins
AFTER INSERT ON no_proxy_pedidos
WHEN NEW.estado = 'pendente'
BEGIN
    INSERT INTO navegador_contadores (pessoa, ajudas_abertas, consentimentos_pendentes, sessoes_cdp_ativas, atualizado_em)
    VALUES (NEW.pessoa, 0, 1, 0, NEW.criado_em)
    ON CONFLICT(pessoa) DO UPDATE SET
        consentimentos_pendentes = navegador_contadores.consentimentos_pendentes + 1,
        atualizado_em            = excluded.atualizado_em;
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_ped_cont_upd
AFTER UPDATE OF estado ON no_proxy_pedidos
WHEN (OLD.estado = 'pendente') != (NEW.estado = 'pendente')
BEGIN
    UPDATE navegador_contadores
       SET consentimentos_pendentes = MAX(0, consentimentos_pendentes + CASE WHEN NEW.estado = 'pendente' THEN 1 ELSE -1 END),
           atualizado_em            = COALESCE(NEW.decidido_em, NEW.criado_em)
     WHERE pessoa = NEW.pessoa;
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_ped_cont_del
AFTER DELETE ON no_proxy_pedidos
WHEN OLD.estado = 'pendente'
BEGIN
    UPDATE navegador_contadores
       SET consentimentos_pendentes = MAX(0, consentimentos_pendentes - 1),
           atualizado_em            = OLD.criado_em
     WHERE pessoa = OLD.pessoa;
END;

-- 11. Credenciais efêmeras SOCKS5 do PC pareado (TTL <= 12 h, apenas hash SHA-256, purga livre)
CREATE TABLE IF NOT EXISTS no_proxy_credenciais (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    no_id               TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    usuario_efemero     TEXT NOT NULL UNIQUE CHECK (length(usuario_efemero) BETWEEN 16 AND 64),
    segredo_hash        TEXT NOT NULL UNIQUE CHECK (length(segredo_hash) = 64),
    dominios_json       TEXT NOT NULL DEFAULT '[]',
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    revogado_em         INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 43200)
);

CREATE INDEX IF NOT EXISTS idx_no_proxy_cred_expira ON no_proxy_credenciais(expira_em);

CREATE INDEX IF NOT EXISTS idx_no_proxy_cred_pessoa_no_ativo
    ON no_proxy_credenciais(pessoa, no_id)
    WHERE revogado_em IS NULL;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_cred_a7_ins
BEFORE INSERT ON no_proxy_credenciais
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_proxy_cred_a7_upd
BEFORE UPDATE OF no_id, pessoa ON no_proxy_credenciais
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND c.escopo_acesso = 'completo'
       AND c.estado = 'ativa'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
               AND EXISTS (
                   SELECT 1 FROM nos_autorizados_so a
                    WHERE a.no_id = NEW.no_id AND a.pessoa = NEW.pessoa
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

-- 12. Extensão aditiva v0.3 sobre chrome_sessoes (046) + trava de revogação irreversível (409)
CREATE TABLE IF NOT EXISTS chrome_sessoes_ext_v3 (
    sessao_id               INTEGER PRIMARY KEY REFERENCES chrome_sessoes(id) ON DELETE CASCADE,
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    allowlist_transfer_json TEXT NOT NULL DEFAULT '[]',
    perguntar_dominio_novo  INTEGER NOT NULL DEFAULT 1 CHECK (perguntar_dominio_novo IN (0, 1)),
    tab_group_cor           TEXT NOT NULL DEFAULT 'purple' CHECK (tab_group_cor = 'purple'),
    revogada_em             INTEGER,
    motivo_revogacao        TEXT NOT NULL DEFAULT '' CHECK (length(CAST(motivo_revogacao AS BLOB)) <= 240),
    atualizado_em           INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_chrome_ext_v3_pessoa ON chrome_sessoes_ext_v3(pessoa);

CREATE TRIGGER IF NOT EXISTS trg_chrome_ext_v3_bloqueia_so_apps_ins
BEFORE INSERT ON chrome_sessoes_ext_v3
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_chrome_ext_v3_bloqueia_so_apps_upd
BEFORE UPDATE OF pessoa ON chrome_sessoes_ext_v3
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_chrome_ext_v3_exige_conta_ativa_ins
BEFORE INSERT ON chrome_sessoes_ext_v3
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'conta.inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_chrome_ext_v3_exige_conta_ativa_upd
BEFORE UPDATE OF pessoa ON chrome_sessoes_ext_v3
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'conta.inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_chrome_ext_v3_dono_email_ins
BEFORE INSERT ON chrome_sessoes_ext_v3
WHEN NOT EXISTS (
    SELECT 1
      FROM auth_contas c
      JOIN chrome_sessoes s ON s.id = NEW.sessao_id
     WHERE c.pessoa = NEW.pessoa
       AND lower(c.email) = lower(s.email)
)
BEGIN
    SELECT RAISE(ABORT, 'extensao.sessao_outro_titular');
END;

CREATE TRIGGER IF NOT EXISTS trg_chrome_ext_v3_dono_email_upd
BEFORE UPDATE OF sessao_id, pessoa ON chrome_sessoes_ext_v3
WHEN NOT EXISTS (
    SELECT 1
      FROM auth_contas c
      JOIN chrome_sessoes s ON s.id = NEW.sessao_id
     WHERE c.pessoa = NEW.pessoa
       AND lower(c.email) = lower(s.email)
)
BEGIN
    SELECT RAISE(ABORT, 'extensao.sessao_outro_titular');
END;

CREATE TRIGGER IF NOT EXISTS trg_chrome_sessoes_revogacao_irreversivel
BEFORE UPDATE OF estado ON chrome_sessoes
WHEN OLD.estado = 'revogado' AND NEW.estado != 'revogado'
BEGIN
    SELECT RAISE(ABORT, 'extensao.sessao_revogada_irreversivel');
END;

CREATE TRIGGER IF NOT EXISTS trg_chrome_sessoes_revogada_protege_del
BEFORE DELETE ON chrome_sessoes
WHEN OLD.estado = 'revogado'
BEGIN
    SELECT RAISE(ABORT, 'extensao.sessao_revogada_irreversivel');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_rebaixar_so_apps_c7
BEFORE UPDATE OF escopo_acesso ON auth_contas
WHEN NEW.escopo_acesso = 'so_apps'
 AND (
     EXISTS (SELECT 1 FROM navegador_perfis WHERE pessoa = NEW.pessoa)
     OR EXISTS (SELECT 1 FROM navegador_sessoes_cdp WHERE dono_pessoa = NEW.pessoa AND estado != 'encerrada')
     OR EXISTS (SELECT 1 FROM navegador_ajudas WHERE pessoa = NEW.pessoa AND estado IN ('aberta', 'assumida'))
     OR EXISTS (SELECT 1 FROM navegador_rotas_saida WHERE pessoa = NEW.pessoa)
     OR EXISTS (SELECT 1 FROM no_proxy_preferencias WHERE pessoa = NEW.pessoa)
     OR EXISTS (SELECT 1 FROM no_proxy_consentimentos WHERE pessoa = NEW.pessoa AND revogado_em IS NULL)
     OR EXISTS (SELECT 1 FROM no_proxy_pedidos WHERE pessoa = NEW.pessoa AND estado = 'pendente')
     OR EXISTS (SELECT 1 FROM no_proxy_credenciais WHERE pessoa = NEW.pessoa AND revogado_em IS NULL)
     OR EXISTS (
         SELECT 1
           FROM chrome_sessoes_ext_v3 e
           JOIN chrome_sessoes s ON s.id = e.sessao_id
          WHERE e.pessoa = NEW.pessoa AND s.estado != 'revogado'
     )
     OR EXISTS (
         SELECT 1
           FROM chrome_sessoes s
          WHERE lower(s.email) = lower(NEW.email) AND s.estado != 'revogado'
     )
 )
BEGIN
    SELECT RAISE(ABORT, 'conta.so_apps_recursos_navegador_ativos');
END;

-- =============================================================================
-- CADERNO-5 (arquivos, versões, terminal, habilidades) · fonte: crates/arquivos-eventos/src/c5/repositorio.rs
-- =============================================================================

-- 2. Configuração e estado de sync GitHub por área (C5-24, orq-envio)
CREATE TABLE IF NOT EXISTS versoes_sync_config (
    area_id                 TEXT PRIMARY KEY REFERENCES areas(id) ON DELETE CASCADE,
    habilitado              INTEGER NOT NULL DEFAULT 0 CHECK (habilitado IN (0, 1)),
    pausado                 INTEGER NOT NULL DEFAULT 0 CHECK (pausado IN (0, 1)),
    remoto_url              TEXT NOT NULL DEFAULT ''
                            CHECK (remoto_url = '' OR (remoto_url LIKE 'https://%' AND instr(remoto_url, '@') = 0)),
    ramo                    TEXT NOT NULL DEFAULT 'main',
    intervalo_min           INTEGER NOT NULL DEFAULT 15 CHECK (intervalo_min BETWEEN 5 AND 1440),
    modo_integracao         TEXT NOT NULL DEFAULT 'ff_only' CHECK (modo_integracao IN ('ff_only', 'rebase')),
    cofre_ref               TEXT,
    estado                  TEXT NOT NULL DEFAULT 'inativo'
                            CHECK (estado IN ('inativo', 'ok', 'rodando', 'pausado', 'pausado_erro', 'travado')),
    ultimo_commit           TEXT,
    ultimo_sync_em          INTEGER,
    ultimo_erro_motivo      TEXT,
    ultimo_erro_avisado_em  INTEGER,
    rodada_token            TEXT,
    rodada_iniciada_em      INTEGER,
    etag                    TEXT NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    CHECK (habilitado = 0 OR remoto_url != '')
);

-- 3. Marca efêmera de início de turno para isolamento de commit automático (C5-20.1)
CREATE TABLE IF NOT EXISTS versoes_marcas_turno (
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    sessao_id           TEXT NOT NULL,
    turno_id            TEXT NOT NULL,
    pessoa              TEXT NOT NULL,
    retrato_sujo_json   TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    PRIMARY KEY (area_id, sessao_id, turno_id)
);

CREATE INDEX IF NOT EXISTS idx_marcas_turno_criado ON versoes_marcas_turno(criado_em);

-- 4. Metadados de sessões de terminal PTY (C5-25..C5-29; NUNCA armazena teclas/buffer)
CREATE TABLE IF NOT EXISTS terminal_sessoes (
    sessao_term_id      TEXT PRIMARY KEY,
    pessoa              TEXT NOT NULL,
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    no_id               TEXT NOT NULL,
    pasta_rel           TEXT NOT NULL DEFAULT '',
    cols                INTEGER NOT NULL CHECK (cols BETWEEN 20 AND 500),
    rows                INTEGER NOT NULL CHECK (rows BETWEEN 5 AND 200),
    estado              TEXT NOT NULL CHECK (estado IN ('ativa', 'encerrada')),
    criado_em           INTEGER NOT NULL,
    ultima_atividade_em INTEGER NOT NULL,
    encerrado_em        INTEGER,
    codigo_saida        INTEGER,
    motivo_encerramento TEXT,
    clientes_conectados INTEGER NOT NULL DEFAULT 0 CHECK (clientes_conectados >= 0),
    sem_cliente_desde   INTEGER
);

CREATE INDEX IF NOT EXISTS idx_term_pessoa_estado ON terminal_sessoes(pessoa, estado);

CREATE INDEX IF NOT EXISTS idx_term_area_estado   ON terminal_sessoes(area_id, estado);

CREATE INDEX IF NOT EXISTS idx_term_no_estado     ON terminal_sessoes(no_id, estado);

-- 5. Controle determinístico de instruções fixas geradas (C5-30, REC-04)
CREATE TABLE IF NOT EXISTS instrucoes_geradas_estado (
    escopo              TEXT NOT NULL CHECK (escopo IN ('global', 'pessoa', 'area')),
    alvo_id             TEXT NOT NULL,
    hash_sha256         TEXT NOT NULL,
    versao_gerador      INTEGER NOT NULL,
    gerado_em           INTEGER NOT NULL,
    PRIMARY KEY (escopo, alvo_id)
);

-- 6. Catálogo persistido de habilidades instaladas nas 3 camadas (C5-31..C5-34.3 + Nota B1)
CREATE TABLE IF NOT EXISTS habilidades_instaladas (
    id                      TEXT PRIMARY KEY,
    slug                    TEXT NOT NULL,
    camada                  TEXT NOT NULL CHECK (camada IN ('fabrica', 'area', 'pasta', 'pessoal')),
    area_id                 TEXT REFERENCES areas(id) ON DELETE CASCADE,
    pasta_rel               TEXT,
    pessoa                  TEXT,
    origem                  TEXT NOT NULL CHECK (origem IN ('fabrica', 'local', 'pasta', 'arquivo', 'repositorio')),
    origem_ref              TEXT NOT NULL DEFAULT '',
    versao                  TEXT NOT NULL DEFAULT '1.0.0',
    terceiro                INTEGER NOT NULL DEFAULT 0 CHECK (terceiro IN (0, 1)),
    licenca_spdx            TEXT NOT NULL DEFAULT ''
                            CHECK (
                                trim(licenca_spdx) = licenca_spdx AND
                                instr(licenca_spdx, char(9)) = 0 AND
                                instr(licenca_spdx, char(10)) = 0 AND
                                instr(licenca_spdx, char(13)) = 0 AND
                                upper(licenca_spdx) NOT LIKE '%AGPL%' AND
                                replace(upper(licenca_spdx), 'LGPL', 'L_PL') NOT LIKE '%GPL%' AND
                                upper(licenca_spdx) NOT LIKE '%GNU GENERAL PUBLIC%' AND
                                upper(licenca_spdx) NOT LIKE '%GNU AFFERO%'
                            ),
    licenca_aceite_por      TEXT,
    licenca_aceite_em       INTEGER,
    autor_origem            TEXT NOT NULL DEFAULT '',
    origem_url              TEXT NOT NULL DEFAULT ''
                            CHECK (origem_url = '' OR (origem_url LIKE 'https://%' AND length(origem_url) > 8 AND instr(origem_url, '@') = 0)),
    commit_sha              TEXT NOT NULL DEFAULT '',
    caminho_no_pacote       TEXT NOT NULL DEFAULT '',
    ligada                  INTEGER NOT NULL DEFAULT 1 CHECK (ligada IN (0, 1)),
    tem_scripts             INTEGER NOT NULL DEFAULT 0 CHECK (tem_scripts IN (0, 1)),
    manifesto_sha256        TEXT NOT NULL,
    arquivos_sha256_json    TEXT NOT NULL DEFAULT '{}',
    instalada_por           TEXT NOT NULL,
    instalada_em            INTEGER NOT NULL,
    atualizada_em           INTEGER NOT NULL,
    CHECK (
        (camada = 'fabrica' AND origem = 'fabrica' AND terceiro = 0 AND area_id IS NULL AND pasta_rel IS NULL AND pessoa IS NULL) OR
        (camada = 'area'    AND origem != 'fabrica' AND area_id IS NOT NULL AND pasta_rel IS NULL AND pessoa IS NULL) OR
        (camada = 'pasta'   AND origem != 'fabrica' AND area_id IS NOT NULL AND pasta_rel IS NOT NULL AND pasta_rel != '' AND pessoa IS NULL) OR
        (camada = 'pessoal' AND origem != 'fabrica' AND area_id IS NULL AND pasta_rel IS NULL AND pessoa IS NOT NULL)
    ),
    CHECK (origem NOT IN ('arquivo', 'repositorio') OR terceiro = 1),
    CHECK (terceiro = 0 OR trim(licenca_spdx) != ''),
    CHECK (terceiro = 0 OR trim(commit_sha) != ''),
    CHECK (origem != 'repositorio' OR (origem_ref LIKE 'https://%' AND length(origem_ref) > 8 AND instr(origem_ref, '@') = 0 AND origem_url LIKE 'https://%')),
    CHECK (
        (licenca_aceite_por IS NULL AND licenca_aceite_em IS NULL) OR
        (terceiro = 1 AND licenca_aceite_por IS NOT NULL AND trim(licenca_aceite_por) != '' AND licenca_aceite_em IS NOT NULL AND licenca_aceite_em > 0)
    ),
    CHECK (
        terceiro = 0 OR
        licenca_spdx IN ('MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', '0BSD', 'CC0-1.0') OR
        (licenca_aceite_por IS NOT NULL AND licenca_aceite_em IS NOT NULL)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_hab_unico_escopo
    ON habilidades_instaladas(slug, camada, COALESCE(area_id, ''), COALESCE(pasta_rel, ''), COALESCE(pessoa, ''));

CREATE INDEX IF NOT EXISTS idx_hab_camada_area ON habilidades_instaladas(camada, area_id);

-- 7. Quarentena temporária pré-instalação de habilidades (C5-34, única ou pacote seletivo)
CREATE TABLE IF NOT EXISTS habilidades_quarentena (
    inspecao_id             TEXT PRIMARY KEY,
    pessoa                  TEXT NOT NULL,
    modo                    TEXT NOT NULL DEFAULT 'unica' CHECK (modo IN ('unica', 'pacote')),
    origem                  TEXT NOT NULL CHECK (origem IN ('pasta', 'arquivo', 'repositorio')),
    origem_ref              TEXT NOT NULL,
    itens_selecionados_json TEXT NOT NULL DEFAULT '[]',
    escopo_alvo             TEXT NOT NULL CHECK (escopo_alvo IN ('pessoal', 'equipe', 'pasta')),
    area_id                 TEXT REFERENCES areas(id) ON DELETE CASCADE,
    pasta_rel               TEXT,
    resumo_sha256           TEXT NOT NULL,
    tem_scripts             INTEGER NOT NULL DEFAULT 0 CHECK (tem_scripts IN (0, 1)),
    relatorio_json          TEXT NOT NULL,
    caminho_temp            TEXT NOT NULL,
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER,
    CHECK (
        (escopo_alvo = 'pessoal' AND area_id IS NULL AND pasta_rel IS NULL) OR
        (escopo_alvo = 'equipe'  AND area_id IS NOT NULL AND pasta_rel IS NULL) OR
        (escopo_alvo = 'pasta'   AND area_id IS NOT NULL AND pasta_rel IS NOT NULL AND pasta_rel != '')
    ),
    CHECK (origem != 'repositorio' OR (origem_ref LIKE 'https://%' AND length(origem_ref) > 8 AND instr(origem_ref, '@') = 0)),
    CHECK (
        (modo = 'unica' AND itens_selecionados_json = '[]') OR
        (modo = 'pacote' AND origem IN ('arquivo', 'repositorio') AND json_valid(itens_selecionados_json) AND json_type(itens_selecionados_json) = 'array' AND json_array_length(itens_selecionados_json) > 0)
    ),
    CHECK (expira_em > criado_em)
);

CREATE INDEX IF NOT EXISTS idx_hab_quar_exp ON habilidades_quarentena(expira_em);

-- 8. Configuração do motor de ditado (C5-35, C5-36, C5-38)
CREATE TABLE IF NOT EXISTS ditado_config (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    modo                TEXT NOT NULL DEFAULT 'auto' CHECK (modo IN ('auto', 'local', 'externo')),
    idioma_padrao       TEXT NOT NULL DEFAULT 'pt-BR',
    provedor_externo    TEXT,
    chave_ref           TEXT,
    modelo_local        TEXT,
    ociosidade_min      INTEGER NOT NULL DEFAULT 10 CHECK (ociosidade_min BETWEEN 1 AND 60),
    etag                TEXT NOT NULL,
    atualizado_em       INTEGER NOT NULL
);

-- 9. Glossário de termos de ditado (C5-37, teto 100 por (escopo, escopo_id))
CREATE TABLE IF NOT EXISTS ditado_glossario (
    id                  TEXT PRIMARY KEY,
    escopo              TEXT NOT NULL CHECK (escopo IN ('global', 'area', 'pessoa')),
    escopo_id           TEXT NOT NULL,
    termo_canonico      TEXT NOT NULL CHECK (length(termo_canonico) BETWEEN 1 AND 80),
    termo_normalizado   TEXT NOT NULL,
    variacoes_json      TEXT NOT NULL DEFAULT '[]',
    criado_por          TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    UNIQUE (escopo, escopo_id, termo_normalizado)
);

CREATE INDEX IF NOT EXISTS idx_ditado_gloss_escopo ON ditado_glossario(escopo, escopo_id);

CREATE TRIGGER IF NOT EXISTS trg_ditado_glossario_limite_ins
BEFORE INSERT ON ditado_glossario
WHEN (SELECT COUNT(*) FROM ditado_glossario WHERE escopo = NEW.escopo AND escopo_id = NEW.escopo_id) >= 100
BEGIN
    SELECT RAISE(ABORT, 'ditado.glossario_cheio');
END;

CREATE TRIGGER IF NOT EXISTS trg_ditado_glossario_limite_upd
BEFORE UPDATE OF escopo, escopo_id ON ditado_glossario
WHEN (NEW.escopo != OLD.escopo OR NEW.escopo_id != OLD.escopo_id)
 AND (SELECT COUNT(*) FROM ditado_glossario WHERE escopo = NEW.escopo AND escopo_id = NEW.escopo_id) >= 100
BEGIN
    SELECT RAISE(ABORT, 'ditado.glossario_cheio');
END;

CREATE TRIGGER IF NOT EXISTS trg_cofres_limite_restritos_upd
BEFORE UPDATE OF escopo ON cofres_externos
WHEN OLD.escopo != 'restrito'
 AND NEW.escopo = 'restrito'
 AND (SELECT COUNT(*) FROM cofres_externos WHERE escopo = 'restrito') >= 20
BEGIN
    SELECT RAISE(ABORT, 'cofre.limite_restritos');
END;

CREATE TABLE IF NOT EXISTS chaves_pedidos (
    id                  TEXT PRIMARY KEY,
    pessoa_alvo         TEXT NOT NULL,
    sessao_id           TEXT NOT NULL,
    agente              TEXT NOT NULL,
    nome                TEXT NOT NULL,
    servico             TEXT NOT NULL,
    pra                 TEXT NOT NULL,
    onde                TEXT,
    app_slug            TEXT,
    estado              TEXT NOT NULL DEFAULT 'pendente'
                        CHECK (estado IN ('pendente', 'guardada', 'recusada', 'expirada')),
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    resolvido_em        INTEGER
);

CREATE INDEX IF NOT EXISTS idx_chaves_pedidos_alvo ON chaves_pedidos(pessoa_alvo, estado, expira_em);

CREATE TRIGGER IF NOT EXISTS trg_eventos_outbox_bloqueia_efemeros
BEFORE INSERT ON eventos_outbox
WHEN NEW.nome IN ('tela.abrir_arquivo', 'tela.abrir_pasta')
BEGIN
    SELECT RAISE(ABORT, 'evento.efemero_proibido');
END;

-- C5 §8.1 (C5-02, upload resumível): sessões sem novo PATCH por 30 minutos são descartadas
-- (CADERNO-5, rotas /api/v1/uploads); a `uploads_sessoes` oficial (049) não guarda o instante do
-- último PATCH, então a coluna entra aqui. Única ALTER TABLE desta migração.
ALTER TABLE uploads_sessoes ADD COLUMN ultimo_patch_em INTEGER;
CREATE INDEX IF NOT EXISTS idx_uploads_estado_patch ON uploads_sessoes(estado, ultimo_patch_em);

-- Semente da configuração de ditado (singleton, C5-04).
INSERT INTO ditado_config (id, modo, idioma_padrao, ociosidade_min, etag, atualizado_em)
VALUES (1, 'auto', 'pt-BR', 10, '"ditado-inicial"', 0)
ON CONFLICT(id) DO NOTHING;
