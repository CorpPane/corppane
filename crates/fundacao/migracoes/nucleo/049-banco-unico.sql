-- Migração 049: Banco único do servico em SQLite (N2c-0 / CM-2 / CADERNO-3 §7.1 / CADERNO-5 §8.1 / CADERNO-4 bilhetes_app).
-- Reconstitui `areas` e `areas_membros` da forma 048 para o esquema canônico do CADERNO-3 §7.1 (C3-40.5),
-- aposenta `pessoa_identidades` migrando identidades para `auth_contas` (`convite_pendente`) + `pessoas.usuario`,
-- cria todas as 25 tabelas do CADERNO-3 §7.1, `idempotencia_http` e `uploads_sessoes` (CADERNO-5 §8.1),
-- `bilhetes_app` (CADERNO-4 §8), tabelas multi-cliente do CM-2 (`push_inscricoes`, `push_preferencias`,
-- `estados_leitura`, `eventos_outbox`) e tabelas operacionais do `servico` que substituem `estado.redb`.
-- Executar sempre com:
--   PRAGMA foreign_keys = ON;
--   PRAGMA recursive_triggers = ON;

-- =============================================================================
-- 1. Tabelas base de identidade do CADERNO-3 §7.1 (antes da reconstrução 048)
-- =============================================================================

CREATE TABLE IF NOT EXISTS auth_instalacao_estado (
    id                                  INTEGER PRIMARY KEY CHECK (id = 1),
    epoca_seguranca_global              INTEGER NOT NULL DEFAULT 1 CHECK (epoca_seguranca_global >= 1),
    exigir_2fa_admin                    INTEGER NOT NULL DEFAULT 1 CHECK (exigir_2fa_admin IN (0, 1)),
    exigir_2fa_equipe                   INTEGER NOT NULL DEFAULT 0 CHECK (exigir_2fa_equipe IN (0, 1)),
    permitir_lembrar_aparelho_admin     INTEGER NOT NULL DEFAULT 0 CHECK (permitir_lembrar_aparelho_admin IN (0, 1)),
    modo_instalacao                     TEXT NOT NULL DEFAULT 'base'
                                        CHECK (modo_instalacao IN ('sozinho', 'base', 'no')),
    politica_so_modo                    TEXT NOT NULL DEFAULT 'restrito'
                                        CHECK (politica_so_modo IN ('confianca', 'restrito')),
    email_envio_habilitado              INTEGER NOT NULL DEFAULT 0 CHECK (email_envio_habilitado IN (0, 1)),
    email_envio_tipo                    TEXT CHECK (email_envio_tipo IS NULL OR email_envio_tipo IN ('smtp_tls', 'api_https')),
    email_envio_remetente               TEXT NOT NULL DEFAULT '',
    email_envio_config_enc              TEXT CHECK (email_envio_config_enc IS NULL OR email_envio_config_enc LIKE 'v2:%'),
    etag                                TEXT NOT NULL DEFAULT '',
    atualizado_em                       INTEGER NOT NULL,
    CHECK (email_envio_habilitado = 0 OR (email_envio_tipo IS NOT NULL AND email_envio_remetente != '' AND email_envio_config_enc IS NOT NULL))
);

CREATE TRIGGER IF NOT EXISTS trg_auth_inst_epoca_monotonica
BEFORE UPDATE OF epoca_seguranca_global ON auth_instalacao_estado
WHEN NEW.epoca_seguranca_global < OLD.epoca_seguranca_global
BEGIN
    SELECT RAISE(ABORT, 'instalacao.epoca_regressiva');
END;

CREATE TABLE IF NOT EXISTS auth_contas (
    pessoa                  TEXT PRIMARY KEY CHECK (length(pessoa) BETWEEN 1 AND 128),
    email                   TEXT NOT NULL UNIQUE
                            CHECK (length(email) BETWEEN 3 AND 254 AND instr(email, '@') > 1),
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 120),
    papel                   TEXT NOT NULL CHECK (papel IN ('administrador', 'usuario')),
    escopo_acesso           TEXT NOT NULL DEFAULT 'completo'
                            CHECK (escopo_acesso IN ('completo', 'so_apps')),
    estado                  TEXT NOT NULL DEFAULT 'ativa'
                            CHECK (estado IN ('convite_pendente', 'ativa', 'suspensa')),
    origem_auth             TEXT NOT NULL DEFAULT 'local'
                            CHECK (origem_auth IN ('local', 'oidc')),
    senha_hash              TEXT CHECK (senha_hash IS NULL OR senha_hash LIKE '$argon2id$v=19$%'),
    totp_segredo_enc        TEXT CHECK (totp_segredo_enc IS NULL OR totp_segredo_enc LIKE 'v2:%'),
    totp_ativo              INTEGER NOT NULL DEFAULT 0 CHECK (totp_ativo IN (0, 1)),
    totp_ultimo_passo       INTEGER CHECK (totp_ultimo_passo IS NULL OR totp_ultimo_passo >= 0),
    totp_pendente_enc       TEXT CHECK (totp_pendente_enc IS NULL OR totp_pendente_enc LIKE 'v2:%'),
    totp_pendente_expira_em INTEGER,
    versao_seguranca        INTEGER NOT NULL DEFAULT 1 CHECK (versao_seguranca >= 1),
    epoca_aparelhos         INTEGER NOT NULL DEFAULT 1 CHECK (epoca_aparelhos >= 1),
    usuario_so              TEXT UNIQUE
                            CHECK (usuario_so IS NULL OR (length(usuario_so) BETWEEN 2 AND 32 AND usuario_so != 'root')),
    uid_so                  INTEGER UNIQUE CHECK (uid_so IS NULL OR uid_so >= 1000),
    area_ativa_id           TEXT,
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    desativado_em           INTEGER,
    CHECK (papel != 'administrador' OR escopo_acesso = 'completo'),
    CHECK (origem_auth != 'local' OR estado = 'convite_pendente' OR senha_hash IS NOT NULL),
    CHECK (totp_ativo = 0 OR totp_segredo_enc IS NOT NULL),
    CHECK (escopo_acesso != 'so_apps' OR (usuario_so IS NULL AND uid_so IS NULL AND area_ativa_id IS NULL)),
    CHECK ((estado = 'suspensa') = (desativado_em IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_auth_contas_papel_estado ON auth_contas(papel, estado);
CREATE INDEX IF NOT EXISTS idx_auth_contas_escopo       ON auth_contas(escopo_acesso, estado);

-- =============================================================================
-- 2. Demais tabelas, índices e gatilhos canônicos do CADERNO-3 §7.1
-- (A reconstrução da forma 048 ocorre em código antes deste bloco, conforme C3-40.5.)
-- =============================================================================

CREATE TABLE IF NOT EXISTS areas (
    id                  TEXT PRIMARY KEY
                        CHECK (length(id) BETWEEN 1 AND 63 AND id = lower(id) AND instr(id, '/') = 0 AND instr(id, '..') = 0),
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    raiz_rel            TEXT NOT NULL UNIQUE
                        CHECK (raiz_rel != '' AND substr(raiz_rel, 1, 1) != '/' AND instr(raiz_rel, '..') = 0 AND instr(raiz_rel, '\') = 0),
    arquivada           INTEGER NOT NULL DEFAULT 0 CHECK (arquivada IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    descricao           TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 500),
    cor                 TEXT NOT NULL DEFAULT 'neutro'
                        CHECK (cor IN ('neutro', 'azul', 'verde', 'ambar', 'coral', 'roxo', 'ciano', 'rosa')),
    grupo_so            TEXT NOT NULL DEFAULT '',
    politica_acesso     TEXT NOT NULL DEFAULT 'lista'
                        CHECK (politica_acesso IN ('lista', 'todos_membros', 'somente_admins')),
    dono_pessoa         TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    cota_bytes          INTEGER CHECK (cota_bytes IS NULL OR cota_bytes > 0),
    arquivada_em        INTEGER,
    arquivada_por       TEXT,
    etag                TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_areas_arquivada ON areas(arquivada, nome);

CREATE TRIGGER IF NOT EXISTS trg_areas_ultima_ativa_upd
BEFORE UPDATE OF arquivada ON areas
WHEN OLD.arquivada = 0 AND NEW.arquivada = 1
 AND (SELECT COUNT(*) FROM areas WHERE arquivada = 0 AND id != OLD.id) = 0
BEGIN
    SELECT RAISE(ABORT, 'area.ultima_ativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_areas_ultima_ativa_del
BEFORE DELETE ON areas
WHEN OLD.arquivada = 0
 AND (SELECT COUNT(*) FROM areas WHERE arquivada = 0 AND id != OLD.id) = 0
BEGIN
    SELECT RAISE(ABORT, 'area.ultima_ativa');
END;

CREATE TABLE IF NOT EXISTS areas_membros (
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    papel_area          TEXT NOT NULL CHECK (papel_area IN ('administrador', 'operador', 'somente_leitura')),
    adicionado_por      TEXT NOT NULL,
    adicionado_em       INTEGER NOT NULL,
    notificacoes_ativas INTEGER NOT NULL DEFAULT 1 CHECK (notificacoes_ativas IN (0, 1)),
    PRIMARY KEY (area_id, pessoa)
);
CREATE INDEX IF NOT EXISTS idx_areas_membros_pessoa ON areas_membros(pessoa);

CREATE TRIGGER IF NOT EXISTS trg_areas_membros_bloqueia_so_apps_ins
BEFORE INSERT ON areas_membros
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'area.so_apps_proibido');
END;

CREATE TRIGGER IF NOT EXISTS trg_areas_membros_bloqueia_so_apps_upd
BEFORE UPDATE OF pessoa ON areas_membros
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'area.so_apps_proibido');
END;

CREATE TABLE IF NOT EXISTS nos_usuarios_so (
    no_id               TEXT PRIMARY KEY CHECK (length(no_id) BETWEEN 1 AND 128),
    dono_pessoa         TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    usuario_so_fixado   TEXT NOT NULL CHECK (length(usuario_so_fixado) BETWEEN 1 AND 64),
    uid_so_fixado       INTEGER CHECK (uid_so_fixado IS NULL OR uid_so_fixado >= 1000),
    sistema_op          TEXT NOT NULL CHECK (sistema_op IN ('linux', 'windows', 'macos')),
    impressao_chave_no  TEXT NOT NULL,
    pareado_em          INTEGER NOT NULL,
    revogado_em         INTEGER
);
CREATE INDEX IF NOT EXISTS idx_nos_uso_dono ON nos_usuarios_so(dono_pessoa, revogado_em);

CREATE TRIGGER IF NOT EXISTS trg_nos_usuario_so_imutavel
BEFORE UPDATE OF usuario_so_fixado, uid_so_fixado ON nos_usuarios_so
WHEN NEW.usuario_so_fixado != OLD.usuario_so_fixado
  OR COALESCE(NEW.uid_so_fixado, -1) != COALESCE(OLD.uid_so_fixado, -1)
BEGIN
    SELECT RAISE(ABORT, 'no.usuario_so_imutavel');
END;

CREATE TABLE IF NOT EXISTS nos_autorizados_so (
    no_id               TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    autorizado_por      TEXT NOT NULL,
    autorizado_em       INTEGER NOT NULL,
    PRIMARY KEY (no_id, pessoa)
);
CREATE INDEX IF NOT EXISTS idx_nos_aut_pessoa ON nos_autorizados_so(pessoa);

CREATE TRIGGER IF NOT EXISTS trg_nos_autorizados_isolamento_a7
BEFORE INSERT ON nos_autorizados_so
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND c.escopo_acesso = 'completo'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (c.usuario_so IS NOT NULL AND c.usuario_so = n.usuario_so_fixado)
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_nos_autorizados_isolamento_a7_upd
BEFORE UPDATE OF no_id, pessoa ON nos_autorizados_so
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND c.escopo_acesso = 'completo'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (c.usuario_so IS NOT NULL AND c.usuario_so = n.usuario_so_fixado)
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_rebaixamento_so_apps
BEFORE UPDATE OF escopo_acesso ON auth_contas
WHEN NEW.escopo_acesso = 'so_apps'
 AND (
     EXISTS (SELECT 1 FROM areas_membros WHERE pessoa = NEW.pessoa)
     OR EXISTS (SELECT 1 FROM nos_autorizados_so WHERE pessoa = NEW.pessoa)
     OR EXISTS (SELECT 1 FROM nos_usuarios_so WHERE dono_pessoa = NEW.pessoa AND revogado_em IS NULL)
 )
BEGIN
    SELECT RAISE(ABORT, 'conta.so_apps_vinculos_residuais');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_ultimo_admin_upd
BEFORE UPDATE OF papel, estado ON auth_contas
WHEN OLD.papel = 'administrador' AND OLD.estado = 'ativa'
 AND (NEW.papel != 'administrador' OR NEW.estado != 'ativa')
 AND (SELECT COUNT(*) FROM auth_contas
       WHERE papel = 'administrador' AND estado = 'ativa' AND pessoa != OLD.pessoa) = 0
BEGIN
    SELECT RAISE(ABORT, 'conta.ultimo_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_ultimo_admin_del
BEFORE DELETE ON auth_contas
WHEN OLD.papel = 'administrador' AND OLD.estado = 'ativa'
 AND (SELECT COUNT(*) FROM auth_contas
       WHERE papel = 'administrador' AND estado = 'ativa' AND pessoa != OLD.pessoa) = 0
BEGIN
    SELECT RAISE(ABORT, 'conta.ultimo_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_totp_antireplay
BEFORE UPDATE OF totp_ultimo_passo ON auth_contas
WHEN NEW.totp_ativo = 1
 AND OLD.totp_ultimo_passo IS NOT NULL
 AND (NEW.totp_ultimo_passo IS NULL OR NEW.totp_ultimo_passo <= OLD.totp_ultimo_passo)
BEGIN
    SELECT RAISE(ABORT, 'totp.replay_bloqueado');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_versao_monotonica
BEFORE UPDATE OF versao_seguranca, epoca_aparelhos ON auth_contas
WHEN NEW.versao_seguranca < OLD.versao_seguranca
  OR NEW.epoca_aparelhos < OLD.epoca_aparelhos
BEGIN
    SELECT RAISE(ABORT, 'conta.versao_regressiva');
END;

CREATE TABLE IF NOT EXISTS auth_passkeys (
    id                  TEXT PRIMARY KEY,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    credencial_id_b64   TEXT NOT NULL UNIQUE CHECK (length(credencial_id_b64) BETWEEN 16 AND 1024),
    apelido             TEXT NOT NULL CHECK (length(apelido) BETWEEN 1 AND 80),
    passkey_json_enc    TEXT NOT NULL CHECK (passkey_json_enc LIKE 'v2:%'),
    aaguid              TEXT NOT NULL DEFAULT '',
    sign_count          INTEGER NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    suporta_uv          INTEGER NOT NULL DEFAULT 1 CHECK (suporta_uv IN (0, 1)),
    backup_eligivel     INTEGER NOT NULL DEFAULT 0 CHECK (backup_eligivel IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    ultimo_uso_em       INTEGER,
    revogada_em         INTEGER
);
CREATE INDEX IF NOT EXISTS idx_auth_passkeys_pessoa ON auth_passkeys(pessoa, revogada_em);

CREATE TRIGGER IF NOT EXISTS trg_auth_passkeys_sign_count
BEFORE UPDATE OF sign_count ON auth_passkeys
WHEN OLD.sign_count > 0 AND NEW.sign_count <= OLD.sign_count
BEGIN
    SELECT RAISE(ABORT, 'passkey.contador_clonagem');
END;

CREATE TABLE IF NOT EXISTS auth_codigos_recuperacao (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    lote_id             TEXT NOT NULL CHECK (length(lote_id) BETWEEN 8 AND 64),
    sal_b64             TEXT NOT NULL CHECK (length(sal_b64) >= 16),
    codigo_hash         TEXT NOT NULL UNIQUE CHECK (length(codigo_hash) >= 64),
    criado_em           INTEGER NOT NULL,
    usado_em            INTEGER,
    revogado_em         INTEGER,
    CHECK (usado_em IS NULL OR revogado_em IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_auth_cod_rec_pessoa ON auth_codigos_recuperacao(pessoa, usado_em, revogado_em);

CREATE TABLE IF NOT EXISTS auth_desafios (
    id                      TEXT PRIMARY KEY CHECK (length(id) >= 32),
    tipo                    TEXT NOT NULL CHECK (tipo IN (
                                'pre_2fa_web',
                                'pre_2fa_primeira_entrada',
                                'webauthn_registro',
                                'webauthn_login',
                                'admin_nivel3',
                                'titular_reauth'
                            )),
    pessoa                  TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    aparelho_origem_id      TEXT,
    sessao_web_hash         TEXT,
    origem_http             TEXT NOT NULL DEFAULT '',
    ip_prefixo              TEXT NOT NULL DEFAULT '',
    acao_codigo             TEXT,
    acao_hash_sha256        TEXT CHECK (acao_hash_sha256 IS NULL OR length(acao_hash_sha256) = 64),
    resumo_canonico_json    TEXT NOT NULL DEFAULT '{}',
    estado_webauthn_enc     TEXT CHECK (estado_webauthn_enc IS NULL OR estado_webauthn_enc LIKE 'v2:%'),
    tentativas              INTEGER NOT NULL DEFAULT 0 CHECK (tentativas BETWEEN 0 AND 5),
    estado                  TEXT NOT NULL DEFAULT 'aberto'
                            CHECK (estado IN ('aberto', 'consumido', 'queimado', 'expirado')),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 300),
    CHECK (tipo NOT IN ('admin_nivel3', 'titular_reauth', 'webauthn_registro', 'webauthn_login')
           OR expira_em <= criado_em + 120),
    CHECK (tipo NOT IN ('admin_nivel3', 'titular_reauth')
           OR (pessoa IS NOT NULL AND acao_codigo IS NOT NULL AND acao_hash_sha256 IS NOT NULL)),
    CHECK (tipo NOT IN ('pre_2fa_web', 'webauthn_registro') OR pessoa IS NOT NULL),
    CHECK (estado != 'consumido' OR consumido_em IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_auth_desafios_expira ON auth_desafios(expira_em);
CREATE INDEX IF NOT EXISTS idx_auth_desafios_pessoa ON auth_desafios(pessoa, tipo, estado);

CREATE TABLE IF NOT EXISTS auth_recuperacao_senha (
    id                  TEXT PRIMARY KEY,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    token_hash          TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
    origem              TEXT NOT NULL CHECK (origem IN ('email_proprio', 'link_admin', 'cli_maquina')),
    criado_por          TEXT,
    ip_solicitante      TEXT NOT NULL DEFAULT '',
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    consumido_em        INTEGER,
    revogado_em         INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 3600),
    CHECK (consumido_em IS NULL OR revogado_em IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_auth_rec_senha_pessoa ON auth_recuperacao_senha(pessoa, expira_em);

CREATE TABLE IF NOT EXISTS auth_convites (
    id                  TEXT PRIMARY KEY,
    tipo                TEXT NOT NULL CHECK (tipo IN ('convite_pessoa', 'primeiro_admin')),
    email               TEXT NOT NULL CHECK (length(email) BETWEEN 3 AND 254 AND instr(email, '@') > 1),
    nome_sugerido       TEXT NOT NULL CHECK (length(nome_sugerido) BETWEEN 1 AND 120),
    papel               TEXT NOT NULL CHECK (papel IN ('administrador', 'usuario')),
    escopo_acesso       TEXT NOT NULL DEFAULT 'completo' CHECK (escopo_acesso IN ('completo', 'so_apps')),
    usuario_so_sugerido TEXT CHECK (usuario_so_sugerido IS NULL OR (length(usuario_so_sugerido) BETWEEN 2 AND 32 AND usuario_so_sugerido != 'root')),
    areas_json          TEXT NOT NULL DEFAULT '[]',
    apps_json           TEXT NOT NULL DEFAULT '[]',
    token_hash          TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
    desafio_n3_id       TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    desafio_n3_hash     TEXT CHECK (desafio_n3_hash IS NULL OR length(desafio_n3_hash) = 64),
    criado_por          TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    aceito_em           INTEGER,
    cancelado_em        INTEGER,
    CHECK (papel != 'administrador' OR escopo_acesso = 'completo'),
    CHECK (escopo_acesso != 'so_apps' OR usuario_so_sugerido IS NULL),
    CHECK (tipo != 'convite_pessoa' OR desafio_n3_hash IS NOT NULL),
    CHECK (tipo != 'primeiro_admin' OR (papel = 'administrador' AND expira_em <= criado_em + 3600)),
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 604800),
    CHECK (aceito_em IS NULL OR cancelado_em IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_auth_convites_email ON auth_convites(email, expira_em);

CREATE TABLE IF NOT EXISTS sessoes_web (
    sessao_hash             TEXT PRIMARY KEY CHECK (length(sessao_hash) = 64),
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    versao_seguranca        INTEGER NOT NULL CHECK (versao_seguranca >= 1),
    epoca_seguranca_global  INTEGER NOT NULL DEFAULT 1 CHECK (epoca_seguranca_global >= 1),
    ip_criacao              TEXT NOT NULL DEFAULT '',
    ip_ultimo               TEXT NOT NULL DEFAULT '',
    ua_resumo               TEXT NOT NULL DEFAULT '',
    mfa_verificado_em       INTEGER,
    mfa_metodo              TEXT CHECK (mfa_metodo IS NULL OR mfa_metodo IN ('totp', 'passkey', 'recuperacao', 'aparelho_lembrado')),
    criado_em               INTEGER NOT NULL,
    ultimo_uso_em           INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    revogada_em             INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 2592000)
);
CREATE INDEX IF NOT EXISTS idx_sessoes_web_pessoa ON sessoes_web(pessoa, revogada_em);
CREATE INDEX IF NOT EXISTS idx_sessoes_web_expira ON sessoes_web(expira_em);

CREATE TABLE IF NOT EXISTS auth_aparelhos_confiaveis (
    token_hash              TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    versao_seguranca        INTEGER NOT NULL CHECK (versao_seguranca >= 1),
    epoca_seguranca_global  INTEGER NOT NULL DEFAULT 1 CHECK (epoca_seguranca_global >= 1),
    ua_resumo               TEXT NOT NULL DEFAULT '',
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    revogado_em             INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 2592000)
);
CREATE INDEX IF NOT EXISTS idx_auth_aparelhos_conf_pessoa ON auth_aparelhos_confiaveis(pessoa, revogado_em);

CREATE TABLE IF NOT EXISTS auth_origens_conhecidas (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    ip_prefixo          TEXT NOT NULL,
    pais                TEXT NOT NULL DEFAULT '',
    ua_familia          TEXT NOT NULL DEFAULT '',
    primeiro_visto_em   INTEGER NOT NULL,
    ultimo_visto_em     INTEGER NOT NULL,
    UNIQUE (pessoa, ip_prefixo, ua_familia)
);
CREATE INDEX IF NOT EXISTS idx_auth_origens_pessoa ON auth_origens_conhecidas(pessoa, ultimo_visto_em);

CREATE TABLE IF NOT EXISTS auth_tentativas_conta (
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    rota_grupo          TEXT NOT NULL CHECK (rota_grupo IN ('primeira_entrada_24h', 'recuperar_senha_1h', 'pareamento_15m')),
    janela_inicio_em    INTEGER NOT NULL,
    falhas              INTEGER NOT NULL DEFAULT 0 CHECK (falhas >= 0),
    bloqueado_ate       INTEGER,
    atualizado_em       INTEGER NOT NULL,
    PRIMARY KEY (pessoa, rota_grupo)
);

CREATE TABLE IF NOT EXISTS sessoes_dispositivo (
    aparelho_id             TEXT PRIMARY KEY,
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    plataforma              TEXT NOT NULL CHECK (plataforma IN ('desktop_win', 'desktop_mac', 'desktop_linux', 'ios', 'android', 'web_pwa')),
    chave_publica           TEXT NOT NULL UNIQUE,
    algoritmo_chave         TEXT NOT NULL CHECK (algoritmo_chave IN ('ed25519', 'p256')),
    escopo                  TEXT NOT NULL CHECK (escopo IN ('leitura', 'operacao', 'admin')),
    versao_seguranca        INTEGER NOT NULL CHECK (versao_seguranca >= 1),
    epoca_aparelhos         INTEGER NOT NULL DEFAULT 1 CHECK (epoca_aparelhos >= 1),
    epoca_seguranca_global  INTEGER NOT NULL DEFAULT 1 CHECK (epoca_seguranca_global >= 1),
    criado_em               INTEGER NOT NULL,
    ultimo_uso_em           INTEGER NOT NULL,
    ultimo_ip               TEXT NOT NULL DEFAULT '',
    revogado_em             INTEGER,
    motivo_revogacao        TEXT
);
CREATE INDEX IF NOT EXISTS idx_sdev_pessoa ON sessoes_dispositivo(pessoa, revogado_em);

CREATE TRIGGER IF NOT EXISTS trg_sdev_admin_ins
BEFORE INSERT ON sessoes_dispositivo
WHEN NEW.escopo = 'admin'
 AND NOT EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND papel = 'administrador')
BEGIN
    SELECT RAISE(ABORT, 'aparelho.escopo_admin_proibido');
END;

CREATE TRIGGER IF NOT EXISTS trg_sdev_admin_upd
BEFORE UPDATE OF escopo, pessoa ON sessoes_dispositivo
WHEN NEW.escopo = 'admin'
 AND NOT EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND papel = 'administrador')
BEGIN
    SELECT RAISE(ABORT, 'aparelho.escopo_admin_proibido');
END;

CREATE TABLE IF NOT EXISTS aparelhos_tokens_acesso (
    token_hash          TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
    aparelho_id         TEXT NOT NULL REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE CASCADE,
    familia_id          TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    revogado_em         INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 900)
);
CREATE INDEX IF NOT EXISTS idx_ap_at_aparelho ON aparelhos_tokens_acesso(aparelho_id, revogado_em);

CREATE TABLE IF NOT EXISTS aparelhos_tokens_refresh (
    token_hash          TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
    familia_id          TEXT NOT NULL,
    aparelho_id         TEXT NOT NULL REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE CASCADE,
    sucessor_hash       TEXT CHECK (sucessor_hash IS NULL OR length(sucessor_hash) = 64),
    criado_em           INTEGER NOT NULL,
    usado_em            INTEGER,
    expira_em           INTEGER NOT NULL,
    teto_absoluto_em    INTEGER NOT NULL,
    revogado_em         INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 2592000),
    CHECK (teto_absoluto_em > criado_em AND teto_absoluto_em <= criado_em + 7776000)
);
CREATE INDEX IF NOT EXISTS idx_ap_rt_familia  ON aparelhos_tokens_refresh(familia_id, revogado_em);
CREATE INDEX IF NOT EXISTS idx_ap_rt_aparelho ON aparelhos_tokens_refresh(aparelho_id, revogado_em);

CREATE TABLE IF NOT EXISTS aparelhos_tokens_avisos (
    token_hash          TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
    aparelho_id         TEXT NOT NULL REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE CASCADE,
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    revogado_em         INTEGER,
    CHECK (expira_em > criado_em)
);
CREATE INDEX IF NOT EXISTS idx_ap_av_aparelho ON aparelhos_tokens_avisos(aparelho_id, revogado_em);

CREATE TABLE IF NOT EXISTS aparelhos_pareamento_desafios (
    desafio_id              TEXT PRIMARY KEY CHECK (length(desafio_id) >= 32),
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    segredo_hash            TEXT NOT NULL UNIQUE CHECK (length(segredo_hash) = 64),
    indice_publico          TEXT NOT NULL UNIQUE CHECK (length(indice_publico) = 4),
    codigo_curto_hash       TEXT NOT NULL CHECK (length(codigo_curto_hash) = 64),
    compromisso_hash        TEXT CHECK (compromisso_hash IS NULL OR length(compromisso_hash) = 64),
    tentativas              INTEGER NOT NULL DEFAULT 0 CHECK (tentativas BETWEEN 0 AND 5),
    divergencias_sas        INTEGER NOT NULL DEFAULT 0 CHECK (divergencias_sas BETWEEN 0 AND 3),
    estado                  TEXT NOT NULL DEFAULT 'aberto'
                            CHECK (estado IN ('aberto', 'comprometido', 'aguardando_confirmacao', 'confirmado', 'recusado', 'queimado')),
    sas                     TEXT CHECK (sas IS NULL OR length(sas) = 4),
    chave_publica_pendente  TEXT,
    algoritmo_pendente      TEXT CHECK (algoritmo_pendente IS NULL OR algoritmo_pendente IN ('ed25519', 'p256')),
    nome_pendente           TEXT,
    plataforma_pendente     TEXT CHECK (plataforma_pendente IS NULL OR plataforma_pendente IN ('desktop_win', 'desktop_mac', 'desktop_linux', 'ios', 'android', 'web_pwa')),
    escopo_pendente         TEXT CHECK (escopo_pendente IS NULL OR escopo_pendente IN ('leitura', 'operacao', 'admin')),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 120)
);
CREATE INDEX IF NOT EXISTS idx_ap_par_expira ON aparelhos_pareamento_desafios(expira_em);
CREATE INDEX IF NOT EXISTS idx_ap_par_pessoa ON aparelhos_pareamento_desafios(pessoa, estado);

CREATE TABLE IF NOT EXISTS pessoas_apps_acesso (
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    app_slug            TEXT NOT NULL CHECK (length(app_slug) BETWEEN 1 AND 32 AND app_slug = lower(app_slug)),
    papel_app           TEXT NOT NULL CHECK (papel_app IN ('administrador', 'operador', 'leitura', 'sem_acesso')),
    concedido_por       TEXT NOT NULL,
    concedido_em        INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    PRIMARY KEY (pessoa, app_slug)
);
CREATE INDEX IF NOT EXISTS idx_pessoas_apps_slug ON pessoas_apps_acesso(app_slug, papel_app);

CREATE TABLE IF NOT EXISTS ajudante_operacoes (
    id_operacao                 TEXT PRIMARY KEY CHECK (length(id_operacao) BETWEEN 16 AND 128),
    origem_autorizacao          TEXT NOT NULL DEFAULT 'nivel3_direto'
                                CHECK (origem_autorizacao IN (
                                    'nivel3_direto',
                                    'convite',
                                    'vigia_saude_warp',
                                    'admin_sessao',
                                    'vigia_rede'
                                )),
    convite_id                  TEXT REFERENCES auth_convites(id) ON DELETE RESTRICT,
    acao                        TEXT NOT NULL CHECK (acao IN (
                                    'usuario_criar',
                                    'usuario_suspender',
                                    'usuario_reativar',
                                    'area_criar_ou_arquivar',
                                    'area_aplicar_acessos',
                                    'app_unidade_gerir',
                                    'pacote_instalar_allowlist',
                                    'atualizacao_aplicar_assinada',
                                    'isolamento_conferir',
                                    'proxy_warp_iniciar',
                                    'proxy_warp_parar',
                                    'proxy_warp_reiniciar',
                                    'proxy_warp_recadastrar',
                                    'navegador_runtime_instalar',
                                    'navegador_runtime_atualizar',
                                    'receita_aplicar',
                                    'borda_endereco_gerir',
                                    'rede_politica',
                                    'rede_bloqueio_delta',
                                    'rede_bloqueio_auto',
                                    'rede_unidades_contadas',
                                    'rede_confirmar',
                                    'rede_reverter',
                                    'rede_ler'
                                )),
    solicitante_pessoa          TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    desafio_n3_id               TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    desafio_n3_hash             TEXT CHECK (desafio_n3_hash IS NULL OR length(desafio_n3_hash) = 64),
    alvo                        TEXT NOT NULL CHECK (length(alvo) BETWEEN 1 AND 128),
    parametros_sanitizados_json TEXT NOT NULL DEFAULT '{}',
    estado                      TEXT NOT NULL DEFAULT 'pendente'
                                CHECK (estado IN ('pendente', 'executando', 'concluida', 'recusada', 'falhou')),
    codigo_erro                 TEXT,
    resumo_sanitizado           TEXT NOT NULL DEFAULT '',
    duracao_ms                  INTEGER CHECK (duracao_ms IS NULL OR duracao_ms >= 0),
    criado_em                   INTEGER NOT NULL,
    concluido_em                INTEGER,
    CHECK (origem_autorizacao != 'convite'
           OR (convite_id IS NOT NULL AND acao IN ('usuario_criar', 'area_aplicar_acessos'))),
    CHECK (origem_autorizacao != 'vigia_saude_warp'
           OR acao IN ('proxy_warp_reiniciar', 'proxy_warp_recadastrar')),
    CHECK (origem_autorizacao != 'vigia_rede'
           OR acao = 'rede_bloqueio_auto'),
    CHECK (origem_autorizacao != 'admin_sessao'
           OR acao IN ('rede_politica', 'rede_bloqueio_delta', 'rede_confirmar', 'rede_reverter', 'rede_ler')),
    CHECK ((solicitante_pessoa IS NULL) = (origem_autorizacao IN ('vigia_rede', 'vigia_saude_warp'))),
    CHECK (desafio_n3_hash IS NOT NULL OR origem_autorizacao IN ('admin_sessao', 'vigia_rede', 'vigia_saude_warp'))
);
CREATE INDEX IF NOT EXISTS idx_ajudante_ops_criado ON ajudante_operacoes(criado_em);
CREATE INDEX IF NOT EXISTS idx_ajudante_ops_acao   ON ajudante_operacoes(acao, estado);
CREATE INDEX IF NOT EXISTS idx_ajudante_ops_conv   ON ajudante_operacoes(convite_id) WHERE convite_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS backup_config (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    habilitado          INTEGER NOT NULL DEFAULT 0 CHECK (habilitado IN (0, 1)),
    provedor            TEXT NOT NULL DEFAULT 'r2_s3' CHECK (provedor IN ('r2_s3')),
    endpoint_url        TEXT NOT NULL DEFAULT ''
                        CHECK (endpoint_url = '' OR (endpoint_url LIKE 'https://%' AND instr(endpoint_url, '@') = 0)),
    bucket              TEXT NOT NULL DEFAULT '',
    prefixo             TEXT NOT NULL DEFAULT 'nucleo/',
    credenciais_enc     TEXT CHECK (credenciais_enc IS NULL OR credenciais_enc LIKE 'v2:%'),
    retencao_diarios    INTEGER NOT NULL DEFAULT 14 CHECK (retencao_diarios BETWEEN 1 AND 90),
    retencao_semanais   INTEGER NOT NULL DEFAULT 8  CHECK (retencao_semanais BETWEEN 0 AND 52),
    retencao_mensais    INTEGER NOT NULL DEFAULT 6  CHECK (retencao_mensais BETWEEN 0 AND 36),
    horario_cron        TEXT NOT NULL DEFAULT '0 4 * * *',
    ultimo_teste_em     INTEGER,
    etag                TEXT NOT NULL DEFAULT '',
    atualizado_em       INTEGER NOT NULL,
    CHECK (habilitado = 0 OR (endpoint_url != '' AND bucket != '' AND credenciais_enc IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS backup_execucoes (
    backup_id               TEXT PRIMARY KEY CHECK (length(backup_id) BETWEEN 12 AND 64),
    tipo                    TEXT NOT NULL CHECK (tipo IN ('automatico', 'manual', 'pre_migracao', 'pre_atualizacao')),
    estado                  TEXT NOT NULL DEFAULT 'rodando' CHECK (estado IN ('rodando', 'ok', 'falhou')),
    manifesto_sha256        TEXT CHECK (manifesto_sha256 IS NULL OR length(manifesto_sha256) = 64),
    manifesto_hmac          TEXT CHECK (manifesto_hmac IS NULL OR length(manifesto_hmac) = 64),
    tamanho_cifrado_bytes   INTEGER CHECK (tamanho_cifrado_bytes IS NULL OR tamanho_cifrado_bytes >= 0),
    bancos_qtd              INTEGER NOT NULL DEFAULT 0 CHECK (bancos_qtd >= 0),
    duracao_ms              INTEGER CHECK (duracao_ms IS NULL OR duracao_ms >= 0),
    iniciado_por            TEXT NOT NULL,
    iniciado_em             INTEGER NOT NULL,
    concluido_em            INTEGER,
    erro_sanitizado         TEXT
);
CREATE INDEX IF NOT EXISTS idx_backup_exec_inicio ON backup_execucoes(iniciado_em);

CREATE TABLE IF NOT EXISTS diario_seguranca_a5 (
    seq                     INTEGER PRIMARY KEY AUTOINCREMENT,
    evento_tipo             TEXT NOT NULL CHECK (evento_tipo IN (
                                'revogar_aparelho',
                                'revogar_todos_aparelhos',
                                'revogar_sessao_web',
                                'trocar_senha',
                                'alterar_2fa',
                                'alterar_papel',
                                'suspender_conta',
                                'alterar_escopo_acesso'
                            )),
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    alvo_id                 TEXT NOT NULL DEFAULT '',
    nova_versao_seguranca   INTEGER CHECK (nova_versao_seguranca IS NULL OR nova_versao_seguranca >= 1),
    nova_epoca_aparelhos    INTEGER CHECK (nova_epoca_aparelhos IS NULL OR nova_epoca_aparelhos >= 1),
    payload_canonico_json   TEXT NOT NULL,
    cadeia_hmac_sha256      TEXT NOT NULL CHECK (length(cadeia_hmac_sha256) = 64),
    criado_em               INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_diario_a5_criado ON diario_seguranca_a5(criado_em);
CREATE INDEX IF NOT EXISTS idx_diario_a5_pessoa ON diario_seguranca_a5(pessoa, seq);

CREATE TRIGGER IF NOT EXISTS trg_diario_a5_imutavel_upd
BEFORE UPDATE ON diario_seguranca_a5
BEGIN
    SELECT RAISE(ABORT, 'diario_a5.somente_acrescimo');
END;

CREATE TRIGGER IF NOT EXISTS trg_diario_a5_imutavel_del
BEFORE DELETE ON diario_seguranca_a5
BEGIN
    SELECT RAISE(ABORT, 'diario_a5.somente_acrescimo');
END;

-- =============================================================================
-- 4. Tabelas do CADERNO-5 §8.1 e CADERNO-4 §8 (bilhetes_app)
-- =============================================================================

CREATE TABLE IF NOT EXISTS idempotencia_http (
    pessoa              TEXT NOT NULL,
    metodo              TEXT NOT NULL CHECK (metodo IN ('POST', 'PUT', 'PATCH', 'DELETE')),
    rota                TEXT NOT NULL,
    idempotency_key     TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 16 AND 128),
    corpo_sha256        TEXT NOT NULL CHECK (length(corpo_sha256) = 64),
    status_http         INTEGER NOT NULL CHECK (status_http BETWEEN 100 AND 599),
    resposta_json       TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    PRIMARY KEY (pessoa, metodo, rota, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_idem_criado ON idempotencia_http(criado_em);

CREATE TABLE IF NOT EXISTS uploads_sessoes (
    upload_id           TEXT PRIMARY KEY,
    pessoa              TEXT NOT NULL,
    aparelho_id         TEXT,
    destino             TEXT NOT NULL CHECK (destino IN ('anexo', 'drive', 'arquivo_area', 'ditado')),
    area_id             TEXT REFERENCES areas(id) ON DELETE CASCADE,
    caminho_rel         TEXT,
    nome                TEXT,
    mime                TEXT NOT NULL,
    tamanho_bytes       INTEGER NOT NULL CHECK (tamanho_bytes BETWEEN 1 AND 2147483648),
    offset_bytes        INTEGER NOT NULL DEFAULT 0 CHECK (offset_bytes >= 0 AND offset_bytes <= tamanho_bytes),
    sha256_cliente      TEXT CHECK (sha256_cliente IS NULL OR length(sha256_cliente) = 64),
    politica_conflito   TEXT NOT NULL DEFAULT 'falhar'
                        CHECK (politica_conflito IN ('falhar', 'substituir', 'manter_ambos', 'pular')),
    arquivo_local_id    TEXT,
    estado              TEXT NOT NULL DEFAULT 'aberta'
                        CHECK (estado IN ('aberta', 'concluida', 'cancelada', 'expirada')),
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    CHECK (destino != 'arquivo_area' OR (area_id IS NOT NULL AND caminho_rel IS NOT NULL AND caminho_rel != '')),
    CHECK (destino = 'arquivo_area' OR tamanho_bytes <= 209715200),
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 86400)
);
CREATE INDEX IF NOT EXISTS idx_uploads_pessoa_estado ON uploads_sessoes(pessoa, estado);
CREATE INDEX IF NOT EXISTS idx_uploads_expira        ON uploads_sessoes(expira_em);

CREATE TABLE IF NOT EXISTS bilhetes_app (
    bilhete_hash            TEXT PRIMARY KEY CHECK (length(bilhete_hash) = 64),
    tipo_alvo               TEXT NOT NULL CHECK (tipo_alvo IN ('app', 'publicado', 'previa_isolada')),
    alvo_slug               TEXT NOT NULL CHECK (length(alvo_slug) BETWEEN 1 AND 64),
    host_exato_destino      TEXT NOT NULL CHECK (length(host_exato_destino) BETWEEN 3 AND 253 AND host_exato_destino = lower(host_exato_destino)),
    caminho_relativo        TEXT NOT NULL DEFAULT '/'
                            CHECK (
                                substr(caminho_relativo, 1, 1) = '/'
                                AND substr(caminho_relativo, 1, 2) != '//'
                                AND instr(caminho_relativo, '\') = 0
                                AND instr(caminho_relativo, '..') = 0
                            ),
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    origem_tipo             TEXT NOT NULL CHECK (origem_tipo IN ('web', 'aparelho')),
    sessao_origem_ref       TEXT NOT NULL CHECK (length(sessao_origem_ref) >= 16),
    modo_embutido           INTEGER NOT NULL DEFAULT 0 CHECK (modo_embutido IN (0, 1)),
    origem_fragmento        INTEGER NOT NULL DEFAULT 0 CHECK (origem_fragmento IN (0, 1)),
    area_previa_id          TEXT REFERENCES areas(id) ON DELETE CASCADE,
    pasta_previa_rel        TEXT,
    versao_seguranca        INTEGER NOT NULL CHECK (versao_seguranca >= 1),
    epoca_aparelhos         INTEGER NOT NULL DEFAULT 1 CHECK (epoca_aparelhos >= 1),
    epoca_seguranca_global  INTEGER NOT NULL DEFAULT 1 CHECK (epoca_seguranca_global >= 1),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER,
    revogado_em             INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 60),
    CHECK (tipo_alvo = 'app' OR modo_embutido = 0),
    CHECK (origem_fragmento = 0 OR origem_tipo = 'aparelho'),
    CHECK (tipo_alvo != 'previa_isolada' OR (area_previa_id IS NOT NULL AND pasta_previa_rel IS NOT NULL)),
    CHECK (consumido_em IS NULL OR revogado_em IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_bilhetes_app_expira ON bilhetes_app(expira_em);
CREATE INDEX IF NOT EXISTS idx_bilhetes_app_origem ON bilhetes_app(pessoa, origem_tipo, sessao_origem_ref);

-- =============================================================================
-- 5. Tabelas multi-cliente do N2c-0 (CM-2, CM-25, CM-26, CM-29)
-- =============================================================================

CREATE TABLE IF NOT EXISTS push_inscricoes (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 16 AND 128),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    aparelho_id         TEXT REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE CASCADE,
    sessao_web_hash     TEXT REFERENCES sessoes_web(sessao_hash) ON DELETE CASCADE,
    canal               TEXT NOT NULL CHECK (canal IN ('apns', 'fcm', 'web_push')),
    destino_enc         TEXT NOT NULL CHECK (length(destino_enc) > 0),
    topico_app          TEXT NOT NULL DEFAULT '',
    ativa               INTEGER NOT NULL DEFAULT 1 CHECK (ativa IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    ultimo_envio_em     INTEGER,
    CHECK (aparelho_id IS NOT NULL OR sessao_web_hash IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_push_insc_pessoa   ON push_inscricoes(pessoa, ativa);
CREATE INDEX IF NOT EXISTS idx_push_insc_aparelho ON push_inscricoes(aparelho_id) WHERE aparelho_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_push_insc_web      ON push_inscricoes(sessao_web_hash) WHERE sessao_web_hash IS NOT NULL;

CREATE TABLE IF NOT EXISTS push_preferencias (
    pessoa              TEXT PRIMARY KEY REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    duvida              INTEGER NOT NULL DEFAULT 1 CHECK (duvida IN (0, 1)),
    permissao           INTEGER NOT NULL DEFAULT 1 CHECK (permissao IN (0, 1)),
    aviso               INTEGER NOT NULL DEFAULT 1 CHECK (aviso IN (0, 1)),
    entrega             INTEGER NOT NULL DEFAULT 1 CHECK (entrega IN (0, 1)),
    silencio_inicio_min INTEGER CHECK (silencio_inicio_min IS NULL OR silencio_inicio_min BETWEEN 0 AND 1439),
    silencio_fim_min    INTEGER CHECK (silencio_fim_min IS NULL OR silencio_fim_min BETWEEN 0 AND 1439),
    fuso_iana           TEXT NOT NULL DEFAULT 'UTC',
    atualizado_em       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS estados_leitura (
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    recurso_tipo        TEXT NOT NULL CHECK (recurso_tipo IN ('sessao', 'conversa', 'duvida', 'aviso', 'entrega', 'permissao')),
    recurso_id          TEXT NOT NULL CHECK (length(recurso_id) BETWEEN 1 AND 128),
    lido_ate_seq        INTEGER NOT NULL DEFAULT 0 CHECK (lido_ate_seq >= 0),
    atualizado_em       INTEGER NOT NULL,
    PRIMARY KEY (pessoa, recurso_tipo, recurso_id)
);
CREATE INDEX IF NOT EXISTS idx_estados_leitura_atualizado ON estados_leitura(pessoa, atualizado_em);

-- Outbox transacional (CM-2.4): todo evento nasce aqui na mesma transação da mudança de estado
-- e é copiado em ordem para `eventos_consumo` em `eventos.db` sem pular nem duplicar.
CREATE TABLE IF NOT EXISTS eventos_outbox (
    seq_global          INTEGER PRIMARY KEY AUTOINCREMENT,
    evento_id           INTEGER,
    sessao_id           TEXT NOT NULL DEFAULT '',
    no_id               TEXT NOT NULL DEFAULT '',
    area_id             TEXT NOT NULL DEFAULT '',
    pessoa              TEXT NOT NULL DEFAULT '',
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 128),
    hora                TEXT NOT NULL DEFAULT '',
    envelope_json       TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    copiado_em          INTEGER
);
CREATE INDEX IF NOT EXISTS idx_eventos_outbox_pendente ON eventos_outbox(seq_global) WHERE copiado_em IS NULL;
CREATE INDEX IF NOT EXISTS idx_eventos_outbox_copiado  ON eventos_outbox(copiado_em) WHERE copiado_em IS NOT NULL;

-- =============================================================================
-- 6. Estado operacional do `servico` (substitui tabelas de estado.redb)
-- =============================================================================

CREATE TABLE IF NOT EXISTS servico_meta (
    chave               TEXT PRIMARY KEY,
    valor_json          TEXT NOT NULL,
    atualizado_em       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS servico_nos (
    no_id               TEXT PRIMARY KEY,
    dono                TEXT NOT NULL,
    estado              TEXT NOT NULL,
    ultimo_seq          INTEGER NOT NULL DEFAULT 0 CHECK (ultimo_seq >= 0),
    epoca               INTEGER NOT NULL DEFAULT 0 CHECK (epoca >= 0),
    dados_json          TEXT NOT NULL,
    criado_em           TEXT NOT NULL,
    atualizado_em       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_servico_nos_dono ON servico_nos(dono);

CREATE TABLE IF NOT EXISTS servico_pareamento_codigos (
    resumo              TEXT PRIMARY KEY,
    criado_por          TEXT NOT NULL,
    expira_unix         INTEGER NOT NULL,
    dados_json          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_servico_par_cod_expira ON servico_pareamento_codigos(expira_unix);

CREATE TABLE IF NOT EXISTS servico_pareamento_tentativas (
    id                  TEXT PRIMARY KEY,
    dono                TEXT NOT NULL,
    expira_unix         INTEGER NOT NULL,
    dados_json          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_servico_par_tent_expira ON servico_pareamento_tentativas(expira_unix);

CREATE TABLE IF NOT EXISTS servico_sessoes (
    sessao_id           TEXT PRIMARY KEY,
    no_id               TEXT NOT NULL,
    dono_sessao         TEXT NOT NULL,
    area_id             TEXT NOT NULL DEFAULT '',
    estado              TEXT NOT NULL DEFAULT '',
    dados_json          TEXT NOT NULL,
    atualizado_em       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_servico_sessoes_dono ON servico_sessoes(dono_sessao);
CREATE INDEX IF NOT EXISTS idx_servico_sessoes_no   ON servico_sessoes(no_id);
CREATE INDEX IF NOT EXISTS idx_servico_sessoes_area ON servico_sessoes(area_id);

CREATE TABLE IF NOT EXISTS servico_sessoes_filhas (
    mae_sessao          TEXT NOT NULL,
    filha_sessao        TEXT NOT NULL,
    PRIMARY KEY (mae_sessao, filha_sessao)
);
CREATE INDEX IF NOT EXISTS idx_servico_filhas_filha ON servico_sessoes_filhas(filha_sessao);

CREATE TABLE IF NOT EXISTS servico_permissoes (
    sessao_id           TEXT NOT NULL,
    pedido_id           TEXT NOT NULL,
    no_id               TEXT NOT NULL DEFAULT '',
    dados_json          TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    PRIMARY KEY (sessao_id, pedido_id)
);
CREATE INDEX IF NOT EXISTS idx_servico_perm_no ON servico_permissoes(no_id);

CREATE TABLE IF NOT EXISTS servico_ferramentas_credenciais (
    resumo              TEXT PRIMARY KEY,
    sessao_id           TEXT NOT NULL,
    expira_unix         INTEGER NOT NULL,
    dados_json          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_servico_cred_sessao ON servico_ferramentas_credenciais(sessao_id);
CREATE INDEX IF NOT EXISTS idx_servico_cred_expira ON servico_ferramentas_credenciais(expira_unix);

CREATE TABLE IF NOT EXISTS servico_eventos_dedup (
    no_id               TEXT NOT NULL,
    epoca               TEXT NOT NULL,
    seq                 INTEGER NOT NULL CHECK (seq >= 0),
    evento_id           INTEGER NOT NULL CHECK (evento_id >= 1),
    seq_global          INTEGER NOT NULL CHECK (seq_global >= 1),
    sessao_id           TEXT NOT NULL DEFAULT '',
    criado_em           INTEGER NOT NULL,
    PRIMARY KEY (no_id, epoca, seq)
);
CREATE INDEX IF NOT EXISTS idx_servico_ev_dedup_ev     ON servico_eventos_dedup(evento_id);
CREATE INDEX IF NOT EXISTS idx_servico_ev_dedup_sessao ON servico_eventos_dedup(sessao_id) WHERE sessao_id != '';

CREATE TABLE IF NOT EXISTS servico_auditoria_outbox (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    email               TEXT NOT NULL,
    via                 TEXT NOT NULL,
    acao                TEXT NOT NULL,
    alvo                TEXT NOT NULL DEFAULT '',
    detalhe             TEXT NOT NULL,
    em                  INTEGER NOT NULL,
    copiado_em          INTEGER
);
CREATE INDEX IF NOT EXISTS idx_servico_aud_outbox_pend ON servico_auditoria_outbox(id) WHERE copiado_em IS NULL;

CREATE TABLE IF NOT EXISTS servico_migracao_redb (
    id                          INTEGER PRIMARY KEY CHECK (id = 1),
    origem_dir                  TEXT NOT NULL,
    concluida_em                INTEGER NOT NULL,
    contas_migradas             INTEGER NOT NULL DEFAULT 0 CHECK (contas_migradas >= 0),
    contas_convite_pendente     INTEGER NOT NULL DEFAULT 0 CHECK (contas_convite_pendente >= 0),
    nos_migrados                INTEGER NOT NULL DEFAULT 0 CHECK (nos_migrados >= 0),
    sessoes_migradas            INTEGER NOT NULL DEFAULT 0 CHECK (sessoes_migradas >= 0),
    permissoes_migradas         INTEGER NOT NULL DEFAULT 0 CHECK (permissoes_migradas >= 0),
    credenciais_migradas        INTEGER NOT NULL DEFAULT 0 CHECK (credenciais_migradas >= 0),
    idempotencia_migradas       INTEGER NOT NULL DEFAULT 0 CHECK (idempotencia_migradas >= 0),
    auditoria_migrada           INTEGER NOT NULL DEFAULT 0 CHECK (auditoria_migrada >= 0),
    eventos_migrados            INTEGER NOT NULL DEFAULT 0 CHECK (eventos_migrados >= 0),
    ultimo_seq_global           INTEGER NOT NULL DEFAULT 0 CHECK (ultimo_seq_global >= 0),
    detalhe_json                TEXT NOT NULL DEFAULT '{}'
);

-- Índices C-B9 (também presentes na 048; mantidos idempotentes aqui para caminhos que pulam a 048, ex.: migrar_legado_para_split).
CREATE INDEX IF NOT EXISTS idx_duvidas_email_estado_area ON duvidas(email, estado, area_trabalho);
CREATE INDEX IF NOT EXISTS idx_trocas_email_id ON trocas(email, id);
CREATE INDEX IF NOT EXISTS idx_desktop_nos_token_anterior ON desktop_nos(token_anterior_hash);
