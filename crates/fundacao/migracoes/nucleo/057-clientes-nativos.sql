-- Migração 057 em nucleo.db: Clientes Nativos (Desktop + Mobile, CADERNO-9 / M1-DOM-1, M1-WIRE-0).
-- Promove a migração que morava na crate `clientes-nativos` (`migracoes_sql.rs`, lá numerada 052) para
-- a lista oficial. Soma 11 tabelas próprias (DPoP anti-replay, pareamento Commit-then-Reveal, graça do
-- refresh, itens do Nível 3, cursor da Guarda A4, refs de avisos, estado/foco/dedup de push, objetos
-- de mídia e challenges WebAuthn consumidos), os seus índices e os gatilhos de invariantes sobre
-- tabelas da 049 (`sessoes_dispositivo`, `auth_desafios`, `uploads_sessoes` e afins).
-- Uploads: a 051 oficial vence. A `uploads_sessoes_meta` da crate (que duplicava
-- `uploads_sessoes.ultimo_patch_em` e `idx_uploads_estado_patch`) não entra; a crate grava o horário
-- do último PATCH em `uploads_sessoes.ultimo_patch_em` e o SHA-256 conferido fica em `midias_objetos.sha256`.
-- Número final: 057, depois da 055 (Servidores SSH) e da 056 (índices); a 053 ficou buraco
-- (se mudar de novo, renomear e trocar o bloco em esquema.rs). Executa com PRAGMA foreign_keys = ON e
-- recursive_triggers = ON, numa transação só, sob a guarda de forma do C3-40.1.

-- 1. Anti-replay de provas DPoP por aparelho (CM-11)
CREATE TABLE IF NOT EXISTS dpop_jti_usados (
    aparelho_id         TEXT NOT NULL REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE CASCADE,
    jti_hash            TEXT NOT NULL CHECK (length(jti_hash) = 64),
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    PRIMARY KEY (aparelho_id, jti_hash),
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 300)
);
CREATE INDEX IF NOT EXISTS idx_dpop_jti_expira ON dpop_jti_usados(expira_em);

-- 2. Metadados do protocolo Commit-then-Reveal de pareamento (CM-10)
CREATE TABLE IF NOT EXISTS aparelhos_pareamento_meta (
    desafio_id                  TEXT PRIMARY KEY REFERENCES aparelhos_pareamento_desafios(desafio_id) ON DELETE CASCADE,
    nonce_servidor_hex          TEXT NOT NULL CHECK (length(nonce_servidor_hex) = 64),
    chave_servidor_id           TEXT NOT NULL DEFAULT '',
    chave_servidor_pub          TEXT NOT NULL DEFAULT '',
    assinatura_servidor_b64url  TEXT NOT NULL DEFAULT '',
    credencial_hash_usada       TEXT NOT NULL DEFAULT '',
    comprometido_em             INTEGER,
    revelado_em                 INTEGER,
    confirmado_em               INTEGER,
    aparelho_criado_id          TEXT REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE SET NULL,
    desafio_n3_confirmacao_id   TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    exige_nivel3                INTEGER NOT NULL DEFAULT 0 CHECK (exige_nivel3 IN (0, 1)),
    origem_http                 TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ap_par_meta_n3
    ON aparelhos_pareamento_meta(desafio_n3_confirmacao_id)
    WHERE desafio_n3_confirmacao_id IS NOT NULL;

-- 3. Metadados de janela de graça de 30 s na rotação de refresh token (CM-12.3)
-- Nunca armazena token em claro; apenas hashes SHA-256 e prazo de graça.
CREATE TABLE IF NOT EXISTS aparelhos_refresh_graca (
    token_hash_anterior  TEXT PRIMARY KEY REFERENCES aparelhos_tokens_refresh(token_hash) ON DELETE CASCADE,
    sucessor_hash        TEXT NOT NULL REFERENCES aparelhos_tokens_refresh(token_hash) ON DELETE CASCADE,
    access_sucessor_hash TEXT CHECK (access_sucessor_hash IS NULL OR length(access_sucessor_hash) = 64),
    avisos_rotacionado   INTEGER NOT NULL DEFAULT 0 CHECK (avisos_rotacionado IN (0, 1)),
    aparelho_id          TEXT NOT NULL REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE CASCADE,
    familia_id           TEXT NOT NULL CHECK (length(familia_id) BETWEEN 16 AND 128),
    graca_ate            INTEGER NOT NULL,
    reaproveitado_em     INTEGER,
    CHECK (token_hash_anterior != sucessor_hash)
);
CREATE INDEX IF NOT EXISTS idx_ap_refresh_graca_ate ON aparelhos_refresh_graca(graca_ate);
CREATE INDEX IF NOT EXISTS idx_ap_refresh_graca_ap  ON aparelhos_refresh_graca(aparelho_id);

-- 4. Itens canônicos (rota + método + SHA-256 do payload) de desafios Nível 3 / lote A5 (CM-27)
CREATE TABLE IF NOT EXISTS desafios_nivel3_itens (
    desafio_id          TEXT NOT NULL REFERENCES auth_desafios(id) ON DELETE CASCADE,
    ordem               INTEGER NOT NULL CHECK (ordem >= 0),
    metodo_http         TEXT NOT NULL CHECK (metodo_http IN ('POST', 'PUT', 'PATCH', 'DELETE')),
    rota_canonica       TEXT NOT NULL CHECK (
                            substr(rota_canonica, 1, 1) = '/'
                            AND substr(rota_canonica, 1, 2) != '//'
                            AND instr(rota_canonica, '..') = 0
                            AND instr(rota_canonica, '\') = 0
                        ),
    payload_sha256      TEXT NOT NULL CHECK (length(payload_sha256) = 64),
    resumo_item_json    TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (desafio_id, ordem)
);

-- 5. Controle monotônico do maior seq_global entregue e confirmado por credencial (Guarda A4 / CM-28.3)
CREATE TABLE IF NOT EXISTS a4_entregas_cursor (
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    credencial_ref          TEXT NOT NULL CHECK (length(credencial_ref) BETWEEN 1 AND 128),
    ultimo_seq_entregue     INTEGER NOT NULL DEFAULT 0 CHECK (ultimo_seq_entregue >= 0),
    ultimo_visto_confirmado INTEGER NOT NULL DEFAULT 0 CHECK (ultimo_visto_confirmado >= 0),
    atualizado_em           INTEGER NOT NULL,
    PRIMARY KEY (pessoa, credencial_ref),
    CHECK (ultimo_visto_confirmado <= ultimo_seq_entregue)
);

-- 6. Referências opacas de avisos para busca sob demanda GET /api/v1/avisos/{ref} (/ CM-24.3)
CREATE TABLE IF NOT EXISTS avisos_refs_push (
    ref_opaca           TEXT PRIMARY KEY CHECK (length(ref_opaca) BETWEEN 32 AND 128),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    categoria           TEXT NOT NULL CHECK (categoria IN ('duvida', 'permissao', 'aviso', 'entrega', 'leitura')),
    recurso_tipo        TEXT NOT NULL CHECK (recurso_tipo IN ('sessao', 'conversa', 'duvida', 'aviso', 'entrega', 'permissao')),
    recurso_id          TEXT NOT NULL CHECK (length(recurso_id) BETWEEN 1 AND 128),
    seq_evento          INTEGER NOT NULL DEFAULT 0 CHECK (seq_evento >= 0),
    titulo_curto        TEXT NOT NULL CHECK (length(titulo_curto) BETWEEN 1 AND 120),
    resumo_seguro       TEXT NOT NULL DEFAULT '' CHECK (length(resumo_seguro) <= 280),
    rota_relativa       TEXT NOT NULL CHECK (
                            substr(rota_relativa, 1, 1) = '/'
                            AND substr(rota_relativa, 1, 2) != '//'
                            AND instr(rota_relativa, '..') = 0
                            AND instr(rota_relativa, '\') = 0
                        ),
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    CHECK (expira_em > criado_em)
);
CREATE INDEX IF NOT EXISTS idx_avisos_refs_pessoa ON avisos_refs_push(pessoa, criado_em);
CREATE INDEX IF NOT EXISTS idx_avisos_refs_expira ON avisos_refs_push(expira_em);

-- 7. Estado de backoff e quarentena (410 Gone) por inscrição de push (CM-25)
CREATE TABLE IF NOT EXISTS push_inscricoes_estado (
    inscricao_id        TEXT PRIMARY KEY REFERENCES push_inscricoes(id) ON DELETE CASCADE,
    falhas_consecutivas INTEGER NOT NULL DEFAULT 0 CHECK (falhas_consecutivas >= 0),
    proxima_tentativa_em INTEGER NOT NULL DEFAULT 0 CHECK (proxima_tentativa_em >= 0),
    quarentena_em       INTEGER,
    motivo_quarentena   TEXT NOT NULL DEFAULT '',
    atualizado_em       INTEGER NOT NULL
);

-- 8. Janela de foco ativo em primeiro plano para supressão de push (15 s / CM-25.2)
CREATE TABLE IF NOT EXISTS push_foco_ativo (
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    aparelho_id         TEXT NOT NULL REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE CASCADE,
    recurso_tipo        TEXT NOT NULL CHECK (recurso_tipo IN ('sessao', 'conversa', 'duvida', 'aviso', 'entrega', 'permissao')),
    recurso_id          TEXT NOT NULL CHECK (length(recurso_id) BETWEEN 1 AND 128),
    visto_foco_em       INTEGER NOT NULL,
    PRIMARY KEY (pessoa, aparelho_id)
);
CREATE INDEX IF NOT EXISTS idx_push_foco_recurso ON push_foco_ativo(pessoa, recurso_tipo, recurso_id, visto_foco_em);

-- 9. Deduplicação de envios de push por inscrição e chave de evento
CREATE TABLE IF NOT EXISTS push_dedup_chaves (
    inscricao_id        TEXT NOT NULL REFERENCES push_inscricoes(id) ON DELETE CASCADE,
    chave_dedup         TEXT NOT NULL CHECK (length(chave_dedup) BETWEEN 1 AND 128),
    expira_em           INTEGER NOT NULL,
    PRIMARY KEY (inscricao_id, chave_dedup)
);
CREATE INDEX IF NOT EXISTS idx_push_dedup_expira ON push_dedup_chaves(expira_em);

-- 10. Objetos de mídia com ID opaco >= 128 bits e ETag forte para HTTP Range 206 (CM-34.5)
CREATE TABLE IF NOT EXISTS midias_objetos (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 32 AND 128),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    origem_tipo         TEXT NOT NULL CHECK (origem_tipo IN ('anexo', 'drive', 'arquivo_area', 'ditado')),
    area_id             TEXT REFERENCES areas(id) ON DELETE CASCADE,
    mime                TEXT NOT NULL CHECK (length(mime) BETWEEN 3 AND 128),
    tamanho_bytes       INTEGER NOT NULL CHECK (tamanho_bytes >= 1),
    sha256              TEXT NOT NULL CHECK (length(sha256) = 64),
    etag_forte          TEXT NOT NULL CHECK (
                            length(etag_forte) >= 3
                            AND substr(etag_forte, 1, 1) = '"'
                            AND substr(etag_forte, length(etag_forte), 1) = '"'
                            AND substr(etag_forte, 1, 2) != 'W/'
                        ),
    criado_em           INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_midias_objetos_pessoa ON midias_objetos(pessoa, criado_em);

-- 11. Consumo atômico de uso único de challenges WebAuthn Passkey (anti-replay com signCount = 0)
CREATE TABLE IF NOT EXISTS webauthn_challenges_consumidos (
    challenge_hash      TEXT PRIMARY KEY CHECK (length(challenge_hash) = 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    tipo                TEXT NOT NULL CHECK (tipo IN ('registro', 'autenticacao')),
    consumido_em        INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    CHECK (expira_em >= consumido_em)
);
CREATE INDEX IF NOT EXISTS idx_webauthn_chal_expira ON webauthn_challenges_consumidos(expira_em);

-- =============================================================================
-- Triggers de invariantes de segurança e monotonicidade (defesa em profundidade)
-- =============================================================================

CREATE TRIGGER IF NOT EXISTS trg_sdev_bloqueia_conta_suspensa_ins
BEFORE INSERT ON sessoes_dispositivo
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'aparelho.conta_nao_ativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_sdev_admin_exige_completo_ins
BEFORE INSERT ON sessoes_dispositivo
WHEN NEW.escopo = 'admin'
 AND NOT EXISTS (
     SELECT 1 FROM auth_contas
      WHERE pessoa = NEW.pessoa
        AND papel = 'administrador'
        AND escopo_acesso = 'completo'
        AND estado = 'ativa'
 )
BEGIN
    SELECT RAISE(ABORT, 'aparelho.escopo_admin_proibido');
END;

CREATE TRIGGER IF NOT EXISTS trg_sdev_bloqueia_conta_suspensa_upd
BEFORE UPDATE OF pessoa ON sessoes_dispositivo
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND estado != 'ativa')
BEGIN
    SELECT RAISE(ABORT, 'aparelho.conta_nao_ativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_sdev_admin_exige_completo_upd
BEFORE UPDATE OF escopo, pessoa ON sessoes_dispositivo
WHEN NEW.escopo = 'admin'
 AND NOT EXISTS (
     SELECT 1 FROM auth_contas
      WHERE pessoa = NEW.pessoa
        AND papel = 'administrador'
        AND escopo_acesso = 'completo'
        AND estado = 'ativa'
 )
BEGIN
    SELECT RAISE(ABORT, 'aparelho.escopo_admin_proibido');
END;

CREATE TRIGGER IF NOT EXISTS trg_pareamento_estado_terminal_upd
BEFORE UPDATE ON aparelhos_pareamento_desafios
WHEN OLD.estado IN ('confirmado', 'recusado', 'queimado')
BEGIN
    SELECT RAISE(ABORT, 'pareamento.estado_terminal');
END;

CREATE TRIGGER IF NOT EXISTS trg_refresh_revogacao_irreversivel_upd
BEFORE UPDATE OF revogado_em ON aparelhos_tokens_refresh
WHEN OLD.revogado_em IS NOT NULL AND NEW.revogado_em IS NULL
BEGIN
    SELECT RAISE(ABORT, 'refresh.revogacao_irreversivel');
END;

-- Elegibilidade no INSERT vale para desafio que nasce aberto (o caminho do domínio); a passagem a
-- `consumido` é vigiada pelo gatilho de UPDATE logo abaixo. Linha gravada já terminal (fixture de
-- teste do C7, que prova a recusa de desafio de outra pessoa) não passa por aqui.
CREATE TRIGGER IF NOT EXISTS trg_auth_desafios_n3_elegibilidade_ins
BEFORE INSERT ON auth_desafios
WHEN NEW.tipo = 'admin_nivel3'
 AND NEW.estado = 'aberto'
 AND NOT EXISTS (
     SELECT 1 FROM auth_contas
      WHERE pessoa = NEW.pessoa
        AND estado = 'ativa'
        AND escopo_acesso = 'completo'
        AND papel = 'administrador'
 )
BEGIN
    SELECT RAISE(ABORT, 'nivel3.conta_nao_elegivel');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_desafios_n3_elegibilidade_upd
BEFORE UPDATE ON auth_desafios
WHEN NEW.tipo = 'admin_nivel3'
 AND NEW.estado = 'consumido'
 AND NOT EXISTS (
     SELECT 1 FROM auth_contas
      WHERE pessoa = NEW.pessoa
        AND estado = 'ativa'
        AND escopo_acesso = 'completo'
        AND papel = 'administrador'
 )
BEGIN
    SELECT RAISE(ABORT, 'nivel3.conta_nao_elegivel');
END;

-- Estado terminal não volta nem muda, com uma exceção da main: C6 e C7 queimam o desafio Nível 3
-- já consumido (`consumido` -> `queimado`, anti-replay depois de gravar a aprovação), e essa
-- passagem segue permitida só mudando `estado` (A3 da R1 da WIRE-0): a linha queimada guarda a
-- trilha fiel de quem consumiu, para qual ação e quando.
CREATE TRIGGER IF NOT EXISTS trg_auth_desafios_estado_terminal_upd
BEFORE UPDATE ON auth_desafios
WHEN OLD.estado IN ('queimado', 'expirado')
  OR (OLD.estado = 'consumido' AND (
         NEW.estado IS NOT 'queimado'
      OR NEW.tipo IS NOT OLD.tipo
      OR NEW.pessoa IS NOT OLD.pessoa
      OR NEW.acao_codigo IS NOT OLD.acao_codigo
      OR NEW.acao_hash_sha256 IS NOT OLD.acao_hash_sha256
      OR NEW.consumido_em IS NOT OLD.consumido_em
  ))
BEGIN
    SELECT RAISE(ABORT, 'desafio.estado_terminal');
END;

CREATE TRIGGER IF NOT EXISTS trg_a4_cursor_monotonico_upd
BEFORE UPDATE ON a4_entregas_cursor
WHEN NEW.ultimo_seq_entregue < OLD.ultimo_seq_entregue
  OR NEW.ultimo_visto_confirmado < OLD.ultimo_visto_confirmado
  OR NEW.ultimo_visto_confirmado > NEW.ultimo_seq_entregue
BEGIN
    SELECT RAISE(ABORT, 'a4.cursor_regressivo_ou_adiantado');
END;

CREATE TRIGGER IF NOT EXISTS trg_estados_leitura_monotonico_upd
BEFORE UPDATE OF lido_ate_seq ON estados_leitura
WHEN NEW.lido_ate_seq < OLD.lido_ate_seq
BEGIN
    SELECT RAISE(ABORT, 'leitura.seq_regressivo');
END;

CREATE TRIGGER IF NOT EXISTS trg_uploads_offset_monotonico_upd
BEFORE UPDATE OF offset_bytes ON uploads_sessoes
WHEN NEW.offset_bytes < OLD.offset_bytes OR OLD.estado != 'aberta'
BEGIN
    SELECT RAISE(ABORT, 'upload.offset_regressivo_ou_fechado');
END;
