-- Migração 092 em nucleo.db: sincronização e armazenamento em nuvem (Google Drive, GitHub e R2;
-- `docs/sincronizacao-nuvem.md`, fatia F1).
--
-- Quatro tabelas transacionais:
-- - `nuvem_destinos`: conexões de nuvem (r2, google_drive, github), com credencial apenas por
--   referência ao Cofre (`cofre_ref`, nunca em claro na tabela nem na auditoria);
-- - `nuvem_vinculos`: vínculo persistente de arquivo da Área (`origem='area'`) ou do Drive da
--   empresa (`origem='drive'`) com o objeto remoto, mantendo o item na lista mesmo em
--   `somente_nuvem`;
-- - `nuvem_politicas`: políticas opt-in (nascem desligadas) de envio/descarregamento por área e
--   prefixo de pasta;
-- - `nuvem_trabalhos`: fila durável de envios, descarregamentos, hidratações (`trazer`),
--   indexações de pastas remotas, verificações e remoções remotas explícitas.
--
-- Auditoria: os 3 gatilhos projetam criação/remoção de destino e troca de `estado_local` em
-- `servico_auditoria_outbox` (vias `nuvem:destino` e `nuvem:vinculo`) na mesma transação, sem
-- jamais incluir `cofre_ref` ou credenciais. O dreno existente leva ao `eventos.db::registro`.
--
-- Só cria objetos com `IF NOT EXISTS` para compatibilidade total com a guarda de forma/adoção.

CREATE TABLE IF NOT EXISTS nuvem_destinos (
    id              TEXT PRIMARY KEY
                    CHECK (length(id) BETWEEN 1 AND 64
                           AND id NOT GLOB '*[^a-z0-9._-]*'),
    area_id         TEXT REFERENCES areas(id) ON DELETE RESTRICT,
    nome            TEXT NOT NULL
                    CHECK (length(trim(nome)) BETWEEN 1 AND 120),
    provedor        TEXT NOT NULL
                    CHECK (provedor IN ('r2', 'google_drive', 'github')),
    config_json     TEXT NOT NULL
                    CHECK (length(config_json) <= 8192
                           AND json_valid(config_json)
                           AND json_type(config_json) = 'object'),
    cofre_ref       TEXT NOT NULL
                    CHECK (length(cofre_ref) BETWEEN 9 AND 256
                           AND (cofre_ref LIKE 'cofre://%'
                                OR cofre_ref LIKE 'pass://%'
                                OR cofre_ref LIKE 'op://%')),
    somente_leitura INTEGER NOT NULL DEFAULT 0 CHECK (somente_leitura IN (0, 1)),
    ativo           INTEGER NOT NULL DEFAULT 1 CHECK (ativo IN (0, 1)),
    ultimo_teste_em INTEGER CHECK (ultimo_teste_em IS NULL OR ultimo_teste_em > 0),
    ultimo_erro     TEXT CHECK (ultimo_erro IS NULL OR length(ultimo_erro) <= 500),
    criado_por      TEXT NOT NULL CHECK (length(criado_por) BETWEEN 1 AND 128),
    criado_em       INTEGER NOT NULL CHECK (criado_em > 0),
    atualizado_em   INTEGER NOT NULL CHECK (atualizado_em > 0)
);
CREATE INDEX IF NOT EXISTS idx_nuvem_destinos_area
    ON nuvem_destinos(area_id, ativo);
CREATE INDEX IF NOT EXISTS idx_nuvem_destinos_provedor
    ON nuvem_destinos(provedor, ativo);

CREATE TABLE IF NOT EXISTS nuvem_vinculos (
    id               TEXT PRIMARY KEY
                     CHECK (length(id) BETWEEN 1 AND 64
                            AND id NOT GLOB '*[^a-zA-Z0-9._-]*'),
    origem           TEXT NOT NULL CHECK (origem IN ('area', 'drive')),
    area_id          TEXT NOT NULL REFERENCES areas(id) ON DELETE RESTRICT,
    caminho_rel      TEXT NOT NULL
                     CHECK (length(caminho_rel) BETWEEN 1 AND 1024
                            AND substr(caminho_rel, 1, 1) != '/'
                            AND substr(caminho_rel, length(caminho_rel), 1) != '/'
                            AND caminho_rel != '..'
                            AND substr(caminho_rel, 1, 3) != '../'
                            AND substr(caminho_rel, length(caminho_rel) - 2) != '/..'
                            AND instr(caminho_rel, '/../') = 0
                            AND instr(caminho_rel, '//') = 0
                            AND instr(caminho_rel, char(92)) = 0),
    pasta_pai        TEXT NOT NULL
                     CHECK (length(pasta_pai) <= 1024
                            AND (pasta_pai = ''
                                 OR (substr(pasta_pai, 1, 1) != '/'
                                     AND substr(pasta_pai, length(pasta_pai), 1) != '/'
                                     AND pasta_pai != '..'
                                     AND instr(pasta_pai, '/../') = 0
                                     AND instr(pasta_pai, char(92)) = 0))),
    drive_arquivo_id INTEGER REFERENCES drive_arquivos(id) ON DELETE CASCADE,
    drive_versao     INTEGER CHECK (drive_versao IS NULL OR drive_versao > 0),
    destino_id       TEXT NOT NULL REFERENCES nuvem_destinos(id) ON DELETE RESTRICT,
    chave_remota     TEXT NOT NULL
                     CHECK (length(chave_remota) BETWEEN 1 AND 1024
                            AND substr(chave_remota, 1, 1) != '/'),
    id_remoto        TEXT CHECK (id_remoto IS NULL OR length(id_remoto) BETWEEN 1 AND 512),
    etag_remoto      TEXT CHECK (etag_remoto IS NULL OR length(etag_remoto) <= 256),
    sha256           TEXT NOT NULL
                     CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    md5              TEXT CHECK (md5 IS NULL OR (length(md5) = 32 AND md5 NOT GLOB '*[^0-9a-f]*')),
    tamanho_bytes    INTEGER NOT NULL CHECK (tamanho_bytes >= 0),
    mime_seguro      TEXT NOT NULL CHECK (length(mime_seguro) BETWEEN 1 AND 128),
    mtime_ms         INTEGER NOT NULL CHECK (mtime_ms >= 0),
    estado_local     TEXT NOT NULL
                     CHECK (estado_local IN (
                         'local_e_nuvem',
                         'somente_nuvem',
                         'local_modificado',
                         'enviando',
                         'trazendo',
                         'erro',
                         'remoto_ausente'
                     )),
    miniatura_chave  TEXT CHECK (miniatura_chave IS NULL OR length(miniatura_chave) BETWEEN 1 AND 128),
    sincronizado_em  INTEGER NOT NULL CHECK (sincronizado_em > 0),
    verificado_em    INTEGER CHECK (verificado_em IS NULL OR verificado_em > 0),
    ultimo_erro      TEXT CHECK (ultimo_erro IS NULL OR length(ultimo_erro) <= 500),
    criado_em        INTEGER NOT NULL CHECK (criado_em > 0),
    atualizado_em    INTEGER NOT NULL CHECK (atualizado_em > 0),
    CHECK ((origem = 'area' AND drive_arquivo_id IS NULL AND drive_versao IS NULL)
           OR (origem = 'drive' AND drive_arquivo_id IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_nuvem_vinculos_unico_area
    ON nuvem_vinculos(area_id, caminho_rel)
    WHERE origem = 'area';
CREATE UNIQUE INDEX IF NOT EXISTS idx_nuvem_vinculos_unico_drive_atual
    ON nuvem_vinculos(drive_arquivo_id)
    WHERE origem = 'drive' AND drive_versao IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_nuvem_vinculos_unico_drive_ver
    ON nuvem_vinculos(drive_arquivo_id, drive_versao)
    WHERE origem = 'drive' AND drive_versao IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_nuvem_vinculos_pasta
    ON nuvem_vinculos(origem, area_id, pasta_pai, caminho_rel);
CREATE INDEX IF NOT EXISTS idx_nuvem_vinculos_destino
    ON nuvem_vinculos(destino_id, estado_local);

CREATE TABLE IF NOT EXISTS nuvem_politicas (
    id                TEXT PRIMARY KEY
                      CHECK (length(id) BETWEEN 1 AND 64
                             AND id NOT GLOB '*[^a-zA-Z0-9._-]*'),
    area_id           TEXT NOT NULL REFERENCES areas(id) ON DELETE RESTRICT,
    origem            TEXT NOT NULL CHECK (origem IN ('area', 'drive')),
    prefixo_caminho   TEXT NOT NULL
                      CHECK (length(prefixo_caminho) <= 512
                             AND (prefixo_caminho = ''
                                  OR (substr(prefixo_caminho, 1, 1) != '/'
                                      AND prefixo_caminho != '..'
                                      AND substr(prefixo_caminho, 1, 3) != '../'
                                      AND instr(prefixo_caminho, '/../') = 0
                                      AND instr(prefixo_caminho, char(92)) = 0))),
    destino_id        TEXT NOT NULL REFERENCES nuvem_destinos(id) ON DELETE RESTRICT,
    modo              TEXT NOT NULL CHECK (modo IN ('copiar', 'descarregar')),
    dias_inativo      INTEGER NOT NULL DEFAULT 7 CHECK (dias_inativo BETWEEN 0 AND 3650),
    tamanho_min_bytes INTEGER NOT NULL DEFAULT 0 CHECK (tamanho_min_bytes >= 0),
    habilitada        INTEGER NOT NULL DEFAULT 0 CHECK (habilitada IN (0, 1)),
    pausada           INTEGER NOT NULL DEFAULT 0 CHECK (pausada IN (0, 1)),
    ultima_rodada_em  INTEGER CHECK (ultima_rodada_em IS NULL OR ultima_rodada_em > 0),
    ultimo_erro       TEXT CHECK (ultimo_erro IS NULL OR length(ultimo_erro) <= 500),
    criado_por        TEXT NOT NULL CHECK (length(criado_por) BETWEEN 1 AND 128),
    criado_em         INTEGER NOT NULL CHECK (criado_em > 0),
    atualizado_em     INTEGER NOT NULL CHECK (atualizado_em > 0)
);
CREATE INDEX IF NOT EXISTS idx_nuvem_politicas_area
    ON nuvem_politicas(area_id, origem, habilitada, pausada);
CREATE INDEX IF NOT EXISTS idx_nuvem_politicas_destino
    ON nuvem_politicas(destino_id);

CREATE TABLE IF NOT EXISTS nuvem_trabalhos (
    id              TEXT PRIMARY KEY
                    CHECK (length(id) BETWEEN 1 AND 64
                           AND id NOT GLOB '*[^a-zA-Z0-9._-]*'),
    tipo            TEXT NOT NULL
                    CHECK (tipo IN (
                        'enviar',
                        'descarregar',
                        'trazer',
                        'indexar',
                        'verificar',
                        'apagar_remoto'
                    )),
    area_id         TEXT NOT NULL REFERENCES areas(id) ON DELETE RESTRICT,
    destino_id      TEXT NOT NULL REFERENCES nuvem_destinos(id) ON DELETE CASCADE,
    origem          TEXT NOT NULL CHECK (origem IN ('area', 'drive')),
    caminho_rel     TEXT NOT NULL
                    CHECK (length(caminho_rel) <= 1024
                           AND (caminho_rel = ''
                                OR (substr(caminho_rel, 1, 1) != '/'
                                    AND caminho_rel != '..'
                                    AND substr(caminho_rel, 1, 3) != '../'
                                    AND instr(caminho_rel, '/../') = 0
                                    AND instr(caminho_rel, char(92)) = 0))),
    vinculo_id      TEXT REFERENCES nuvem_vinculos(id) ON DELETE SET NULL,
    estado          TEXT NOT NULL
                    CHECK (estado IN ('pendente', 'rodando', 'concluido', 'erro', 'cancelado')),
    bytes_total     INTEGER NOT NULL DEFAULT 0 CHECK (bytes_total >= 0),
    bytes_feitos    INTEGER NOT NULL DEFAULT 0 CHECK (bytes_feitos >= 0),
    arquivos_total  INTEGER NOT NULL DEFAULT 0 CHECK (arquivos_total >= 0),
    arquivos_feitos INTEGER NOT NULL DEFAULT 0 CHECK (arquivos_feitos >= 0),
    rodada_token    TEXT CHECK (rodada_token IS NULL OR length(rodada_token) <= 128),
    heartbeat_em    INTEGER CHECK (heartbeat_em IS NULL OR heartbeat_em > 0),
    motivo_erro     TEXT CHECK (motivo_erro IS NULL OR length(motivo_erro) <= 500),
    pedido_por      TEXT NOT NULL CHECK (length(pedido_por) BETWEEN 1 AND 128),
    criado_em       INTEGER NOT NULL CHECK (criado_em > 0),
    atualizado_em   INTEGER NOT NULL CHECK (atualizado_em > 0)
);
CREATE INDEX IF NOT EXISTS idx_nuvem_trabalhos_area_estado
    ON nuvem_trabalhos(area_id, estado, criado_em);
CREATE INDEX IF NOT EXISTS idx_nuvem_trabalhos_estado_hb
    ON nuvem_trabalhos(estado, heartbeat_em);

CREATE TRIGGER IF NOT EXISTS trg_nuvem_destinos_auditoria_ins
AFTER INSERT ON nuvem_destinos
BEGIN
    INSERT INTO servico_auditoria_outbox (email, via, acao, alvo, detalhe, em)
    VALUES (
        NEW.criado_por,
        'nuvem:destino',
        'nuvem.destino.criado',
        NEW.id,
        json_object(
            'destino', NEW.id,
            'area', NEW.area_id,
            'provedor', NEW.provedor,
            'somente_leitura', NEW.somente_leitura,
            'ativo', NEW.ativo
        ),
        NEW.criado_em
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_nuvem_destinos_auditoria_del
AFTER DELETE ON nuvem_destinos
BEGIN
    INSERT INTO servico_auditoria_outbox (email, via, acao, alvo, detalhe, em)
    VALUES (
        OLD.criado_por,
        'nuvem:destino',
        'nuvem.destino.removido',
        OLD.id,
        json_object(
            'destino', OLD.id,
            'area', OLD.area_id,
            'provedor', OLD.provedor
        ),
        CAST(strftime('%s', 'now') AS INTEGER) * 1000
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_nuvem_vinculos_estado_auditoria
AFTER UPDATE OF estado_local ON nuvem_vinculos
WHEN OLD.estado_local != NEW.estado_local
BEGIN
    INSERT INTO servico_auditoria_outbox (email, via, acao, alvo, detalhe, em)
    VALUES (
        'sistema',
        'nuvem:vinculo',
        'nuvem.vinculo.estado',
        NEW.id,
        json_object(
            'vinculo', NEW.id,
            'origem', NEW.origem,
            'area', NEW.area_id,
            'destino', NEW.destino_id,
            'de', OLD.estado_local,
            'para', NEW.estado_local,
            'tamanho', NEW.tamanho_bytes
        ),
        NEW.atualizado_em
    );
END;
