-- Migração 125 em nucleo.db: provedores externos de proxies (Proxy-Seller API v2)
-- e mapeamento satélite por item sincronizado.
--
-- Classe A (aditiva, 100% tabelas satélite — sem ALTER TABLE em `proxies_conectados`):
-- - `proxies_provedores`: contas de provedor conectadas com referência opaca ao Cofre v2
--   (`chave_cofre_id` em `chaves_cofre`; jamais guarda chave de API em texto plano).
-- - `proxies_provedor_itens`: vínculo 1:1 de cada proxy sincronizado (`proxy_id`) com o
--   identificador externo (`item_externo_id`), pedido, tipo (`isp`/`ipv4`/...) e validade.

CREATE TABLE IF NOT EXISTS proxies_provedores (
    id                      TEXT PRIMARY KEY CHECK (length(id) BETWEEN 3 AND 64),
    provedor                TEXT NOT NULL CHECK (provedor IN ('proxy_seller')),
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    chave_cofre_id          TEXT NOT NULL CHECK (length(chave_cofre_id) BETWEEN 3 AND 128),
    protocolo_padrao        TEXT NOT NULL DEFAULT 'socks5h'
                            CHECK (protocolo_padrao IN ('socks5h', 'socks5', 'http')),
    tipos_json              TEXT NOT NULL DEFAULT '["isp","ipv4"]'
                            CHECK (length(tipos_json) BETWEEN 2 AND 256),
    permitir_agentes_padrao INTEGER NOT NULL DEFAULT 1 CHECK (permitir_agentes_padrao IN (0, 1)),
    desligar_ausentes       INTEGER NOT NULL DEFAULT 1 CHECK (desligar_ausentes IN (0, 1)),
    habilitado              INTEGER NOT NULL DEFAULT 1 CHECK (habilitado IN (0, 1)),
    ultima_sync_em          INTEGER CHECK (ultima_sync_em IS NULL OR ultima_sync_em > 0),
    ultima_sync_ok          INTEGER CHECK (ultima_sync_ok IS NULL OR ultima_sync_ok IN (0, 1)),
    ultima_sync_total       INTEGER NOT NULL DEFAULT 0 CHECK (ultima_sync_total >= 0),
    ultimo_erro             TEXT,
    criado_por              TEXT NOT NULL CHECK (length(criado_por) BETWEEN 1 AND 128),
    criado_em               INTEGER NOT NULL CHECK (criado_em > 0),
    atualizado_em           INTEGER NOT NULL CHECK (atualizado_em > 0)
);

CREATE TABLE IF NOT EXISTS proxies_provedor_itens (
    proxy_id        TEXT PRIMARY KEY CHECK (length(proxy_id) BETWEEN 3 AND 64),
    provedor_id     TEXT NOT NULL CHECK (length(provedor_id) BETWEEN 3 AND 64),
    item_externo_id TEXT NOT NULL CHECK (length(item_externo_id) BETWEEN 1 AND 128),
    tipo_externo    TEXT NOT NULL CHECK (length(tipo_externo) BETWEEN 1 AND 32),
    pedido_externo  TEXT CHECK (pedido_externo IS NULL OR length(pedido_externo) <= 128),
    vence_texto     TEXT CHECK (vence_texto IS NULL OR length(vence_texto) <= 32),
    porta_http      INTEGER CHECK (porta_http IS NULL OR porta_http BETWEEN 1 AND 65535),
    porta_socks     INTEGER CHECK (porta_socks IS NULL OR porta_socks BETWEEN 1 AND 65535),
    atualizado_em   INTEGER NOT NULL CHECK (atualizado_em > 0)
);

CREATE INDEX IF NOT EXISTS idx_proxies_provedores_tipo
    ON proxies_provedores (provedor, habilitado);

CREATE INDEX IF NOT EXISTS idx_proxies_provedor_itens_prov
    ON proxies_provedor_itens (provedor_id, item_externo_id);
