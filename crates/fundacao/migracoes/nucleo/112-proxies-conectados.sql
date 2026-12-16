-- Migração 112 em nucleo.db: catálogo de proxies conectados (SOCKS5H/SOCKS5/HTTP/HTTPS),
-- sondas de saúde/latência/IP de saída e histórico resumido de usos pelos agentes.
--
-- Só cria objetos novos (`IF NOT EXISTS`): compatível com a guarda de forma do executor.

CREATE TABLE IF NOT EXISTS proxies_conectados (
    id                 TEXT PRIMARY KEY CHECK (length(id) BETWEEN 3 AND 64),
    slug               TEXT NOT NULL UNIQUE CHECK (length(slug) BETWEEN 2 AND 48),
    nome               TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    protocolo          TEXT NOT NULL CHECK (protocolo IN ('socks5h', 'socks5', 'http', 'https')),
    host               TEXT NOT NULL CHECK (length(host) BETWEEN 1 AND 253),
    porta              INTEGER NOT NULL CHECK (porta BETWEEN 1 AND 65535),
    usuario            TEXT CHECK (usuario IS NULL OR length(usuario) <= 128),
    senha_cifrada      TEXT CHECK (senha_cifrada IS NULL OR length(senha_cifrada) <= 4096),
    origem             TEXT NOT NULL DEFAULT 'manual'
                       CHECK (origem IN ('manual', 'vps', 'warp', 'no_pc', 'provedor')),
    regiao             TEXT CHECK (regiao IS NULL OR length(regiao) <= 80),
    pais               TEXT CHECK (pais IS NULL OR length(pais) = 2),
    notas              TEXT CHECK (notas IS NULL OR length(notas) <= 400),
    habilitado         INTEGER NOT NULL DEFAULT 1 CHECK (habilitado IN (0, 1)),
    permitir_agentes   INTEGER NOT NULL DEFAULT 1 CHECK (permitir_agentes IN (0, 1)),
    padrao             INTEGER NOT NULL DEFAULT 0 CHECK (padrao IN (0, 1)),
    estado             TEXT NOT NULL DEFAULT 'nao_conferido'
                       CHECK (estado IN ('conectado', 'degradado', 'indisponivel', 'desligado', 'nao_conferido')),
    ultimo_ip_saida    TEXT,
    ultima_latencia_ms INTEGER CHECK (ultima_latencia_ms IS NULL OR ultima_latencia_ms >= 0),
    ultimo_erro        TEXT,
    falhas_seguidas    INTEGER NOT NULL DEFAULT 0 CHECK (falhas_seguidas >= 0),
    total_usos         INTEGER NOT NULL DEFAULT 0 CHECK (total_usos >= 0),
    total_falhas       INTEGER NOT NULL DEFAULT 0 CHECK (total_falhas >= 0),
    ultima_sonda_em    INTEGER CHECK (ultima_sonda_em IS NULL OR ultima_sonda_em > 0),
    ultimo_uso_em      INTEGER CHECK (ultimo_uso_em IS NULL OR ultimo_uso_em > 0),
    criado_por         TEXT NOT NULL CHECK (length(criado_por) BETWEEN 1 AND 128),
    criado_em          INTEGER NOT NULL CHECK (criado_em > 0),
    atualizado_em      INTEGER NOT NULL CHECK (atualizado_em > 0)
);

CREATE TABLE IF NOT EXISTS proxies_usos_hist (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    proxy_id           TEXT NOT NULL CHECK (length(proxy_id) BETWEEN 3 AND 64),
    proxy_slug         TEXT NOT NULL CHECK (length(proxy_slug) BETWEEN 2 AND 48),
    acao               TEXT NOT NULL CHECK (acao IN ('sonda', 'requisicao', 'tunel')),
    ator               TEXT NOT NULL CHECK (length(ator) BETWEEN 1 AND 128),
    conversa_id        INTEGER,
    destino_host       TEXT,
    status_http        INTEGER,
    latencia_ms        INTEGER CHECK (latencia_ms IS NULL OR latencia_ms >= 0),
    ok                 INTEGER NOT NULL CHECK (ok IN (0, 1)),
    erro               TEXT,
    em                 INTEGER NOT NULL CHECK (em > 0)
);

CREATE INDEX IF NOT EXISTS idx_proxies_conectados_estado
    ON proxies_conectados (habilitado, estado, padrao DESC);

CREATE INDEX IF NOT EXISTS idx_proxies_usos_hist_proxy
    ON proxies_usos_hist (proxy_id, em DESC);

CREATE INDEX IF NOT EXISTS idx_proxies_usos_hist_em
    ON proxies_usos_hist (em DESC);
