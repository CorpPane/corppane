-- Migração 108 em nucleo.db: histórico semanal de cotas e deduplicação de avisos no sino
-- para o Consumo integrado no CorpPane (Leo).
--
-- `agentes_cotas_semanas`: guarda o pico percentual semanal por `(conta_id, provedor, grupo_cota,
-- semana_fim)` e os totais de tokens/custo da semana (preenchidos na medição ou na importação do
-- antigo `consumo.db`).
--
-- `agentes_cotas_avisos`: garante que cada aviso de cota no sino (80% semanal, 95% semanal e sobra
-- >= 30% a 24 h da renovação) dispare no máximo uma vez por janela/semana da conta.
--
-- Só cria objetos: `IF NOT EXISTS` em tudo (a guarda de forma adota banco rebaixado).

CREATE TABLE IF NOT EXISTS agentes_cotas_semanas (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    conta_id             TEXT NOT NULL,
    provedor             TEXT NOT NULL,
    grupo_cota           TEXT NOT NULL DEFAULT 'padrao',
    semana_fim           INTEGER NOT NULL,
    pico_uso_pct         REAL NOT NULL DEFAULT 0.0,
    tokens_entrada       INTEGER NOT NULL DEFAULT 0,
    tokens_saida         INTEGER NOT NULL DEFAULT 0,
    tokens_cache_lida    INTEGER NOT NULL DEFAULT 0,
    tokens_cache_escrita INTEGER NOT NULL DEFAULT 0,
    custo_micros         INTEGER NOT NULL DEFAULT 0,
    atualizado_em        INTEGER NOT NULL,
    UNIQUE (conta_id, provedor, grupo_cota, semana_fim)
);

CREATE INDEX IF NOT EXISTS idx_agentes_cotas_semanas_conta
    ON agentes_cotas_semanas (conta_id, semana_fim DESC);

CREATE TABLE IF NOT EXISTS agentes_cotas_avisos (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    conta_id   TEXT NOT NULL,
    provedor   TEXT NOT NULL,
    grupo_cota TEXT NOT NULL,
    janela     TEXT NOT NULL CHECK (janela IN ('semanal', 'sobra_24h')),
    marca      INTEGER NOT NULL CHECK (marca IN (0, 80, 95)),
    volta_em   INTEGER NOT NULL,
    enviado_em INTEGER NOT NULL,
    UNIQUE (conta_id, provedor, grupo_cota, janela, marca, volta_em)
);

-- Fatia 2: consumo diário quebrado por origem (`chat`, `rotina`, `script`, `subchat`),
-- preservando `agentes_consumo_diario` (v050) intacto.
CREATE TABLE IF NOT EXISTS agentes_consumo_origem_diario (
    dia                  TEXT NOT NULL CHECK (dia GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    pessoa               TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    origem               TEXT NOT NULL CHECK (origem IN ('chat', 'rotina', 'script', 'subchat')),
    provedor             TEXT NOT NULL DEFAULT '' CHECK (length(provedor) <= 32),
    modelo               TEXT NOT NULL DEFAULT '' CHECK (length(modelo) <= 96),
    turnos               INTEGER NOT NULL DEFAULT 0 CHECK (turnos >= 0),
    sessoes              INTEGER NOT NULL DEFAULT 0 CHECK (sessoes >= 0),
    tokens_entrada       INTEGER NOT NULL DEFAULT 0 CHECK (tokens_entrada >= 0),
    tokens_saida         INTEGER NOT NULL DEFAULT 0 CHECK (tokens_saida >= 0),
    tokens_cache_lida    INTEGER NOT NULL DEFAULT 0 CHECK (tokens_cache_lida >= 0),
    tokens_cache_gravada INTEGER NOT NULL DEFAULT 0 CHECK (tokens_cache_gravada >= 0),
    custo_micros         INTEGER NOT NULL DEFAULT 0 CHECK (custo_micros >= 0),
    atualizado_em        INTEGER NOT NULL,
    PRIMARY KEY (dia, pessoa, origem, provedor, modelo)
);

CREATE INDEX IF NOT EXISTS idx_ag_consumo_origem_pessoa_dia
    ON agentes_consumo_origem_diario (pessoa, dia);

-- Fatia 3: histórico de 7 dias de telemetria dos nós (CPU %, RAM %, disco %, rede RX/TX)
-- lido pelo próprio nó a partir de /proc e statvfs e enviado no `no.estado`.
CREATE TABLE IF NOT EXISTS nos_metricas (
    no_id       TEXT NOT NULL,
    em          INTEGER NOT NULL,
    cpu_pct     REAL,
    ram_pct     REAL,
    disco_pct   REAL,
    rede_rx_bps INTEGER,
    rede_tx_bps INTEGER,
    PRIMARY KEY (no_id, em)
);

CREATE INDEX IF NOT EXISTS idx_nos_metricas_em
    ON nos_metricas (em);

-- Fatia 4: controle idempotente da importação do antigo `consumo.db` e histórico
-- numérico por conversa (só números, zero texto/título/pasta).
CREATE TABLE IF NOT EXISTS consumo_importado_diario (
    dia                  TEXT NOT NULL CHECK (dia GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    pessoa               TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    provedor             TEXT NOT NULL,
    conta_id             TEXT NOT NULL DEFAULT '',
    modelo               TEXT NOT NULL DEFAULT '',
    origem               TEXT NOT NULL CHECK (origem IN ('chat', 'rotina', 'script', 'subchat')),
    moeda                TEXT NOT NULL DEFAULT '',
    turnos               INTEGER NOT NULL DEFAULT 0 CHECK (turnos >= 0),
    sessoes              INTEGER NOT NULL DEFAULT 0 CHECK (sessoes >= 0),
    tokens_entrada       INTEGER NOT NULL DEFAULT 0 CHECK (tokens_entrada >= 0),
    tokens_saida         INTEGER NOT NULL DEFAULT 0 CHECK (tokens_saida >= 0),
    tokens_cache_lida    INTEGER NOT NULL DEFAULT 0 CHECK (tokens_cache_lida >= 0),
    tokens_cache_gravada INTEGER NOT NULL DEFAULT 0 CHECK (tokens_cache_gravada >= 0),
    custo_micros         INTEGER NOT NULL DEFAULT 0 CHECK (custo_micros >= 0),
    atualizado_em        INTEGER NOT NULL,
    PRIMARY KEY (dia, pessoa, provedor, conta_id, modelo, origem, moeda)
);

CREATE TABLE IF NOT EXISTS consumo_historico_conversas (
    pessoa               TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    provedor             TEXT NOT NULL,
    sessao_legada        TEXT NOT NULL,
    conta_id             TEXT NOT NULL DEFAULT '',
    modelo               TEXT NOT NULL DEFAULT '',
    origem               TEXT NOT NULL DEFAULT 'chat' CHECK (origem IN ('chat', 'rotina', 'script', 'subchat')),
    primeiro_em          INTEGER NOT NULL,
    ultimo_em            INTEGER NOT NULL,
    chamadas             INTEGER NOT NULL DEFAULT 0 CHECK (chamadas >= 0),
    tokens_entrada       INTEGER NOT NULL DEFAULT 0 CHECK (tokens_entrada >= 0),
    tokens_saida         INTEGER NOT NULL DEFAULT 0 CHECK (tokens_saida >= 0),
    tokens_cache_lida    INTEGER NOT NULL DEFAULT 0 CHECK (tokens_cache_lida >= 0),
    tokens_cache_escrita INTEGER NOT NULL DEFAULT 0 CHECK (tokens_cache_escrita >= 0),
    custo_micros         INTEGER NOT NULL DEFAULT 0 CHECK (custo_micros >= 0),
    atualizado_em        INTEGER NOT NULL,
    PRIMARY KEY (pessoa, provedor, sessao_legada)
);

CREATE INDEX IF NOT EXISTS idx_consumo_hist_conv_pessoa_custo
    ON consumo_historico_conversas (pessoa, custo_micros DESC, ultimo_em DESC);
