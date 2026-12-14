-- Migração 100 em nucleo.db: revisão de plugin pelo agente do núcleo (N2, contrato v3
-- seção 1.13; número da coordenação, antes 066). Domínio puro em
-- `crates/subir/src/c4/plugins_revisao.rs`; rotas em `crates/servico/src/c4_plugins.rs`.
--
-- Três tabelas:
--   - `plugins_revisor`: a conta de agente que o administrador marcou como revisora (uma linha ou
--     nenhuma; sem linha = sem revisor, e toda revisão nasce `sem_agente`).
--   - `plugins_revisoes`: um parecer por pedido de revisão, ligado ao `resumo_sha256` do estágio e à
--     política do pedido. Estado final (`aprovado`, `recusado`, `sem_agente`, `falhou`) não muda:
--     pedir de novo é linha nova. Reaproveitar parecer é linha nova com `reaproveitada_de`.
--   - `plugins_revisao_instalada`: o parecer que valeu na instalação de cada plugin (some com ele).
--     `ligar` confere que ele é da versão instalada e da política em vigor.
--   - R3: `plugins_revisao_config` (`so_local`, falha fechada), `plugins_revisao_liberacoes`
--     (administrador libera quem passou do teto de recusas, contra re-sorteio) e
--     `plugins_rascunhos_envio` (desde quando um rascunho está em `enviando`, para voltar a
--     `pendente` se o processo caiu no meio).
--   - R4: `plugins_revisoes.leituras` (1 ou 2: a segunda leitura independente, A2, fixada
--     no pedido) e `plugins_revisao_config.dupla` (o administrador liga a segunda leitura).
--
-- Só cria (`IF NOT EXISTS`), como a 098: a guarda de forma confere objeto já presente.

CREATE TABLE IF NOT EXISTS plugins_revisor (
    id                      INTEGER PRIMARY KEY CHECK (id = 1),
    agente                  TEXT NOT NULL
                            CHECK (length(agente) BETWEEN 1 AND 32 AND agente NOT GLOB '*[^a-z0-9_-]*'),
    conta                   TEXT NOT NULL
                            CHECK (length(conta) BETWEEN 1 AND 128 AND conta NOT GLOB '*[^A-Za-z0-9_.@-]*'),
    atualizado_por          TEXT NOT NULL CHECK (length(atualizado_por) BETWEEN 1 AND 128),
    atualizado_em           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS plugins_revisoes (
    id                      TEXT PRIMARY KEY
                            CHECK (length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    area_id                 TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    -- O estágio pode ter sido limpo: sem chave estrangeira.
    inspecao_id             TEXT NOT NULL
                            CHECK (length(inspecao_id) = 32 AND inspecao_id NOT GLOB '*[^0-9a-f]*'),
    resumo_sha256           TEXT NOT NULL
                            CHECK (length(resumo_sha256) = 64 AND resumo_sha256 NOT GLOB '*[^0-9a-f]*'),
    -- `id` do manifesto: conta as recusas por pessoa, área e plugin (re-sorteio).
    slug                    TEXT NOT NULL
                            CHECK (length(slug) BETWEEN 1 AND 32 AND slug NOT GLOB '*[^a-z0-9-]*'),
    politica                TEXT NOT NULL CHECK (length(politica) BETWEEN 1 AND 64),
    estado                  TEXT NOT NULL
                            CHECK (estado IN ('na_fila', 'em_andamento', 'aprovado', 'recusado',
                                              'sem_agente', 'falhou')),
    motivo                  TEXT
                            CHECK (motivo IS NULL OR motivo IN ('prazo', 'teto_custo', 'saida_invalida',
                                                                'canario', 'fila', 'cancelada')),
    revisor_agente          TEXT CHECK (revisor_agente IS NULL OR length(revisor_agente) BETWEEN 1 AND 32),
    revisor_conta           TEXT CHECK (revisor_conta IS NULL OR length(revisor_conta) BETWEEN 1 AND 128),
    -- Para onde o pacote foi (auditoria e tela).
    provedor                TEXT CHECK (provedor IS NULL OR length(provedor) BETWEEN 1 AND 64),
    modelo                  TEXT CHECK (modelo IS NULL OR length(modelo) BETWEEN 1 AND 128),
    local                   INTEGER CHECK (local IS NULL OR local IN (0, 1)),
    bytes_enviados          INTEGER NOT NULL DEFAULT 0 CHECK (bytes_enviados >= 0),
    parecer_json            TEXT CHECK (parecer_json IS NULL OR json_valid(parecer_json)),
    reaproveitada_de        TEXT
                            CHECK (reaproveitada_de IS NULL OR (length(reaproveitada_de) = 32
                                   AND reaproveitada_de NOT GLOB '*[^0-9a-f]*')),
    tokens_entrada          INTEGER NOT NULL DEFAULT 0 CHECK (tokens_entrada >= 0),
    tokens_saida            INTEGER NOT NULL DEFAULT 0 CHECK (tokens_saida >= 0),
    -- R4 A2: leituras independentes que o parecer exige (fixado no pedido; `aprovado` só se todas).
    leituras                INTEGER NOT NULL DEFAULT 1 CHECK (leituras IN (1, 2)),
    criada_em               INTEGER NOT NULL,
    iniciada_em             INTEGER,
    prazo_em                INTEGER NOT NULL,
    concluida_em            INTEGER,
    CHECK ((estado = 'falhou') = (motivo IS NOT NULL)),
    CHECK ((estado IN ('aprovado', 'recusado')) = (parecer_json IS NOT NULL)),
    CHECK ((estado IN ('na_fila', 'em_andamento')) = (concluida_em IS NULL)),
    CHECK (estado <> 'em_andamento' OR iniciada_em IS NOT NULL),
    CHECK (reaproveitada_de IS NULL OR estado IN ('aprovado', 'recusado'))
);

-- Parecer que vale (instalar, reaproveitar) e a revisão de cada estágio.
CREATE INDEX IF NOT EXISTS idx_plugins_rev_resumo
    ON plugins_revisoes(pessoa, area_id, resumo_sha256, politica, estado);
CREATE INDEX IF NOT EXISTS idx_plugins_rev_inspecao ON plugins_revisoes(inspecao_id, criada_em);
-- Fila, prazos e teto por dia.
CREATE INDEX IF NOT EXISTS idx_plugins_rev_estado ON plugins_revisoes(estado, criada_em);
-- Recusas por pessoa, área e plugin (re-sorteio).
CREATE INDEX IF NOT EXISTS idx_plugins_rev_slug ON plugins_revisoes(pessoa, area_id, slug, concluida_em);

-- Identidade do parecer não muda.
CREATE TRIGGER IF NOT EXISTS trg_plugins_rev_identidade_imutavel
BEFORE UPDATE OF id, pessoa, area_id, inspecao_id, resumo_sha256, slug, politica,
                 reaproveitada_de, leituras, criada_em ON plugins_revisoes
BEGIN
    SELECT RAISE(ABORT, 'plugin.revisao_identidade_imutavel');
END;

-- Estado final não muda (nem o parecer, nem o custo): pedir de novo é linha nova.
CREATE TRIGGER IF NOT EXISTS trg_plugins_rev_final
BEFORE UPDATE ON plugins_revisoes
WHEN OLD.estado IN ('aprovado', 'recusado', 'sem_agente', 'falhou')
BEGIN
    SELECT RAISE(ABORT, 'plugin.revisao_concluida');
END;

-- Andamento só anda para a frente: na_fila -> em_andamento -> final; na_fila -> final.
CREATE TRIGGER IF NOT EXISTS trg_plugins_rev_sem_volta
BEFORE UPDATE OF estado ON plugins_revisoes
WHEN OLD.estado = 'em_andamento' AND NEW.estado = 'na_fila'
BEGIN
    SELECT RAISE(ABORT, 'plugin.revisao_sem_volta');
END;

CREATE TABLE IF NOT EXISTS plugins_revisao_instalada (
    uid                     TEXT PRIMARY KEY REFERENCES plugins_instalados(uid) ON DELETE CASCADE,
    revisao_id              TEXT NOT NULL REFERENCES plugins_revisoes(id),
    resumo_sha256           TEXT NOT NULL
                            CHECK (length(resumo_sha256) = 64 AND resumo_sha256 NOT GLOB '*[^0-9a-f]*'),
    politica                TEXT NOT NULL CHECK (length(politica) BETWEEN 1 AND 64),
    instalada_em            INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_plugins_rev_inst_revisao ON plugins_revisao_instalada(revisao_id);

-- Só parecer aprovado do mesmo resumo e da mesma pessoa e área do plugin vale na instalação.
CREATE TRIGGER IF NOT EXISTS trg_plugins_rev_inst_aprovada
BEFORE INSERT ON plugins_revisao_instalada
WHEN NOT EXISTS (
    SELECT 1 FROM plugins_revisoes r JOIN plugins_instalados p ON p.uid = NEW.uid
     WHERE r.id = NEW.revisao_id AND r.estado = 'aprovado'
       AND r.resumo_sha256 = NEW.resumo_sha256 AND r.politica = NEW.politica
       AND r.pessoa = p.dono_pessoa AND r.area_id = p.area_id
)
BEGIN
    SELECT RAISE(ABORT, 'plugin.revisao_nao_aprovada');
END;

CREATE TRIGGER IF NOT EXISTS trg_plugins_rev_inst_aprovada_upd
BEFORE UPDATE ON plugins_revisao_instalada
WHEN NOT EXISTS (
    SELECT 1 FROM plugins_revisoes r JOIN plugins_instalados p ON p.uid = NEW.uid
     WHERE r.id = NEW.revisao_id AND r.estado = 'aprovado'
       AND r.resumo_sha256 = NEW.resumo_sha256 AND r.politica = NEW.politica
       AND r.pessoa = p.dono_pessoa AND r.area_id = p.area_id
)
BEGIN
    SELECT RAISE(ABORT, 'plugin.revisao_nao_aprovada');
END;

-- R3: só contas de modelo local revisam (`so_local = 1`). Sem linha = qualquer conta e
-- uma leitura. R4 A2: `dupla = 1` exige duas leituras independentes para `aprovado`.
CREATE TABLE IF NOT EXISTS plugins_revisao_config (
    id                      INTEGER PRIMARY KEY CHECK (id = 1),
    so_local                INTEGER NOT NULL CHECK (so_local IN (0, 1)),
    dupla                   INTEGER NOT NULL DEFAULT 0 CHECK (dupla IN (0, 1)),
    atualizado_por          TEXT NOT NULL CHECK (length(atualizado_por) BETWEEN 1 AND 128),
    atualizado_em           INTEGER NOT NULL
);

-- R3: o administrador libera pessoa, área e plugin depois de recusas demais; as recusas
-- anteriores à liberação deixam de contar (R4 M2: a liberação mais recente da pessoa na área
-- também zera a contagem da área, por qualquer plugin).
CREATE TABLE IF NOT EXISTS plugins_revisao_liberacoes (
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    area_id                 TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    slug                    TEXT NOT NULL
                            CHECK (length(slug) BETWEEN 1 AND 32 AND slug NOT GLOB '*[^a-z0-9-]*'),
    liberado_por            TEXT NOT NULL CHECK (length(liberado_por) BETWEEN 1 AND 128),
    liberado_em             INTEGER NOT NULL,
    PRIMARY KEY (pessoa, area_id, slug)
);

-- R3: desde quando o rascunho está em `enviando`. Sai com o rascunho.
CREATE TABLE IF NOT EXISTS plugins_rascunhos_envio (
    rascunho_id             TEXT PRIMARY KEY REFERENCES plugins_rascunhos(id) ON DELETE CASCADE,
    desde                   INTEGER NOT NULL
);
