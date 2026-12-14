-- Migração 098 em nucleo.db: plugins feitos pela pessoa ou pelo agente dela (F1 da frente de plugins,
-- ; número dado pela coordenação). Níveis 1 (contribuições declarativas: menu,
-- atalhos, tema) e 2 (vista em iframe isolado que fala com o núcleo só pela ponte, com permissões
-- concedidas por plugin). Domínio puro em `crates/subir/src/c4/plugins.rs`; rotas em
-- `crates/servico/src/c4_plugins.rs`.
--
-- Cinco tabelas:
--   - `plugins_quarentena`: o que a pessoa inspecionou (manifesto e hashes), com prazo curto. O
--     `instalar` consome uma vez (`consumido_em`) e exige o mesmo `resumo_sha256`.
--   - `plugins_instalados`: um plugin por (área, escopo, dono, slug). Nasce desligado. Nesta entrega
--     só existe o escopo `pessoal` (o `area` fica previsto no CHECK para a fatia de compartilhar).
--   - `plugins_concessoes`: o que a pessoa concedeu, por permissão (lista fechada). O gatilho recusa
--     permissão que o manifesto instalado não declara; concessão não muda por UPDATE (revogar é
--     DELETE, conceder de novo é INSERT).
--   - `plugins_rascunhos` (A2): rascunho que o plugin pediu, guardado no servidor por id
--     (como `apps_rascunhos`, CM-22.4). Um pendente por plugin; o texto e o hash não mudam depois de
--     gravados; estado final (`usado`, `dispensado`, `vencido`) não volta.
--   - `plugins_config` (M8): chave geral da instalação. Sem linha = **desligada** (níveis 1
--     e 2 nascem desligados e fecham em falha, N4); quem liga é o administrador, com Nível 3.
--     O `DEFAULT 1` das colunas não liga nada sozinho: a linha só nasce quando o administrador
--     grava os dois valores.
--
-- Com `IF NOT EXISTS`, como na 057..059 (migração que só cria): a guarda de forma do executor confere
-- antes que todo objeto já presente está exatamente na forma desta migração (senão aborta), e o
-- `IF NOT EXISTS` o adota. Banco na forma completa com `user_version` rebaixado roda sem efeito.

CREATE TABLE IF NOT EXISTS plugins_quarentena (
    inspecao_id             TEXT PRIMARY KEY
                            CHECK (length(inspecao_id) = 32 AND inspecao_id NOT GLOB '*[^0-9a-f]*'),
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    area_id                 TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    pasta_rel               TEXT NOT NULL CHECK (length(pasta_rel) BETWEEN 1 AND 512),
    origem                  TEXT NOT NULL CHECK (origem IN ('proprio', 'agente')),
    origem_conversa         TEXT CHECK (origem_conversa IS NULL OR length(origem_conversa) BETWEEN 1 AND 128),
    manifesto_json          TEXT NOT NULL CHECK (json_valid(manifesto_json)),
    manifesto_sha256        TEXT NOT NULL
                            CHECK (length(manifesto_sha256) = 64 AND manifesto_sha256 NOT GLOB '*[^0-9a-f]*'),
    arquivos_sha256_json    TEXT NOT NULL
                            CHECK (json_valid(arquivos_sha256_json) AND json_type(arquivos_sha256_json) = 'object'),
    resumo_sha256           TEXT NOT NULL
                            CHECK (length(resumo_sha256) = 64 AND resumo_sha256 NOT GLOB '*[^0-9a-f]*'),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER,
    CHECK (origem = 'agente' OR origem_conversa IS NULL),
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 1800)
);

CREATE INDEX IF NOT EXISTS idx_plugins_quar_expira ON plugins_quarentena(expira_em);

-- Teto de estágios vivos por pessoa e "apagar o estágio anterior da mesma pasta" (M9).
CREATE INDEX IF NOT EXISTS idx_plugins_quar_pessoa ON plugins_quarentena(pessoa, area_id, pasta_rel);

CREATE TABLE IF NOT EXISTS plugins_instalados (
    uid                     TEXT PRIMARY KEY
                            CHECK (length(uid) = 32 AND uid NOT GLOB '*[^0-9a-f]*'),
    slug                    TEXT NOT NULL
                            CHECK (length(slug) BETWEEN 1 AND 32 AND slug NOT GLOB '*[^a-z0-9-]*'),
    area_id                 TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    escopo                  TEXT NOT NULL DEFAULT 'pessoal' CHECK (escopo IN ('pessoal', 'area')),
    dono_pessoa             TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    origem                  TEXT NOT NULL CHECK (origem IN ('proprio', 'agente')),
    origem_conversa         TEXT CHECK (origem_conversa IS NULL OR length(origem_conversa) BETWEEN 1 AND 128),
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 60),
    versao                  TEXT NOT NULL CHECK (length(versao) BETWEEN 1 AND 32),
    pasta_rel               TEXT NOT NULL CHECK (length(pasta_rel) BETWEEN 1 AND 512),
    manifesto_json          TEXT NOT NULL CHECK (json_valid(manifesto_json)),
    manifesto_sha256        TEXT NOT NULL
                            CHECK (length(manifesto_sha256) = 64 AND manifesto_sha256 NOT GLOB '*[^0-9a-f]*'),
    arquivos_sha256_json    TEXT NOT NULL
                            CHECK (json_valid(arquivos_sha256_json) AND json_type(arquivos_sha256_json) = 'object'),
    resumo_sha256           TEXT NOT NULL
                            CHECK (length(resumo_sha256) = 64 AND resumo_sha256 NOT GLOB '*[^0-9a-f]*'),
    ligado                  INTEGER NOT NULL DEFAULT 0 CHECK (ligado IN (0, 1)),
    instalado_por           TEXT NOT NULL CHECK (length(instalado_por) BETWEEN 1 AND 128),
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    desligado_por           TEXT,
    desligado_em            INTEGER,
    CHECK (origem = 'agente' OR origem_conversa IS NULL)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_plugins_inst_dono_slug
    ON plugins_instalados(area_id, escopo, dono_pessoa, slug);

CREATE INDEX IF NOT EXISTS idx_plugins_inst_dono ON plugins_instalados(dono_pessoa, area_id);

-- Quem é o plugin não muda depois de instalado: versão nova troca manifesto, arquivos e resumo, mas
-- nunca o dono, a área, o escopo ou o slug.
CREATE TRIGGER IF NOT EXISTS trg_plugins_inst_identidade_imutavel
BEFORE UPDATE OF uid, slug, area_id, escopo, dono_pessoa ON plugins_instalados
WHEN NEW.uid IS NOT OLD.uid
  OR NEW.slug IS NOT OLD.slug
  OR NEW.area_id IS NOT OLD.area_id
  OR NEW.escopo IS NOT OLD.escopo
  OR NEW.dono_pessoa IS NOT OLD.dono_pessoa
BEGIN
    SELECT RAISE(ABORT, 'plugin.identidade_imutavel');
END;

CREATE TABLE IF NOT EXISTS plugins_concessoes (
    plugin_uid              TEXT NOT NULL REFERENCES plugins_instalados(uid) ON DELETE CASCADE,
    permissao               TEXT NOT NULL
                            CHECK (permissao IN ('conversas.ler', 'conversa.abrir', 'mensagem.rascunho', 'arquivos.ler')),
    escopo_json             TEXT NOT NULL DEFAULT '{}'
                            CHECK (json_valid(escopo_json) AND json_type(escopo_json) = 'object'),
    concedido_por           TEXT NOT NULL CHECK (length(concedido_por) BETWEEN 1 AND 128),
    concedido_em            INTEGER NOT NULL,
    PRIMARY KEY (plugin_uid, permissao)
);

-- Só se concede o que o manifesto instalado declara (defesa além da conferência da rota). No
-- manifesto (v3) cada permissão é `{"permissao": …, "escopo": …}`; outra forma não
-- declara nada. O `CASE` evita `json_extract` sobre item que não é objeto (daria erro).
CREATE TRIGGER IF NOT EXISTS trg_plugins_conc_declarada
BEFORE INSERT ON plugins_concessoes
WHEN NOT EXISTS (
    SELECT 1
      FROM plugins_instalados p, json_each(p.manifesto_json, '$.permissoes') j
     WHERE p.uid = NEW.plugin_uid
       AND CASE WHEN j.type = 'object' THEN json_extract(j.value, '$.permissao') END
           = NEW.permissao
)
BEGIN
    SELECT RAISE(ABORT, 'plugin.permissao_nao_declarada');
END;

CREATE TRIGGER IF NOT EXISTS trg_plugins_conc_imutavel
BEFORE UPDATE ON plugins_concessoes
BEGIN
    SELECT RAISE(ABORT, 'plugin.concessao_imutavel');
END;

CREATE TABLE IF NOT EXISTS plugins_rascunhos (
    id                      TEXT PRIMARY KEY
                            CHECK (length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    plugin_uid              TEXT NOT NULL REFERENCES plugins_instalados(uid) ON DELETE CASCADE,
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    texto                   TEXT NOT NULL CHECK (length(CAST(texto AS BLOB)) BETWEEN 1 AND 16384),
    texto_sha256            TEXT NOT NULL
                            CHECK (length(texto_sha256) = 64 AND texto_sha256 NOT GLOB '*[^0-9a-f]*'),
    conversa                TEXT CHECK (conversa IS NULL OR length(conversa) BETWEEN 1 AND 128),
    estado                  TEXT NOT NULL DEFAULT 'pendente'
                            CHECK (estado IN ('pendente', 'enviando', 'usado', 'dispensado', 'vencido')),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    resolvido_em            INTEGER,
    enviado_conversa        TEXT CHECK (enviado_conversa IS NULL OR length(enviado_conversa) BETWEEN 1 AND 128),
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 600),
    CHECK ((estado IN ('pendente', 'enviando')) = (resolvido_em IS NULL)),
    CHECK (estado = 'usado' OR enviado_conversa IS NULL)
);

-- Um rascunho em aberto por plugin: o segundo `mensagem.rascunho` é `409 plugin.rascunho_pendente`.
CREATE UNIQUE INDEX IF NOT EXISTS idx_plugins_rasc_um_aberto
    ON plugins_rascunhos(plugin_uid) WHERE estado IN ('pendente', 'enviando');

CREATE INDEX IF NOT EXISTS idx_plugins_rasc_expira ON plugins_rascunhos(expira_em);

-- O texto que a pessoa viu é o que sai: nada do rascunho muda além do estado.
CREATE TRIGGER IF NOT EXISTS trg_plugins_rasc_imutavel
BEFORE UPDATE OF id, plugin_uid, pessoa, texto, texto_sha256, conversa, criado_em, expira_em
ON plugins_rascunhos
WHEN NEW.id IS NOT OLD.id
  OR NEW.plugin_uid IS NOT OLD.plugin_uid
  OR NEW.pessoa IS NOT OLD.pessoa
  OR NEW.texto IS NOT OLD.texto
  OR NEW.texto_sha256 IS NOT OLD.texto_sha256
  OR NEW.conversa IS NOT OLD.conversa
  OR NEW.criado_em IS NOT OLD.criado_em
  OR NEW.expira_em IS NOT OLD.expira_em
BEGIN
    SELECT RAISE(ABORT, 'plugin.rascunho_imutavel');
END;

-- Estado final não volta (um rascunho usado nunca é mandado de novo).
CREATE TRIGGER IF NOT EXISTS trg_plugins_rasc_final
BEFORE UPDATE OF estado ON plugins_rascunhos
WHEN OLD.estado IN ('usado', 'dispensado', 'vencido') AND NEW.estado IS NOT OLD.estado
BEGIN
    SELECT RAISE(ABORT, 'plugin.rascunho_resolvido');
END;

CREATE TABLE IF NOT EXISTS plugins_config (
    id                      INTEGER PRIMARY KEY CHECK (id = 1),
    plugins_ligados         INTEGER NOT NULL DEFAULT 1 CHECK (plugins_ligados IN (0, 1)),
    vistas_ligadas          INTEGER NOT NULL DEFAULT 1 CHECK (vistas_ligadas IN (0, 1)),
    atualizado_por          TEXT CHECK (atualizado_por IS NULL OR length(atualizado_por) BETWEEN 1 AND 128),
    atualizado_em           INTEGER NOT NULL
);
