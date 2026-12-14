-- Migração 101 em nucleo.db: borda do servidor (docs/rede-e-borda.md §5 e fatia R5). Era a 079 do
-- desenho; produção já passou dela (o executor só aplica versão > user_version), então o número é o
-- da coordenação (logo depois da 100; as reservas vêm na 102).
--
-- `borda_config`: uma linha (id = 1) com o tipo de borda escolhido e, para os tipos da Cloudflare,
-- o alvo (conta, zona, host, nome do túnel, origem, aplicação do Access). Nada aqui é segredo: o
-- token da API mora no cofre (migração 076) e nunca nesta tabela. `versao` é a etag da tela.
--
-- `borda_mudancas`: o que foi feito fora do servidor (na Cloudflare) por um plano aplicado, passo a
-- passo, e como desfazer cada passo (só `DELETE` num caminho da API, como o cliente aceita). A
-- linha não se apaga; só `estado` e `desfeita_em` mudam, e uma mudança desfeita não volta.
--
-- Só cria objetos, então tudo é `IF NOT EXISTS` (como a 059): um banco já na forma desta migração
-- com `user_version` rebaixado reaplica sem erro e sem mudar nada (a guarda de forma adota).

CREATE TABLE IF NOT EXISTS borda_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    tipo TEXT NOT NULL DEFAULT 'nenhuma'
        CHECK (tipo IN ('cloudflare_tunel', 'cloudflare_proxy', 'proxy_proprio', 'tailscale', 'nenhuma')),
    host TEXT CHECK (host IS NULL OR (length(host) BETWEEN 3 AND 253 AND host NOT GLOB '*[^a-z0-9.-]*')),
    conta TEXT CHECK (conta IS NULL OR (length(conta) = 32 AND conta NOT GLOB '*[^0-9a-f]*')),
    zona TEXT CHECK (zona IS NULL OR (length(zona) = 32 AND zona NOT GLOB '*[^0-9a-f]*')),
    nome_tunel TEXT CHECK (nome_tunel IS NULL OR (length(nome_tunel) BETWEEN 1 AND 64 AND nome_tunel NOT GLOB '*[^a-z0-9-]*')),
    origem TEXT CHECK (origem IS NULL OR length(origem) BETWEEN 6 AND 120),
    app_access TEXT CHECK (app_access IS NULL OR length(app_access) BETWEEN 1 AND 100),
    versao INTEGER NOT NULL DEFAULT 0 CHECK (versao >= 0),
    atualizado_em INTEGER NOT NULL DEFAULT 0 CHECK (atualizado_em >= 0),
    atualizado_por TEXT CHECK (atualizado_por IS NULL OR length(atualizado_por) BETWEEN 1 AND 128)
);

INSERT OR IGNORE INTO borda_config (id) VALUES (1);

CREATE TRIGGER IF NOT EXISTS trg_borda_config_sem_apagar
BEFORE DELETE ON borda_config
BEGIN
    SELECT RAISE(ABORT, 'borda.config_fixa');
END;

CREATE TABLE IF NOT EXISTS borda_mudancas (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    plano_id TEXT NOT NULL CHECK (length(plano_id) BETWEEN 8 AND 64),
    ordem INTEGER NOT NULL CHECK (ordem BETWEEN 0 AND 63),
    provedor TEXT NOT NULL CHECK (provedor IN ('cloudflare')),
    descricao TEXT NOT NULL CHECK (length(descricao) BETWEEN 1 AND 500),
    criado_ref TEXT CHECK (criado_ref IS NULL OR length(criado_ref) BETWEEN 1 AND 200),
    desfazer_metodo TEXT CHECK (desfazer_metodo IS NULL OR desfazer_metodo = 'DELETE'),
    desfazer_caminho TEXT CHECK (desfazer_caminho IS NULL OR (
        length(desfazer_caminho) BETWEEN 2 AND 300
        AND substr(desfazer_caminho, 1, 1) = '/'
        AND desfazer_caminho NOT GLOB '*[^A-Za-z0-9/_-]*'
    )),
    estado TEXT NOT NULL DEFAULT 'aplicada'
        CHECK (estado IN ('aplicada', 'desfeita', 'falha_desfazer')),
    quem TEXT NOT NULL CHECK (length(quem) BETWEEN 1 AND 128),
    criado_em INTEGER NOT NULL CHECK (criado_em >= 0),
    desfeita_em INTEGER CHECK (desfeita_em IS NULL OR desfeita_em >= criado_em),
    CHECK ((desfazer_metodo IS NULL) = (desfazer_caminho IS NULL)),
    CHECK ((estado = 'desfeita') = (desfeita_em IS NOT NULL)),
    UNIQUE (plano_id, ordem)
);

CREATE INDEX IF NOT EXISTS idx_borda_mudancas_criado ON borda_mudancas (criado_em DESC, id);

CREATE TRIGGER IF NOT EXISTS trg_borda_mudancas_sem_apagar
BEFORE DELETE ON borda_mudancas
BEGIN
    SELECT RAISE(ABORT, 'borda.mudanca_imutavel');
END;

CREATE TRIGGER IF NOT EXISTS trg_borda_mudancas_imutavel
BEFORE UPDATE OF id, plano_id, ordem, provedor, descricao, criado_ref, desfazer_metodo,
    desfazer_caminho, quem, criado_em ON borda_mudancas
BEGIN
    SELECT RAISE(ABORT, 'borda.mudanca_imutavel');
END;

-- `aplicada` → `desfeita` ou `falha_desfazer`; `falha_desfazer` → `desfeita` (nova tentativa).
-- Desfeita não volta, e nada volta a `aplicada`.
CREATE TRIGGER IF NOT EXISTS trg_borda_mudancas_estado
BEFORE UPDATE OF estado ON borda_mudancas
WHEN OLD.estado = 'desfeita' OR NEW.estado = 'aplicada'
BEGIN
    SELECT RAISE(ABORT, 'borda.mudanca_estado');
END;
