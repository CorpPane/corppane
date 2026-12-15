-- Migração 107 em nucleo.db: satélites da sincronização do Orquestrador antigo para o CorpPane
-- (`servico operar legado sincronizar`, fatias 2 e 3). Só leitura para o resto do
-- núcleo: quem grava aqui é só a sincronização.
--
-- `legado_envios`: a fila de conferência `envios` do antigo, que o `migrar-legado` descartou
-- (substituída pela entrega idempotente do motor). Fica como histórico, com o id do antigo (ou
-- deslocado pelo `legado_mapa`) e `conversa_id` já no número novo. Nenhum motor lê esta tabela.
--
-- `legado_anexos`: um arquivo trazido da pasta do antigo (anexos, ponte-arquivos, drive, wiki,
-- prints do Chrome) ou uma transcrição de conversa (Claude, Antigravity, DeepSeek, Grok), com o
-- caminho relativo à pasta de dados do núcleo. `sha256` é a base da fusão de três vias do arquivo
-- (o conteúdo combinado na última rodada); `origem_tamanho` e `origem_mtime_ms` evitam reler o
-- arquivo do antigo quando ele não mudou.
--
-- Só cria objetos: `IF NOT EXISTS` em tudo (a guarda de forma adota banco rebaixado).

CREATE TABLE IF NOT EXISTS legado_envios (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL,
    conversa_id INTEGER NOT NULL,
    tipo TEXT NOT NULL,
    ref INTEGER NOT NULL,
    marca TEXT NOT NULL,
    agente TEXT NOT NULL,
    sessao TEXT NOT NULL,
    cwd TEXT NOT NULL DEFAULT '',
    texto TEXT NOT NULL,
    mandado_em INTEGER NOT NULL,
    estado TEXT NOT NULL DEFAULT 'a_conferir',
    tentativas INTEGER NOT NULL DEFAULT 1,
    conferido_em INTEGER,
    motivo TEXT NOT NULL DEFAULT '',
    criado_em INTEGER NOT NULL,
    como_pessoa INTEGER NOT NULL DEFAULT 0,
    na_fila_em INTEGER
);

CREATE INDEX IF NOT EXISTS legado_envios_conversa ON legado_envios (conversa_id, mandado_em);

CREATE TABLE IF NOT EXISTS legado_anexos (
    caminho TEXT PRIMARY KEY CHECK (caminho <> '' AND substr(caminho, 1, 1) <> '/'),
    tipo TEXT NOT NULL CHECK (tipo IN ('anexos', 'ponte-arquivos', 'drive', 'wiki', 'chrome', 'transcricao')),
    origem TEXT NOT NULL CHECK (origem <> ''),
    conversa_id INTEGER,
    sessao TEXT NOT NULL DEFAULT '',
    tamanho INTEGER NOT NULL CHECK (tamanho >= 0),
    origem_tamanho INTEGER NOT NULL CHECK (origem_tamanho >= 0),
    origem_mtime_ms INTEGER NOT NULL,
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    como TEXT NOT NULL CHECK (como IN ('importada', 'adotada')),
    criado_em INTEGER NOT NULL,
    atualizado_em INTEGER NOT NULL
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS legado_anexos_conversa ON legado_anexos (conversa_id) WHERE conversa_id IS NOT NULL;
