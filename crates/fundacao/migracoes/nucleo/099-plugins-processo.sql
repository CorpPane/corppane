-- Migração 099 em nucleo.db: plugins de nível 3, com processo próprio no servidor (F4 da frente de
-- plugins,; a coordenação renumera na junção se a ordem mudar). Desenho em
-- `docs/apps-nivel3-desenho.md`; domínio em `crates/subir/src/c4/plugins.rs` (seção `processo`);
-- rotas em `crates/servico/src/c4_plugins.rs`.
--
-- Três tabelas:
--   - `plugins_processo`: uma linha por plugin de nível 3 (o manifesto instalado tem `processo`).
--     `unidade` é o nome da unidade `orq-app@<unidade>` (`pl` + 30 hex do uid). Só existe para
--     plugin de quem administra a instalação, com conta ativa e completa; e só sobe para
--     `ligando`/`ligado` nessas condições e com credencial gravada.
--   - `plugins_processo_fila`: o que o drenador tem de fazer com a unidade fora da transação
--     (`parar`: criar o marcador de parada; `remover`: fica para o administrador com Nível 3).
--     Os gatilhos enchem; nada aqui chama o ajudante.
--   - `plugins_processo_dados`: os dados persistentes do app (chave → valor). A unidade não tem
--     disco próprio; a cota (`processo.recursos.dados_mb`, em bytes em `dados_cota_bytes`) é
--     conferida pelos gatilhos na própria escrita, contra o contador `dados_bytes` que eles mesmos
--     mantêm (M2: sem `sum` nem transação longa por gravação). `INSERT OR REPLACE` não
--     dispara o gatilho de DELETE (sem `recursive_triggers`) e cobraria em dobro; por isso o banco
--     o torna impossível: todo `INSERT` em chave que já existe aborta (REPLACE, IGNORE e
--     UPSERT inclusive), e chave e dono não mudam por `UPDATE`. Quem grava faz `UPDATE` e, se a
--     chave não existe, `INSERT`. A subida do `servico` ainda reconcilia o contador com a soma
--     real uma vez e registra se divergiu.
--
-- Parar na hora: o dono deixar de ser administrador ativo e completo, o plugin ser desligado ou a
-- linha sumir (plugin removido, conta ou área apagada, em cascata) põe a unidade em `parando` e na
-- fila no mesmo commit. A ponte confere tudo de novo a cada chamada.
--
-- Com `IF NOT EXISTS`, como na 057..059 e 097/098 (migração que só cria): a guarda de forma confere
-- antes que objeto já presente está exatamente nesta forma (senão aborta), e o `IF NOT EXISTS` o
-- adota. Banco na forma completa com `user_version` rebaixado reaplica sem efeito.

CREATE TABLE IF NOT EXISTS plugins_processo (
    plugin_uid              TEXT PRIMARY KEY REFERENCES plugins_instalados(uid) ON DELETE CASCADE,
    unidade                 TEXT NOT NULL UNIQUE
                            CHECK (unidade = 'pl' || substr(plugin_uid, 1, 30)),
    estado                  TEXT NOT NULL DEFAULT 'desligado'
                            CHECK (estado IN ('desligado', 'ligando', 'ligado', 'parando', 'falhou')),
    resumo_sha256           TEXT NOT NULL
                            CHECK (length(resumo_sha256) = 64 AND resumo_sha256 NOT GLOB '*[^0-9a-f]*'),
    credencial_sha256       TEXT
                            CHECK (credencial_sha256 IS NULL
                                   OR (length(credencial_sha256) = 64
                                       AND credencial_sha256 NOT GLOB '*[^0-9a-f]*')),
    publicado               INTEGER NOT NULL DEFAULT 0 CHECK (publicado IN (0, 1)),
    motivo                  TEXT CHECK (motivo IS NULL OR motivo IN (
                                'desligado', 'dono_sem_admin', 'flag_desligada', 'falha_ajudante',
                                'versao_nova', 'ligando_vencido')),
    dados_bytes             INTEGER NOT NULL DEFAULT 0 CHECK (dados_bytes >= 0),
    dados_cota_bytes        INTEGER NOT NULL DEFAULT 0 CHECK (dados_cota_bytes >= 0),
    ligado_por              TEXT CHECK (ligado_por IS NULL OR length(ligado_por) BETWEEN 1 AND 128),
    ligado_em               INTEGER,
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    CHECK (estado NOT IN ('ligando', 'ligado') OR credencial_sha256 IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS plugins_processo_fila (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    unidade                 TEXT NOT NULL
                            CHECK (length(unidade) = 32 AND substr(unidade, 1, 2) = 'pl'
                                   AND substr(unidade, 3) NOT GLOB '*[^0-9a-f]*'),
    pedido                  TEXT NOT NULL CHECK (pedido IN ('parar', 'remover')),
    motivo                  TEXT NOT NULL CHECK (motivo IN (
                                'desligado', 'dono_sem_admin', 'flag_desligada', 'falha_ajudante',
                                'versao_nova', 'removido', 'ligando_vencido')),
    criado_em               INTEGER NOT NULL,
    feito_em                INTEGER
);

CREATE INDEX IF NOT EXISTS idx_plugins_proc_fila_pendente ON plugins_processo_fila(feito_em, id);

CREATE TABLE IF NOT EXISTS plugins_processo_dados (
    plugin_uid              TEXT NOT NULL REFERENCES plugins_processo(plugin_uid) ON DELETE CASCADE,
    chave                   TEXT NOT NULL
                            CHECK (length(chave) BETWEEN 1 AND 200
                                   AND chave NOT GLOB '*[^A-Za-z0-9._:/-]*'),
    valor                   BLOB NOT NULL CHECK (length(valor) <= 262144),
    atualizado_em           INTEGER NOT NULL,
    PRIMARY KEY (plugin_uid, chave)
) WITHOUT ROWID;

-- Só plugin de nível 3 de quem administra a instalação (conta ativa e completa) tem processo.
CREATE TRIGGER IF NOT EXISTS trg_plugins_proc_so_admin_ins
BEFORE INSERT ON plugins_processo
WHEN NOT EXISTS (
    SELECT 1
      FROM plugins_instalados p
      JOIN auth_contas a ON a.pessoa = p.dono_pessoa
     WHERE p.uid = NEW.plugin_uid
       AND json_type(p.manifesto_json, '$.processo') = 'object'
       AND a.papel = 'administrador' AND a.estado = 'ativa' AND a.escopo_acesso = 'completo'
)
BEGIN
    SELECT RAISE(ABORT, 'plugin.n3_so_admin');
END;

-- Subir (ligando/ligado) pede de novo dono administrador e o plugin ligado.
CREATE TRIGGER IF NOT EXISTS trg_plugins_proc_so_admin_upd
BEFORE UPDATE OF estado ON plugins_processo
WHEN NEW.estado IN ('ligando', 'ligado')
 AND NOT EXISTS (
    SELECT 1
      FROM plugins_instalados p
      JOIN auth_contas a ON a.pessoa = p.dono_pessoa
     WHERE p.uid = NEW.plugin_uid
       AND p.ligado = 1
       AND a.papel = 'administrador' AND a.estado = 'ativa' AND a.escopo_acesso = 'completo'
)
BEGIN
    SELECT RAISE(ABORT, 'plugin.n3_so_admin');
END;

CREATE TRIGGER IF NOT EXISTS trg_plugins_proc_identidade_imutavel
BEFORE UPDATE OF plugin_uid, unidade ON plugins_processo
WHEN NEW.plugin_uid IS NOT OLD.plugin_uid OR NEW.unidade IS NOT OLD.unidade
BEGIN
    SELECT RAISE(ABORT, 'plugin.identidade_imutavel');
END;

-- Entrou em `parando`: a unidade vai para a fila (um lugar só enfileira a parada).
CREATE TRIGGER IF NOT EXISTS trg_plugins_proc_parando
AFTER UPDATE OF estado ON plugins_processo
WHEN NEW.estado = 'parando' AND OLD.estado IS NOT 'parando'
BEGIN
    INSERT INTO plugins_processo_fila (unidade, pedido, motivo, criado_em)
    VALUES (NEW.unidade, 'parar', coalesce(NEW.motivo, 'desligado'),
            CAST(strftime('%s', 'now') AS INTEGER));
END;

-- Plugin desligado (pela rota, por versão nova ou pelo gatilho de conta): processo para.
CREATE TRIGGER IF NOT EXISTS trg_plugins_proc_desligado
AFTER UPDATE OF ligado ON plugins_instalados
WHEN NEW.ligado = 0 AND OLD.ligado = 1
BEGIN
    UPDATE plugins_processo
       SET estado = 'parando', motivo = 'desligado',
           atualizado_em = CAST(strftime('%s', 'now') AS INTEGER)
     WHERE plugin_uid = NEW.uid AND estado IN ('ligando', 'ligado');
END;

-- Dono deixou de ser administrador ativo e completo: todo processo dele para e o plugin desliga.
CREATE TRIGGER IF NOT EXISTS trg_plugins_proc_dono_sem_admin
AFTER UPDATE OF papel, estado, escopo_acesso ON auth_contas
WHEN NOT (NEW.papel = 'administrador' AND NEW.estado = 'ativa' AND NEW.escopo_acesso = 'completo')
BEGIN
    UPDATE plugins_processo
       SET estado = 'parando', motivo = 'dono_sem_admin',
           atualizado_em = CAST(strftime('%s', 'now') AS INTEGER)
     WHERE estado IN ('ligando', 'ligado')
       AND plugin_uid IN (SELECT uid FROM plugins_instalados WHERE dono_pessoa = NEW.pessoa);
    UPDATE plugins_instalados
       SET ligado = 0, desligado_por = 'nucleo:dono_sem_admin',
           desligado_em = CAST(strftime('%s', 'now') AS INTEGER),
           atualizado_em = CAST(strftime('%s', 'now') AS INTEGER)
     WHERE dono_pessoa = NEW.pessoa AND ligado = 1
       AND uid IN (SELECT plugin_uid FROM plugins_processo);
END;

-- Linha some (plugin removido, conta ou área apagada em cascata): para já e a remoção da unidade
-- fica na fila. Unidade que nunca subiu não deixa nada no sistema.
CREATE TRIGGER IF NOT EXISTS trg_plugins_proc_apagado
BEFORE DELETE ON plugins_processo
WHEN OLD.publicado = 1
BEGIN
    INSERT INTO plugins_processo_fila (unidade, pedido, motivo, criado_em)
    VALUES (OLD.unidade, 'parar', 'removido', CAST(strftime('%s', 'now') AS INTEGER));
    INSERT INTO plugins_processo_fila (unidade, pedido, motivo, criado_em)
    VALUES (OLD.unidade, 'remover', 'removido', CAST(strftime('%s', 'now') AS INTEGER));
END;

-- Só `INSERT` de chave nova: `INSERT OR REPLACE` apagaria a linha velha sem passar
-- pelo gatilho de DELETE e o contador cobraria em dobro.
CREATE TRIGGER IF NOT EXISTS trg_plugins_dados_sem_substituir
BEFORE INSERT ON plugins_processo_dados
WHEN EXISTS (
    SELECT 1 FROM plugins_processo_dados d
     WHERE d.plugin_uid = NEW.plugin_uid AND d.chave = NEW.chave
)
BEGIN
    SELECT RAISE(ABORT, 'plugin.dados_chave_existe');
END;

-- Dono e chave da linha não mudam (`UPDATE OR REPLACE` trocando a chave apagaria outra linha
-- sem gatilho).
CREATE TRIGGER IF NOT EXISTS trg_plugins_dados_chave_imutavel
BEFORE UPDATE OF plugin_uid, chave ON plugins_processo_dados
WHEN NEW.plugin_uid IS NOT OLD.plugin_uid OR NEW.chave IS NOT OLD.chave
BEGIN
    SELECT RAISE(ABORT, 'plugin.identidade_imutavel');
END;

-- Contador e cota dos dados (M2). Gravar soma (e confere a cota no mesmo comando: o
-- `RAISE` desfaz a escrita); trocar o valor soma a diferença (só confere se cresceu, para que um
-- valor menor sempre caiba mesmo com a cota reduzida); apagar desconta.
CREATE TRIGGER IF NOT EXISTS trg_plugins_dados_uso_ins
AFTER INSERT ON plugins_processo_dados
BEGIN
    UPDATE plugins_processo SET dados_bytes = dados_bytes + length(NEW.valor)
     WHERE plugin_uid = NEW.plugin_uid;
    SELECT RAISE(ABORT, 'plugin.dados_cheio')
      FROM plugins_processo
     WHERE plugin_uid = NEW.plugin_uid AND dados_bytes > dados_cota_bytes;
END;

CREATE TRIGGER IF NOT EXISTS trg_plugins_dados_uso_upd
AFTER UPDATE ON plugins_processo_dados
BEGIN
    UPDATE plugins_processo SET dados_bytes = dados_bytes - length(OLD.valor)
     WHERE plugin_uid = OLD.plugin_uid;
    UPDATE plugins_processo SET dados_bytes = dados_bytes + length(NEW.valor)
     WHERE plugin_uid = NEW.plugin_uid;
    SELECT RAISE(ABORT, 'plugin.dados_cheio')
      FROM plugins_processo
     WHERE plugin_uid = NEW.plugin_uid AND dados_bytes > dados_cota_bytes
       AND (NEW.plugin_uid IS NOT OLD.plugin_uid OR length(NEW.valor) > length(OLD.valor));
END;

CREATE TRIGGER IF NOT EXISTS trg_plugins_dados_uso_del
AFTER DELETE ON plugins_processo_dados
BEGIN
    UPDATE plugins_processo SET dados_bytes = dados_bytes - length(OLD.valor)
     WHERE plugin_uid = OLD.plugin_uid;
END;
