//! Migrações SQLite embutidas do `CADERNO-13` v1.1 (`055` em `nucleo.db` e `008` em `eventos.db`),
//! incorporando a trava `R2-3` em `trg_srv_s24_estado_terminal` (impede `aprovado -> pendente|negado|expirado`).

use nucleo_fundacao::recusa::Recusa;
use sqlx::{Row, SqlitePool};

/// Pré-requisito mínimo de `chaves_cofre` (Caderno 5 / `050`) para execução autônoma em `S1-DOM`
/// sobre a `main` v49 antes do pouso conjunto de `050..054`.
pub const SQL_PREREQ_CHAVES_COFRE: &str = r#"
CREATE TABLE IF NOT EXISTS chaves_cofre (
    id          TEXT PRIMARY KEY,
    nome        TEXT NOT NULL UNIQUE,
    escopo      TEXT NOT NULL DEFAULT 'restrito',
    tipo_valor  TEXT NOT NULL DEFAULT 'secreto_local'
);
"#;

/// Migração reservada `055-servidores-remotos-ssh.sql` (`nucleo.db`, `CADERNO-13` v1.1 + `R2-3`).
pub const SQL_MIGRACAO_055: &str = r#"
-- Migração reservada [a confirmar no pouso]: CADERNO-13 v1.1 + R2-3 (Servidores Remotos SSH)
-- Executar sempre com:
--   PRAGMA foreign_keys = ON;
--   PRAGMA recursive_triggers = ON;

-- 1. Cadastro de servidores SSH remotos (teto 256 por instalação via contador O(1))
CREATE TABLE IF NOT EXISTS servidores_ssh (
    id                              TEXT PRIMARY KEY
                                    CHECK (id LIKE 'srv_%' AND length(id) BETWEEN 8 AND 64),
    slug                            TEXT NOT NULL UNIQUE
                                    CHECK (
                                        length(slug) BETWEEN 2 AND 63
                                        AND slug NOT GLOB '*[^a-z0-9-]*'
                                        AND substr(slug, 1, 1) != '-'
                                        AND substr(slug, length(slug), 1) != '-'
                                    ),
    nome                            TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    descricao                       TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 300),
    ambiente                        TEXT NOT NULL
                                    CHECK (ambiente IN ('producao', 'homologacao', 'desenvolvimento', 'banco', 'outro')),
    estado_conexao                  TEXT NOT NULL DEFAULT 'aguardando_host_key'
                                    CHECK (estado_conexao IN (
                                        'online', 'degradado', 'offline',
                                        'aguardando_host_key', 'chave_alterada', 'pausado'
                                    )),
    transporte                      TEXT NOT NULL
                                    CHECK (transporte IN ('direto', 'cloudflared_access', 'proxy_jump', 'no_ponte')),
    host                            TEXT NOT NULL
                                    CHECK (
                                        length(host) BETWEEN 1 AND 253
                                        AND substr(host, 1, 1) != '-'
                                        AND instr(host, ' ') = 0
                                        AND instr(host, char(9)) = 0
                                        AND instr(host, char(10)) = 0
                                        AND instr(host, char(13)) = 0
                                        AND host NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
                                    ),
    porta                           INTEGER NOT NULL DEFAULT 22 CHECK (porta BETWEEN 1 AND 65535),
    usuario_remoto                  TEXT NOT NULL
                                    CHECK (
                                        length(usuario_remoto) BETWEEN 1 AND 64
                                        AND substr(usuario_remoto, 1, 1) != '-'
                                        AND instr(usuario_remoto, ' ') = 0
                                        AND instr(usuario_remoto, char(9)) = 0
                                        AND instr(usuario_remoto, char(10)) = 0
                                        AND instr(usuario_remoto, char(13)) = 0
                                        AND usuario_remoto NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
                                    ),
    usuario_restrito_ro             INTEGER NOT NULL DEFAULT 0 CHECK (usuario_restrito_ro IN (0, 1)),
    bastion_id                      TEXT REFERENCES servidores_ssh(id) ON DELETE RESTRICT,
    no_ponte_id                     TEXT REFERENCES servico_nos(no_id) ON DELETE RESTRICT,
    hostname_access                 TEXT
                                    CHECK (
                                        hostname_access IS NULL
                                        OR (
                                            length(hostname_access) BETWEEN 3 AND 253
                                            AND substr(hostname_access, 1, 1) != '-'
                                            AND instr(hostname_access, ' ') = 0
                                            AND instr(hostname_access, char(9)) = 0
                                            AND instr(hostname_access, char(10)) = 0
                                            AND instr(hostname_access, char(13)) = 0
                                            AND hostname_access NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
                                        )
                                    ),
    permitir_destino_privado        INTEGER NOT NULL DEFAULT 0 CHECK (permitir_destino_privado IN (0, 1)),
    permitir_loopback               INTEGER NOT NULL DEFAULT 0 CHECK (permitir_loopback IN (0, 1)),
    origem_chave                    TEXT NOT NULL
                                    CHECK (origem_chave IN ('gerada_cofre', 'cofre_existente', 'importada_cofre')),
    chave_cofre_id                  TEXT NOT NULL REFERENCES chaves_cofre(id) ON DELETE RESTRICT,
    chave_publica_openssh           TEXT NOT NULL CHECK (length(chave_publica_openssh) BETWEEN 20 AND 4096),
    host_key_algoritmo              TEXT
                                    CHECK (host_key_algoritmo IS NULL OR host_key_algoritmo IN (
                                        'ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384',
                                        'rsa-sha2-256', 'rsa-sha2-512'
                                    )),
    host_key_sha256                 TEXT
                                    CHECK (host_key_sha256 IS NULL OR (
                                        host_key_sha256 LIKE 'SHA256:%'
                                        AND length(host_key_sha256) = 50
                                    )),
    host_key_publica_openssh        TEXT,
    host_key_confirmada_por         TEXT REFERENCES auth_contas(pessoa) ON DELETE SET NULL,
    host_key_confirmada_em          INTEGER,
    host_key_divergente_algoritmo   TEXT
                                    CHECK (host_key_divergente_algoritmo IS NULL OR host_key_divergente_algoritmo IN (
                                        'ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384',
                                        'rsa-sha2-256', 'rsa-sha2-512'
                                    )),
    host_key_divergente_sha256      TEXT
                                    CHECK (host_key_divergente_sha256 IS NULL OR (
                                        host_key_divergente_sha256 LIKE 'SHA256:%'
                                        AND length(host_key_divergente_sha256) = 50
                                    )),
    host_key_divergente_em          INTEGER,
    pasta_padrao                    TEXT NOT NULL DEFAULT '/'
                                    CHECK (
                                        substr(pasta_padrao, 1, 1) = '/'
                                        AND instr(pasta_padrao, '..') = 0
                                        AND instr(pasta_padrao, char(10)) = 0
                                        AND instr(pasta_padrao, char(13)) = 0
                                        AND pasta_padrao NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
                                    ),
    pastas_permitidas_json          TEXT NOT NULL DEFAULT '[]',
    tuneis_destinos_permitidos_json TEXT NOT NULL DEFAULT '[]',
    tags_json                       TEXT NOT NULL DEFAULT '[]',
    visibilidade_pessoas            TEXT NOT NULL DEFAULT 'somente_admin'
                                    CHECK (visibilidade_pessoas IN ('somente_admin', 'autorizados')),
    pausado                         INTEGER NOT NULL DEFAULT 0 CHECK (pausado IN (0, 1)),
    intervalo_sonda_s               INTEGER NOT NULL DEFAULT 0
                                    CHECK (intervalo_sonda_s = 0 OR intervalo_sonda_s >= 120),
    terminais_ativos_qtd            INTEGER NOT NULL DEFAULT 0 CHECK (terminais_ativos_qtd >= 0),
    tarefas_ativas_qtd              INTEGER NOT NULL DEFAULT 0 CHECK (tarefas_ativas_qtd >= 0),
    tuneis_ativos_qtd               INTEGER NOT NULL DEFAULT 0 CHECK (tuneis_ativos_qtd >= 0),
    ultimo_rtt_ms                   INTEGER CHECK (ultimo_rtt_ms IS NULL OR ultimo_rtt_ms >= 0),
    ultima_sonda_em                 INTEGER,
    ultima_telemetria_json          TEXT,
    ultimo_erro_sanitizado          TEXT,
    criado_por                      TEXT NOT NULL CHECK (length(criado_por) BETWEEN 1 AND 128),
    criado_em                       INTEGER NOT NULL,
    atualizado_em                   INTEGER NOT NULL,
    etag                            TEXT NOT NULL CHECK (length(etag) >= 8),

    CHECK ((transporte = 'proxy_jump') = (bastion_id IS NOT NULL)),
    CHECK ((transporte = 'no_ponte')   = (no_ponte_id IS NOT NULL)),
    CHECK (transporte = 'cloudflared_access' OR hostname_access IS NULL),
    CHECK (bastion_id IS NULL OR bastion_id != id),
    CHECK (permitir_loopback = 0 OR permitir_destino_privado = 1),

    CHECK ((host_key_sha256 IS NULL) = (host_key_algoritmo IS NULL)),
    CHECK ((host_key_sha256 IS NULL) = (host_key_confirmada_em IS NULL)),
    CHECK ((host_key_divergente_sha256 IS NULL) = (host_key_divergente_algoritmo IS NULL)),
    CHECK ((host_key_divergente_sha256 IS NULL) = (host_key_divergente_em IS NULL)),
    CHECK ((pausado = 1) = (estado_conexao = 'pausado')),
    CHECK (estado_conexao != 'chave_alterada' OR host_key_divergente_sha256 IS NOT NULL),
    CHECK (host_key_divergente_sha256 IS NULL OR estado_conexao IN ('chave_alterada', 'pausado')),
    CHECK (
        estado_conexao NOT IN ('online', 'degradado', 'offline')
        OR (host_key_sha256 IS NOT NULL AND host_key_divergente_sha256 IS NULL AND pausado = 0)
    ),
    CHECK (
        estado_conexao != 'aguardando_host_key'
        OR (host_key_sha256 IS NULL AND host_key_divergente_sha256 IS NULL AND pausado = 0)
    )
);

CREATE INDEX IF NOT EXISTS idx_servidores_ssh_estado   ON servidores_ssh(estado_conexao);
CREATE INDEX IF NOT EXISTS idx_servidores_ssh_ambiente ON servidores_ssh(ambiente);
CREATE INDEX IF NOT EXISTS idx_servidores_ssh_chave    ON servidores_ssh(chave_cofre_id);
CREATE INDEX IF NOT EXISTS idx_servidores_ssh_bastion  ON servidores_ssh(bastion_id) WHERE bastion_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_servidores_ssh_no_ponte ON servidores_ssh(no_ponte_id) WHERE no_ponte_id IS NOT NULL;

-- 2. Contadores O(1)
CREATE TABLE IF NOT EXISTS servidores_ssh_contadores (
    id                      INTEGER PRIMARY KEY CHECK (id = 1),
    total                   INTEGER NOT NULL DEFAULT 0 CHECK (total >= 0),
    online                  INTEGER NOT NULL DEFAULT 0 CHECK (online >= 0),
    degradados              INTEGER NOT NULL DEFAULT 0 CHECK (degradados >= 0),
    offline                 INTEGER NOT NULL DEFAULT 0 CHECK (offline >= 0),
    aguardando_host_key     INTEGER NOT NULL DEFAULT 0 CHECK (aguardando_host_key >= 0),
    chave_alterada          INTEGER NOT NULL DEFAULT 0 CHECK (chave_alterada >= 0),
    pausados                INTEGER NOT NULL DEFAULT 0 CHECK (pausados >= 0),
    terminais_ativos        INTEGER NOT NULL DEFAULT 0 CHECK (terminais_ativos >= 0),
    tarefas_ativas          INTEGER NOT NULL DEFAULT 0 CHECK (tarefas_ativas >= 0),
    tuneis_ativos           INTEGER NOT NULL DEFAULT 0 CHECK (tuneis_ativos >= 0)
);

INSERT INTO servidores_ssh_contadores (id) VALUES (1) ON CONFLICT(id) DO NOTHING;

CREATE TRIGGER IF NOT EXISTS trg_servidores_ssh_limite_ins
BEFORE INSERT ON servidores_ssh
WHEN (SELECT total FROM servidores_ssh_contadores WHERE id = 1) >= 256
BEGIN
    SELECT RAISE(ABORT, 'servidor.limite_instalacao');
END;

CREATE TRIGGER IF NOT EXISTS trg_servidores_ssh_salto_ins
BEFORE INSERT ON servidores_ssh
WHEN NEW.bastion_id IS NOT NULL
 AND (
     EXISTS (
         SELECT 1 FROM servidores_ssh b
          WHERE b.id = NEW.bastion_id
            AND b.bastion_id = NEW.id
     )
     OR EXISTS (
         SELECT 1
           FROM servidores_ssh b
           JOIN servidores_ssh c ON c.id = b.bastion_id
          WHERE b.id = NEW.bastion_id
            AND c.bastion_id IS NOT NULL
     )
 )
BEGIN
    SELECT RAISE(ABORT, 'servidor.salto_invalido');
END;

CREATE TRIGGER IF NOT EXISTS trg_servidores_ssh_salto_upd
BEFORE UPDATE OF bastion_id ON servidores_ssh
WHEN NEW.bastion_id IS NOT NULL
 AND (
     EXISTS (
         SELECT 1 FROM servidores_ssh b
          WHERE b.id = NEW.bastion_id
            AND b.bastion_id = NEW.id
     )
     OR EXISTS (
         SELECT 1
           FROM servidores_ssh b
           JOIN servidores_ssh c ON c.id = b.bastion_id
          WHERE b.id = NEW.bastion_id
            AND c.bastion_id = NEW.id
     )
     OR EXISTS (
         SELECT 1
           FROM servidores_ssh b
           JOIN servidores_ssh c ON c.id = b.bastion_id
          WHERE b.id = NEW.bastion_id
            AND c.bastion_id IS NOT NULL
     )
     OR (
         EXISTS (SELECT 1 FROM servidores_ssh x WHERE x.bastion_id = NEW.id)
         AND EXISTS (
             SELECT 1 FROM servidores_ssh b
              WHERE b.id = NEW.bastion_id
                AND b.bastion_id IS NOT NULL
         )
     )
     OR EXISTS (
         SELECT 1
           FROM servidores_ssh x
           JOIN servidores_ssh y ON y.bastion_id = x.id
          WHERE x.bastion_id = NEW.id
     )
 )
BEGIN
    SELECT RAISE(ABORT, 'servidor.salto_invalido');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_cont_ins
AFTER INSERT ON servidores_ssh
BEGIN
    UPDATE servidores_ssh_contadores
       SET total               = total + 1,
           online              = online              + CASE WHEN NEW.estado_conexao = 'online'              THEN 1 ELSE 0 END,
           degradados          = degradados          + CASE WHEN NEW.estado_conexao = 'degradado'           THEN 1 ELSE 0 END,
           offline             = offline             + CASE WHEN NEW.estado_conexao = 'offline'             THEN 1 ELSE 0 END,
           aguardando_host_key = aguardando_host_key + CASE WHEN NEW.estado_conexao = 'aguardando_host_key' THEN 1 ELSE 0 END,
           chave_alterada      = chave_alterada      + CASE WHEN NEW.estado_conexao = 'chave_alterada'      THEN 1 ELSE 0 END,
           pausados            = pausados            + CASE WHEN NEW.estado_conexao = 'pausado'             THEN 1 ELSE 0 END
     WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_cont_upd_estado
AFTER UPDATE OF estado_conexao ON servidores_ssh
WHEN OLD.estado_conexao != NEW.estado_conexao
BEGIN
    UPDATE servidores_ssh_contadores
       SET online              = MAX(0, online              - CASE WHEN OLD.estado_conexao = 'online'              THEN 1 ELSE 0 END + CASE WHEN NEW.estado_conexao = 'online'              THEN 1 ELSE 0 END),
           degradados          = MAX(0, degradados          - CASE WHEN OLD.estado_conexao = 'degradado'           THEN 1 ELSE 0 END + CASE WHEN NEW.estado_conexao = 'degradado'           THEN 1 ELSE 0 END),
           offline             = MAX(0, offline             - CASE WHEN OLD.estado_conexao = 'offline'             THEN 1 ELSE 0 END + CASE WHEN NEW.estado_conexao = 'offline'             THEN 1 ELSE 0 END),
           aguardando_host_key = MAX(0, aguardando_host_key - CASE WHEN OLD.estado_conexao = 'aguardando_host_key' THEN 1 ELSE 0 END + CASE WHEN NEW.estado_conexao = 'aguardando_host_key' THEN 1 ELSE 0 END),
           chave_alterada      = MAX(0, chave_alterada      - CASE WHEN OLD.estado_conexao = 'chave_alterada'      THEN 1 ELSE 0 END + CASE WHEN NEW.estado_conexao = 'chave_alterada'      THEN 1 ELSE 0 END),
           pausados            = MAX(0, pausados            - CASE WHEN OLD.estado_conexao = 'pausado'             THEN 1 ELSE 0 END + CASE WHEN NEW.estado_conexao = 'pausado'             THEN 1 ELSE 0 END)
     WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_cont_del
AFTER DELETE ON servidores_ssh
BEGIN
    UPDATE servidores_ssh_contadores
       SET total               = MAX(0, total               - 1),
           online              = MAX(0, online              - CASE WHEN OLD.estado_conexao = 'online'              THEN 1 ELSE 0 END),
           degradados          = MAX(0, degradados          - CASE WHEN OLD.estado_conexao = 'degradado'           THEN 1 ELSE 0 END),
           offline             = MAX(0, offline             - CASE WHEN OLD.estado_conexao = 'offline'             THEN 1 ELSE 0 END),
           aguardando_host_key = MAX(0, aguardando_host_key - CASE WHEN OLD.estado_conexao = 'aguardando_host_key' THEN 1 ELSE 0 END),
           chave_alterada      = MAX(0, chave_alterada      - CASE WHEN OLD.estado_conexao = 'chave_alterada'      THEN 1 ELSE 0 END),
           pausados            = MAX(0, pausados            - CASE WHEN OLD.estado_conexao = 'pausado'             THEN 1 ELSE 0 END)
     WHERE id = 1;
END;

-- 3. Matriz de permissões por funcionário
CREATE TABLE IF NOT EXISTS servidores_ssh_permissoes (
    servidor_id                 TEXT NOT NULL REFERENCES servidores_ssh(id) ON DELETE CASCADE,
    funcionario_id              INTEGER NOT NULL REFERENCES funcionarios(id) ON DELETE CASCADE,
    nivel_permissao             TEXT NOT NULL
                                CHECK (nivel_permissao IN ('nenhum', 'somente_leitura', 'operar_com_aprovacao', 'operar')),
    pastas_permitidas_json      TEXT NOT NULL DEFAULT '[]',
    comandos_negados_extra_json TEXT NOT NULL DEFAULT '[]',
    atualizado_por              TEXT NOT NULL CHECK (length(atualizado_por) BETWEEN 1 AND 128),
    atualizado_em               INTEGER NOT NULL,
    PRIMARY KEY (servidor_id, funcionario_id)
);
CREATE INDEX IF NOT EXISTS idx_srv_perm_func ON servidores_ssh_permissoes(funcionario_id, nivel_permissao);

-- 4. Matriz de permissões por pessoa (bloqueia contas so_apps)
CREATE TABLE IF NOT EXISTS servidores_ssh_pessoas (
    servidor_id     TEXT NOT NULL REFERENCES servidores_ssh(id) ON DELETE CASCADE,
    pessoa          TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    nivel_permissao TEXT NOT NULL
                    CHECK (nivel_permissao IN ('nenhum', 'somente_leitura', 'operar_com_aprovacao', 'operar')),
    atualizado_por  TEXT NOT NULL CHECK (length(atualizado_por) BETWEEN 1 AND 128),
    atualizado_em   INTEGER NOT NULL,
    PRIMARY KEY (servidor_id, pessoa)
);
CREATE INDEX IF NOT EXISTS idx_srv_pessoas_pessoa ON servidores_ssh_pessoas(pessoa, nivel_permissao);

CREATE TRIGGER IF NOT EXISTS trg_srv_pessoas_bloqueia_so_apps_ins
BEFORE INSERT ON servidores_ssh_pessoas
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas c
     WHERE c.pessoa = NEW.pessoa
       AND c.escopo_acesso = 'completo'
)
BEGIN
    SELECT RAISE(ABORT, 'servidor.pessoa_so_apps_proibida');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_pessoas_bloqueia_so_apps_upd
BEFORE UPDATE OF pessoa ON servidores_ssh_pessoas
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas c
     WHERE c.pessoa = NEW.pessoa
       AND c.escopo_acesso = 'completo'
)
BEGIN
    SELECT RAISE(ABORT, 'servidor.pessoa_so_apps_proibida');
END;

-- 5. Terminais SSH interativos
CREATE TABLE IF NOT EXISTS servidores_ssh_terminais (
    terminal_id         TEXT PRIMARY KEY CHECK (terminal_id LIKE 'trm_%' AND length(terminal_id) BETWEEN 8 AND 64),
    servidor_id         TEXT NOT NULL REFERENCES servidores_ssh(id) ON DELETE CASCADE,
    dono_pessoa         TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    cols                INTEGER NOT NULL CHECK (cols BETWEEN 20 AND 500),
    rows                INTEGER NOT NULL CHECK (rows BETWEEN 5 AND 200),
    pasta_inicial       TEXT NOT NULL DEFAULT ''
                        CHECK (
                            pasta_inicial = ''
                            OR (
                                substr(pasta_inicial, 1, 1) = '/'
                                AND instr(pasta_inicial, '..') = 0
                                AND instr(pasta_inicial, char(10)) = 0
                                AND instr(pasta_inicial, char(13)) = 0
                                AND pasta_inicial NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
                            )
                        ),
    estado              TEXT NOT NULL CHECK (estado IN ('ativo', 'encerrado')),
    codigo_saida        INTEGER,
    motivo_encerramento TEXT,
    criado_em           INTEGER NOT NULL,
    ultima_atividade_em INTEGER NOT NULL,
    encerrado_em        INTEGER,
    CHECK (
        (estado = 'ativo' AND encerrado_em IS NULL)
        OR (estado = 'encerrado' AND encerrado_em IS NOT NULL)
    )
);
CREATE INDEX IF NOT EXISTS idx_srv_term_srv_estado  ON servidores_ssh_terminais(servidor_id, estado);
CREATE INDEX IF NOT EXISTS idx_srv_term_dono_estado ON servidores_ssh_terminais(dono_pessoa, estado);

CREATE TRIGGER IF NOT EXISTS trg_srv_term_servidor_ativo_ins
BEFORE INSERT ON servidores_ssh_terminais
WHEN NEW.estado = 'ativo'
 AND EXISTS (
     SELECT 1 FROM servidores_ssh s
      WHERE s.id = NEW.servidor_id
        AND s.estado_conexao IN ('aguardando_host_key', 'chave_alterada', 'pausado')
 )
BEGIN
    SELECT RAISE(ABORT, 'servidor.indisponivel_para_operacao');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_term_limite_ins
BEFORE INSERT ON servidores_ssh_terminais
WHEN NEW.estado = 'ativo'
 AND (
     (SELECT terminais_ativos FROM servidores_ssh_contadores WHERE id = 1) >= 32
     OR (SELECT COUNT(*) FROM servidores_ssh_terminais WHERE dono_pessoa = NEW.dono_pessoa AND estado = 'ativo') >= 8
     OR (SELECT COUNT(*) FROM servidores_ssh_terminais WHERE dono_pessoa = NEW.dono_pessoa AND servidor_id = NEW.servidor_id AND estado = 'ativo') >= 4
 )
BEGIN
    SELECT RAISE(ABORT, 'servidor.limite_terminais');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_term_terminal_imutavel
BEFORE UPDATE OF estado ON servidores_ssh_terminais
WHEN OLD.estado = 'encerrado' AND NEW.estado != 'encerrado'
BEGIN
    SELECT RAISE(ABORT, 'servidor.terminal_ja_encerrado');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_term_cont_ins
AFTER INSERT ON servidores_ssh_terminais
WHEN NEW.estado = 'ativo'
BEGIN
    UPDATE servidores_ssh SET terminais_ativos_qtd = terminais_ativos_qtd + 1 WHERE id = NEW.servidor_id;
    UPDATE servidores_ssh_contadores SET terminais_ativos = terminais_ativos + 1 WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_term_cont_upd
AFTER UPDATE OF estado ON servidores_ssh_terminais
WHEN OLD.estado = 'ativo' AND NEW.estado = 'encerrado'
BEGIN
    UPDATE servidores_ssh SET terminais_ativos_qtd = MAX(0, terminais_ativos_qtd - 1) WHERE id = OLD.servidor_id;
    UPDATE servidores_ssh_contadores SET terminais_ativos = MAX(0, terminais_ativos - 1) WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_term_cont_del
AFTER DELETE ON servidores_ssh_terminais
WHEN OLD.estado = 'ativo'
BEGIN
    UPDATE servidores_ssh SET terminais_ativos_qtd = MAX(0, terminais_ativos_qtd - 1) WHERE id = OLD.servidor_id;
    UPDATE servidores_ssh_contadores SET terminais_ativos = MAX(0, terminais_ativos - 1) WHERE id = 1;
END;

-- 6. Tarefas remotas persistentes desanexadas
CREATE TABLE IF NOT EXISTS servidores_ssh_tarefas (
    tarefa_id           TEXT PRIMARY KEY CHECK (tarefa_id LIKE 'stf_%' AND length(tarefa_id) BETWEEN 8 AND 64),
    servidor_id         TEXT NOT NULL REFERENCES servidores_ssh(id) ON DELETE CASCADE,
    dono_pessoa         TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    funcionario_id      INTEGER REFERENCES funcionarios(id) ON DELETE SET NULL,
    conversa_id         INTEGER,
    sessao_id           TEXT NOT NULL DEFAULT '',
    comando             TEXT NOT NULL CHECK (length(comando) BETWEEN 1 AND 512),
    comando_sha256      TEXT NOT NULL CHECK (length(comando_sha256) = 64),
    remote_dir          TEXT NOT NULL CHECK (
                            substr(remote_dir, 1, 1) = '/'
                            AND instr(remote_dir, '..') = 0
                            AND remote_dir NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
                        ),
    remote_pgid         INTEGER CHECK (remote_pgid IS NULL OR remote_pgid > 0),
    remote_starttime    TEXT NOT NULL DEFAULT '',
    estado              TEXT NOT NULL
                        CHECK (estado IN ('rodando', 'concluida', 'erro', 'parada', 'desconhecida')),
    codigo_saida        INTEGER,
    exigiu_aprovacao    INTEGER NOT NULL DEFAULT 0 CHECK (exigiu_aprovacao IN (0, 1)),
    iniciado_em         INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    encerrado_em        INTEGER,
    CHECK (
        (estado IN ('rodando', 'desconhecida') AND encerrado_em IS NULL)
        OR (estado IN ('concluida', 'erro', 'parada') AND encerrado_em IS NOT NULL)
    )
);
CREATE INDEX IF NOT EXISTS idx_srv_tar_srv_estado ON servidores_ssh_tarefas(servidor_id, estado, iniciado_em);
CREATE INDEX IF NOT EXISTS idx_srv_tar_dono       ON servidores_ssh_tarefas(dono_pessoa, estado);
CREATE INDEX IF NOT EXISTS idx_srv_tar_sessao     ON servidores_ssh_tarefas(sessao_id) WHERE sessao_id != '';

CREATE TRIGGER IF NOT EXISTS trg_srv_tar_servidor_ativo_ins
BEFORE INSERT ON servidores_ssh_tarefas
WHEN NEW.estado = 'rodando'
 AND EXISTS (
     SELECT 1 FROM servidores_ssh s
      WHERE s.id = NEW.servidor_id
        AND s.estado_conexao IN ('aguardando_host_key', 'chave_alterada', 'pausado')
 )
BEGIN
    SELECT RAISE(ABORT, 'servidor.indisponivel_para_operacao');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_tar_bloqueia_segredo_ins
BEFORE INSERT ON servidores_ssh_tarefas
WHEN instr(upper(NEW.comando), 'PRIVATE KEY-----') > 0
  OR instr(NEW.comando, 'orq_at_') > 0
  OR instr(NEW.comando, 'orq_rt_') > 0
  OR instr(NEW.comando, '__Host-motor_web') > 0
BEGIN
    SELECT RAISE(ABORT, 'servidor.segredo_bloqueado');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_tar_comando_imutavel
BEFORE UPDATE OF comando, comando_sha256 ON servidores_ssh_tarefas
WHEN NEW.comando != OLD.comando OR NEW.comando_sha256 != OLD.comando_sha256
BEGIN
    SELECT RAISE(ABORT, 'servidor.tarefa_comando_imutavel');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_tar_limite_ins
BEFORE INSERT ON servidores_ssh_tarefas
WHEN NEW.estado = 'rodando'
 AND (
     (SELECT tarefas_ativas FROM servidores_ssh_contadores WHERE id = 1) >= 32
     OR (SELECT tarefas_ativas_qtd FROM servidores_ssh WHERE id = NEW.servidor_id) >= 8
 )
BEGIN
    SELECT RAISE(ABORT, 'servidor.limite_tarefas');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_tar_limite_reentrar_upd
BEFORE UPDATE OF estado ON servidores_ssh_tarefas
WHEN OLD.estado != 'rodando' AND NEW.estado = 'rodando'
 AND (
     (SELECT tarefas_ativas FROM servidores_ssh_contadores WHERE id = 1) >= 32
     OR (SELECT tarefas_ativas_qtd FROM servidores_ssh WHERE id = NEW.servidor_id) >= 8
 )
BEGIN
    SELECT RAISE(ABORT, 'servidor.limite_tarefas');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_tar_terminal_imutavel
BEFORE UPDATE OF estado ON servidores_ssh_tarefas
WHEN OLD.estado IN ('concluida', 'erro', 'parada')
 AND NEW.estado != OLD.estado
BEGIN
    SELECT RAISE(ABORT, 'servidor.tarefa_estado_terminal');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_tar_cont_ins
AFTER INSERT ON servidores_ssh_tarefas
WHEN NEW.estado = 'rodando'
BEGIN
    UPDATE servidores_ssh SET tarefas_ativas_qtd = tarefas_ativas_qtd + 1 WHERE id = NEW.servidor_id;
    UPDATE servidores_ssh_contadores SET tarefas_ativas = tarefas_ativas + 1 WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_tar_cont_sair_upd
AFTER UPDATE OF estado ON servidores_ssh_tarefas
WHEN OLD.estado = 'rodando' AND NEW.estado != 'rodando'
BEGIN
    UPDATE servidores_ssh SET tarefas_ativas_qtd = MAX(0, tarefas_ativas_qtd - 1) WHERE id = OLD.servidor_id;
    UPDATE servidores_ssh_contadores SET tarefas_ativas = MAX(0, tarefas_ativas - 1) WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_tar_cont_reentrar_upd
AFTER UPDATE OF estado ON servidores_ssh_tarefas
WHEN OLD.estado != 'rodando' AND NEW.estado = 'rodando'
BEGIN
    UPDATE servidores_ssh SET tarefas_ativas_qtd = tarefas_ativas_qtd + 1 WHERE id = NEW.servidor_id;
    UPDATE servidores_ssh_contadores SET tarefas_ativas = tarefas_ativas + 1 WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_tar_cont_del
AFTER DELETE ON servidores_ssh_tarefas
WHEN OLD.estado = 'rodando'
BEGIN
    UPDATE servidores_ssh SET tarefas_ativas_qtd = MAX(0, tarefas_ativas_qtd - 1) WHERE id = OLD.servidor_id;
    UPDATE servidores_ssh_contadores SET tarefas_ativas = MAX(0, tarefas_ativas - 1) WHERE id = 1;
END;

-- 7. Túneis locais isolados
CREATE TABLE IF NOT EXISTS servidores_ssh_tuneis (
    tunel_id                TEXT PRIMARY KEY CHECK (tunel_id LIKE 'tnl_%' AND length(tunel_id) BETWEEN 8 AND 64),
    servidor_id             TEXT NOT NULL REFERENCES servidores_ssh(id) ON DELETE CASCADE,
    dono_pessoa             TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    funcionario_id          INTEGER REFERENCES funcionarios(id) ON DELETE SET NULL,
    sessao_id               TEXT NOT NULL DEFAULT '',
    tipo_bind               TEXT NOT NULL CHECK (tipo_bind IN ('uds', 'tcp_loopback')),
    bind_local              TEXT CHECK (bind_local IS NULL OR bind_local = '127.0.0.1'),
    porta_local             INTEGER CHECK (porta_local IS NULL OR porta_local BETWEEN 1024 AND 65535),
    caminho_soquete_local   TEXT
                            CHECK (
                                caminho_soquete_local IS NULL
                                OR (
                                    substr(caminho_soquete_local, 1, 1) = '/'
                                    AND instr(caminho_soquete_local, '..') = 0
                                    AND instr(caminho_soquete_local, char(9)) = 0
                                    AND instr(caminho_soquete_local, char(10)) = 0
                                    AND instr(caminho_soquete_local, char(13)) = 0
                                    AND caminho_soquete_local NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
                                )
                            ),
    host_remoto             TEXT NOT NULL
                            CHECK (
                                length(host_remoto) BETWEEN 1 AND 253
                                AND substr(host_remoto, 1, 1) != '-'
                                AND instr(host_remoto, ' ') = 0
                                AND instr(host_remoto, char(9)) = 0
                                AND instr(host_remoto, char(10)) = 0
                                AND instr(host_remoto, char(13)) = 0
                                AND host_remoto NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
                            ),
    porta_remota            INTEGER NOT NULL CHECK (porta_remota BETWEEN 1 AND 65535),
    descricao               TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 240),
    estado                  TEXT NOT NULL CHECK (estado IN ('ativo', 'reconectando', 'erro', 'encerrado', 'expirado')),
    ttl_s                   INTEGER NOT NULL CHECK (ttl_s BETWEEN 60 AND 3600),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    encerrado_em            INTEGER,
    CHECK (
        (tipo_bind = 'uds' AND caminho_soquete_local IS NOT NULL AND bind_local IS NULL AND porta_local IS NULL)
        OR (tipo_bind = 'tcp_loopback' AND bind_local = '127.0.0.1' AND porta_local IS NOT NULL AND caminho_soquete_local IS NULL)
    ),
    CHECK (expira_em = criado_em + ttl_s),
    CHECK (
        (estado IN ('ativo', 'reconectando') AND encerrado_em IS NULL)
        OR (estado IN ('erro', 'encerrado', 'expirado') AND encerrado_em IS NOT NULL)
    )
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_srv_tunel_porta_ativa
    ON servidores_ssh_tuneis(porta_local)
    WHERE tipo_bind = 'tcp_loopback' AND estado IN ('ativo', 'reconectando');
CREATE UNIQUE INDEX IF NOT EXISTS uq_srv_tunel_uds_ativo
    ON servidores_ssh_tuneis(caminho_soquete_local)
    WHERE tipo_bind = 'uds' AND estado IN ('ativo', 'reconectando');
CREATE INDEX IF NOT EXISTS idx_srv_tunel_srv_estado ON servidores_ssh_tuneis(servidor_id, estado);
CREATE INDEX IF NOT EXISTS idx_srv_tunel_dono       ON servidores_ssh_tuneis(dono_pessoa, estado);
CREATE INDEX IF NOT EXISTS idx_srv_tunel_expira     ON servidores_ssh_tuneis(expira_em) WHERE estado IN ('ativo', 'reconectando');

CREATE TRIGGER IF NOT EXISTS trg_srv_tunel_servidor_ativo_ins
BEFORE INSERT ON servidores_ssh_tuneis
WHEN NEW.estado IN ('ativo', 'reconectando')
 AND EXISTS (
     SELECT 1 FROM servidores_ssh s
      WHERE s.id = NEW.servidor_id
        AND s.estado_conexao IN ('aguardando_host_key', 'chave_alterada', 'pausado')
 )
BEGIN
    SELECT RAISE(ABORT, 'servidor.indisponivel_para_operacao');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_tunel_limite_ins
BEFORE INSERT ON servidores_ssh_tuneis
WHEN NEW.estado IN ('ativo', 'reconectando')
 AND (
     (SELECT tuneis_ativos FROM servidores_ssh_contadores WHERE id = 1) >= 32
     OR (SELECT tuneis_ativos_qtd FROM servidores_ssh WHERE id = NEW.servidor_id) >= 8
 )
BEGIN
    SELECT RAISE(ABORT, 'servidor.limite_tuneis');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_tunel_terminal_imutavel
BEFORE UPDATE OF estado ON servidores_ssh_tuneis
WHEN OLD.estado IN ('erro', 'encerrado', 'expirado') AND NEW.estado != OLD.estado
BEGIN
    SELECT RAISE(ABORT, 'servidor.tunel_ja_encerrado');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_tunel_cont_ins
AFTER INSERT ON servidores_ssh_tuneis
WHEN NEW.estado IN ('ativo', 'reconectando')
BEGIN
    UPDATE servidores_ssh SET tuneis_ativos_qtd = tuneis_ativos_qtd + 1 WHERE id = NEW.servidor_id;
    UPDATE servidores_ssh_contadores SET tuneis_ativos = tuneis_ativos + 1 WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_tunel_cont_upd
AFTER UPDATE OF estado ON servidores_ssh_tuneis
WHEN OLD.estado IN ('ativo', 'reconectando') AND NEW.estado NOT IN ('ativo', 'reconectando')
BEGIN
    UPDATE servidores_ssh SET tuneis_ativos_qtd = MAX(0, tuneis_ativos_qtd - 1) WHERE id = OLD.servidor_id;
    UPDATE servidores_ssh_contadores SET tuneis_ativos = MAX(0, tuneis_ativos - 1) WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_tunel_cont_del
AFTER DELETE ON servidores_ssh_tuneis
WHEN OLD.estado IN ('ativo', 'reconectando')
BEGIN
    UPDATE servidores_ssh SET tuneis_ativos_qtd = MAX(0, tuneis_ativos_qtd - 1) WHERE id = OLD.servidor_id;
    UPDATE servidores_ssh_contadores SET tuneis_ativos = MAX(0, tuneis_ativos - 1) WHERE id = 1;
END;

-- 8. Fila persistente e despacho de pedidos S-24 de operações SSH (com trava R2-3)
CREATE TABLE IF NOT EXISTS servidores_ssh_pedidos_s24 (
    pedido_id               TEXT PRIMARY KEY
                            CHECK (pedido_id LIKE 'sp24_%' AND length(pedido_id) BETWEEN 10 AND 64),
    servidor_id             TEXT NOT NULL REFERENCES servidores_ssh(id) ON DELETE CASCADE,
    dono_sessao             TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    sessao_id               TEXT NOT NULL DEFAULT '',
    turno_id                TEXT NOT NULL DEFAULT '',
    funcionario_id          INTEGER REFERENCES funcionarios(id) ON DELETE SET NULL,
    rotina_id               TEXT NOT NULL DEFAULT '',
    operacao                TEXT NOT NULL CHECK (operacao IN (
                                'executar', 'tarefa_iniciar', 'tarefa_parar',
                                'sftp_escrever', 'sftp_enviar', 'tunel_abrir', 'tunel_fechar'
                            )),
    carga_canonica_json     TEXT NOT NULL CHECK (length(carga_canonica_json) BETWEEN 2 AND 2200000),
    conteudo_cru            TEXT NOT NULL,
    caminhos_json           TEXT NOT NULL DEFAULT '[]',
    conteudo_sha256         TEXT NOT NULL DEFAULT ''
                            CHECK (conteudo_sha256 = '' OR length(conteudo_sha256) = 64),
    snapshot_local_rel      TEXT NOT NULL DEFAULT ''
                            CHECK (instr(snapshot_local_rel, '..') = 0),
    motivos_json            TEXT NOT NULL DEFAULT '[]',
    nivel_acao              INTEGER NOT NULL CHECK (nivel_acao IN (2, 3)),
    contaminado_a4          INTEGER NOT NULL DEFAULT 0 CHECK (contaminado_a4 IN (0, 1)),
    resumo_hmac             TEXT NOT NULL CHECK (length(resumo_hmac) = 64),
    sinais_texto_json       TEXT NOT NULL DEFAULT '[]',
    mascarado               INTEGER NOT NULL DEFAULT 0 CHECK (mascarado IN (0, 1)),
    estado                  TEXT NOT NULL DEFAULT 'pendente'
                            CHECK (estado IN ('pendente', 'aprovado', 'negado', 'expirado', 'executado', 'erro')),
    resultado_resumo_json   TEXT,
    criado_em               INTEGER NOT NULL,
    vence_em                INTEGER NOT NULL,
    decidido_por            TEXT,
    decidido_em             INTEGER,
    executado_em            INTEGER,
    CHECK (vence_em > criado_em AND vence_em <= criado_em + 600),
    CHECK ((estado = 'pendente') = (decidido_em IS NULL)),
    CHECK (estado NOT IN ('executado', 'erro') OR executado_em IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_srv_s24_dono_estado    ON servidores_ssh_pedidos_s24(dono_sessao, estado, vence_em);
CREATE INDEX IF NOT EXISTS idx_srv_s24_rotina_srv     ON servidores_ssh_pedidos_s24(rotina_id, servidor_id, estado) WHERE rotina_id != '';
CREATE INDEX IF NOT EXISTS idx_srv_s24_srv_estado     ON servidores_ssh_pedidos_s24(servidor_id, estado);

CREATE TRIGGER IF NOT EXISTS trg_srv_s24_servidor_ativo_ins
BEFORE INSERT ON servidores_ssh_pedidos_s24
WHEN NEW.estado = 'pendente'
 AND EXISTS (
     SELECT 1 FROM servidores_ssh s
      WHERE s.id = NEW.servidor_id
        AND s.estado_conexao IN ('aguardando_host_key', 'chave_alterada', 'pausado')
 )
BEGIN
    SELECT RAISE(ABORT, 'servidor.indisponivel_para_operacao');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_s24_limite_rotina_ins
BEFORE INSERT ON servidores_ssh_pedidos_s24
WHEN NEW.rotina_id != '' AND NEW.estado = 'pendente'
 AND (
     SELECT COUNT(*) FROM servidores_ssh_pedidos_s24
      WHERE rotina_id = NEW.rotina_id
        AND servidor_id = NEW.servidor_id
        AND estado = 'pendente'
 ) >= 5
BEGIN
    SELECT RAISE(ABORT, 'servidor.limite_pedidos_rotina');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_s24_carga_imutavel
BEFORE UPDATE OF servidor_id, dono_sessao, operacao, carga_canonica_json, conteudo_cru, caminhos_json, conteudo_sha256, snapshot_local_rel, nivel_acao, contaminado_a4, resumo_hmac, vence_em ON servidores_ssh_pedidos_s24
BEGIN
    SELECT RAISE(ABORT, 'servidor.pedido_s24_imutavel');
END;

-- Trava terminal + R2-3 (após aprovado, só pode avançar para executado ou erro; nunca regressar)
CREATE TRIGGER IF NOT EXISTS trg_srv_s24_estado_terminal
BEFORE UPDATE OF estado ON servidores_ssh_pedidos_s24
WHEN (
    OLD.estado IN ('negado', 'expirado', 'executado', 'erro')
    AND NEW.estado != OLD.estado
) OR (
    OLD.estado = 'aprovado'
    AND NEW.estado NOT IN ('aprovado', 'executado', 'erro')
)
BEGIN
    SELECT RAISE(ABORT, 'servidor.pedido_s24_terminal');
END;

-- 9. Guarda aditiva completa no rebaixamento de conta para so_apps (espelha 049)
CREATE TRIGGER IF NOT EXISTS trg_auth_contas_rebaixar_so_apps_c13
BEFORE UPDATE OF escopo_acesso ON auth_contas
WHEN OLD.escopo_acesso = 'completo'
 AND NEW.escopo_acesso = 'so_apps'
 AND (
     EXISTS (SELECT 1 FROM servidores_ssh_pessoas WHERE pessoa = NEW.pessoa)
     OR EXISTS (SELECT 1 FROM servidores_ssh_terminais WHERE dono_pessoa = NEW.pessoa AND estado = 'ativo')
     OR EXISTS (SELECT 1 FROM servidores_ssh_tarefas WHERE dono_pessoa = NEW.pessoa AND estado = 'rodando')
     OR EXISTS (SELECT 1 FROM servidores_ssh_tuneis WHERE dono_pessoa = NEW.pessoa AND estado IN ('ativo', 'reconectando'))
     OR EXISTS (SELECT 1 FROM servidores_ssh_pedidos_s24 WHERE dono_sessao = NEW.pessoa AND estado = 'pendente')
 )
BEGIN
    SELECT RAISE(ABORT, 'servidor.encerrar_vinculos_antes_so_apps');
END;
"#;

/// Migração reservada `008-servidores-remotos-telemetria.sql` (`eventos.db`, `CADERNO-13` v1.1).
pub const SQL_MIGRACAO_008: &str = r#"
-- Migração reservada [a confirmar no pouso]: CADERNO-13 v1.1 (Telemetria e Auditoria SSH)
-- Executar sempre com:
--   PRAGMA foreign_keys = ON;
--   PRAGMA recursive_triggers = ON;

CREATE TABLE IF NOT EXISTS servidores_ssh_sondas_hist (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    servidor_id             TEXT NOT NULL CHECK (servidor_id LIKE 'srv_%'),
    estado_conexao          TEXT NOT NULL
                            CHECK (estado_conexao IN (
                                'online', 'degradado', 'offline',
                                'aguardando_host_key', 'chave_alterada', 'pausado'
                            )),
    rtt_ms                  INTEGER CHECK (rtt_ms IS NULL OR rtt_ms >= 0),
    so_kernel               TEXT NOT NULL DEFAULT '',
    uptime_s                INTEGER CHECK (uptime_s IS NULL OR uptime_s >= 0),
    load1                   REAL,
    load5                   REAL,
    load15                  REAL,
    cpu_pct                 REAL CHECK (cpu_pct IS NULL OR (cpu_pct >= 0.0 AND cpu_pct <= 100.0)),
    ram_usada_mib           INTEGER CHECK (ram_usada_mib IS NULL OR ram_usada_mib >= 0),
    ram_total_mib           INTEGER CHECK (ram_total_mib IS NULL OR ram_total_mib >= 0),
    disco_raiz_pct          REAL CHECK (disco_raiz_pct IS NULL OR (disco_raiz_pct >= 0.0 AND disco_raiz_pct <= 100.0)),
    servicos_resumo_json    TEXT NOT NULL DEFAULT '[]',
    erro_sanitizado         TEXT,
    medido_em               INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_srv_sondas_srv_medido ON servidores_ssh_sondas_hist(servidor_id, medido_em);
CREATE INDEX IF NOT EXISTS idx_srv_sondas_medido     ON servidores_ssh_sondas_hist(medido_em);

CREATE TABLE IF NOT EXISTS servidores_ssh_auditoria (
    id                          INTEGER PRIMARY KEY AUTOINCREMENT,
    servidor_id                 TEXT NOT NULL DEFAULT '',
    pessoa                      TEXT NOT NULL,
    funcionario_id              INTEGER,
    sessao_id                   TEXT NOT NULL DEFAULT '',
    tipo_ator                   TEXT NOT NULL CHECK (tipo_ator IN ('pessoa', 'servico')),
    operacao                    TEXT NOT NULL CHECK (operacao IN (
                                    'cadastro', 'alteracao', 'remocao',
                                    'testar_chave', 'chave_confirmada', 'chave_alterada',
                                    'permissoes', 'importar_config', 'sonda',
                                    'exec', 'tarefa_iniciar', 'tarefa_ver', 'tarefa_parar',
                                    'sftp_listar', 'sftp_ler', 'sftp_stat', 'sftp_escrever',
                                    'sftp_enviar', 'sftp_baixar',
                                    'terminal_abrir', 'terminal_fechar',
                                    'tunel_abrir', 'tunel_fechar', 'tunel_expirar',
                                    'pedido_s24_decidido', 'recusa_seguranca'
                                )),
    alvo_resumo                 TEXT NOT NULL DEFAULT '' CHECK (length(alvo_resumo) <= 512),
    comando_ou_caminho_sha256   TEXT NOT NULL DEFAULT '' CHECK (
                                    comando_ou_caminho_sha256 = '' OR length(comando_ou_caminho_sha256) = 64
                                ),
    exigiu_s24                  INTEGER NOT NULL DEFAULT 0 CHECK (exigiu_s24 IN (0, 1)),
    exigiu_nivel3               INTEGER NOT NULL DEFAULT 0 CHECK (exigiu_nivel3 IN (0, 1)),
    contaminado_a4              INTEGER NOT NULL DEFAULT 0 CHECK (contaminado_a4 IN (0, 1)),
    resultado                   TEXT NOT NULL CHECK (resultado IN ('ok', 'negado', 'erro', 'bloqueado_seguranca')),
    duracao_ms                  INTEGER NOT NULL DEFAULT 0 CHECK (duracao_ms >= 0),
    bytes_transferidos          INTEGER NOT NULL DEFAULT 0 CHECK (bytes_transferidos >= 0),
    detalhe_sanitizado          TEXT NOT NULL DEFAULT '' CHECK (length(detalhe_sanitizado) <= 1024),
    em                          INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_srv_aud_srv_em   ON servidores_ssh_auditoria(servidor_id, em);
CREATE INDEX IF NOT EXISTS idx_srv_aud_em       ON servidores_ssh_auditoria(em);
CREATE INDEX IF NOT EXISTS idx_srv_aud_pessoa   ON servidores_ssh_auditoria(pessoa, em);

CREATE TRIGGER IF NOT EXISTS trg_srv_auditoria_imutavel_upd
BEFORE UPDATE ON servidores_ssh_auditoria
BEGIN
    SELECT RAISE(ABORT, 'servidor.auditoria_somente_acrescimo');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_auditoria_bloqueia_segredo
BEFORE INSERT ON servidores_ssh_auditoria
WHEN instr(upper(NEW.alvo_resumo), 'PRIVATE KEY-----') > 0
  OR instr(upper(NEW.detalhe_sanitizado), 'PRIVATE KEY-----') > 0
  OR instr(NEW.alvo_resumo, 'orq_at_') > 0
  OR instr(NEW.detalhe_sanitizado, 'orq_at_') > 0
  OR instr(NEW.alvo_resumo, 'orq_rt_') > 0
  OR instr(NEW.detalhe_sanitizado, 'orq_rt_') > 0
  OR instr(NEW.detalhe_sanitizado, '__Host-motor_web') > 0
BEGIN
    SELECT RAISE(ABORT, 'servidor.segredo_bloqueado_auditoria');
END;
"#;

const PREREQ_TABELAS_NUCLEO: &[&str] =
    &["auth_contas", "funcionarios", "servico_nos", "chaves_cofre"];

/// Verifica se todas as tabelas pré-requisito da `055` existem em `nucleo.db` (`C13-33`).
pub async fn verificar_prerequisitos_nucleo(pool: &SqlitePool) -> Result<(), Recusa> {
    for &tabela in PREREQ_TABELAS_NUCLEO {
        let row = sqlx::query(
            "SELECT COUNT(*) AS qtd FROM sqlite_master WHERE type = 'table' AND name = ?1",
        )
        .bind(tabela)
        .fetch_one(pool)
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao checar pré-requisito {tabela}: {e}")))?;
        let qtd: i64 = row
            .try_get("qtd")
            .map_err(|e| Recusa::erro_interno(format!("erro ao ler contagem de {tabela}: {e}")))?;
        if qtd == 0 {
            return Err(Recusa::erro_interno(format!(
                "migração 055 abortada: pré-requisito ausente em nucleo.db: {tabela}"
            )));
        }
    }
    Ok(())
}

/// Aplica a tabela pré-requisito mínima `chaves_cofre` quando ainda não existir (`S1-DOM`).
pub async fn aplicar_prerequisito_chaves_cofre(pool: &SqlitePool) -> Result<(), Recusa> {
    sqlx::raw_sql(SQL_PREREQ_CHAVES_COFRE)
        .execute(pool)
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!("falha ao criar pré-requisito chaves_cofre: {e}"))
        })?;
    Ok(())
}

/// Aplica `SQL_MIGRACAO_055` de forma idempotente após confirmar todos os pré-requisitos.
pub async fn aplicar_migracao_055(pool: &SqlitePool) -> Result<(), Recusa> {
    verificar_prerequisitos_nucleo(pool).await?;
    sqlx::raw_sql(SQL_MIGRACAO_055)
        .execute(pool)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao aplicar migração 055: {e}")))?;
    Ok(())
}

/// Migração `120-servidores-cf-access-token.sql` (`nucleo.db`): suporte opcional a Service Token
/// Cloudflare Access no cofre para servidores `cloudflared_access`.
pub const SQL_MIGRACAO_120: &str = r#"
ALTER TABLE servidores_ssh
    ADD COLUMN cf_access_token_cofre_id TEXT REFERENCES chaves_cofre(id) ON DELETE RESTRICT
    CHECK (
        cf_access_token_cofre_id IS NULL
        OR (
            length(cf_access_token_cofre_id) BETWEEN 1 AND 128
            AND instr(cf_access_token_cofre_id, ' ') = 0
            AND instr(cf_access_token_cofre_id, char(9)) = 0
            AND instr(cf_access_token_cofre_id, char(10)) = 0
            AND instr(cf_access_token_cofre_id, char(13)) = 0
            AND cf_access_token_cofre_id NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
        )
    );

CREATE INDEX IF NOT EXISTS idx_servidores_ssh_cf_access
    ON servidores_ssh(cf_access_token_cofre_id)
    WHERE cf_access_token_cofre_id IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_srv_cf_access_transporte_ins
BEFORE INSERT ON servidores_ssh
WHEN NEW.cf_access_token_cofre_id IS NOT NULL
 AND NEW.transporte != 'cloudflared_access'
BEGIN
    SELECT RAISE(ABORT, 'servidor.cf_access_token_so_cloudflared');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_cf_access_transporte_upd
BEFORE UPDATE OF transporte, cf_access_token_cofre_id ON servidores_ssh
WHEN NEW.cf_access_token_cofre_id IS NOT NULL
 AND NEW.transporte != 'cloudflared_access'
BEGIN
    SELECT RAISE(ABORT, 'servidor.cf_access_token_so_cloudflared');
END;
"#;

/// Aplica `SQL_MIGRACAO_120` de forma idempotente (confere antes se a coluna já existe).
pub async fn aplicar_migracao_120(pool: &SqlitePool) -> Result<(), Recusa> {
    let ja_tem: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_table_info('servidores_ssh') WHERE name = 'cf_access_token_cofre_id'",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| Recusa::erro_interno(format!("erro ao checar coluna cf_access_token_cofre_id: {e}")))?;
    if ja_tem == 0 {
        sqlx::raw_sql(SQL_MIGRACAO_120)
            .execute(pool)
            .await
            .map_err(|e| Recusa::erro_interno(format!("falha ao aplicar migração 120: {e}")))?;
    } else {
        sqlx::raw_sql(
            "CREATE INDEX IF NOT EXISTS idx_servidores_ssh_cf_access \
                 ON servidores_ssh(cf_access_token_cofre_id) \
                 WHERE cf_access_token_cofre_id IS NOT NULL; \
             CREATE TRIGGER IF NOT EXISTS trg_srv_cf_access_transporte_ins \
             BEFORE INSERT ON servidores_ssh \
             WHEN NEW.cf_access_token_cofre_id IS NOT NULL \
              AND NEW.transporte != 'cloudflared_access' \
             BEGIN \
                 SELECT RAISE(ABORT, 'servidor.cf_access_token_so_cloudflared'); \
             END; \
             CREATE TRIGGER IF NOT EXISTS trg_srv_cf_access_transporte_upd \
             BEFORE UPDATE OF transporte, cf_access_token_cofre_id ON servidores_ssh \
             WHEN NEW.cf_access_token_cofre_id IS NOT NULL \
              AND NEW.transporte != 'cloudflared_access' \
             BEGIN \
                 SELECT RAISE(ABORT, 'servidor.cf_access_token_so_cloudflared'); \
             END;",
        )
        .execute(pool)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao garantir objetos da migração 120: {e}")))?;
    }
    Ok(())
}

/// Aplica `SQL_MIGRACAO_008` de forma idempotente em `eventos.db`.
pub async fn aplicar_migracao_008(pool: &SqlitePool) -> Result<(), Recusa> {
    sqlx::raw_sql(SQL_MIGRACAO_008)
        .execute(pool)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao aplicar migração 008: {e}")))?;
    Ok(())
}
