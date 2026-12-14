-- 084 · Cofre: modelo do item e concessões de uso (M-a, docs/cofre-e-modo-codigo.md §2.1).
--
-- 1. `chaves_cofre` ganha o que o item precisa para o agente usar sem ver:
--    `tipo` (senha · env · api · oauth), `uso` (intermediado · processo), `alvos_json` (origens
--    `https://host[:porta]` e `conector:<slug>` onde o servidor aceita pôr o valor; vazio = o valor
--    não sai do servidor) e `area_id` (nulo = todas as áreas do dono). Linhas antigas viram
--    `api` · `intermediado` · `[]` · nula: nada passa a sair do servidor sem alguém escolher.
-- 2. `cofre_concessoes`: quem pode usar um item além de quem já o vê, por pessoa ou por agente
--    (funcionário). Copia a forma genérica da 075 da frente de contas (§2.10 do desenho dela), em
--    tabela própria: a 075 tem chave estrangeira para `agentes_contas` e gatilhos de alcance de
--    conta de IA, e uma tabela polimórfica perderia a chave estrangeira e a cascata.
--    Gatilhos genéricos, falha fechada: imutável a não ser a revogação, que acontece uma vez só e
--    exige quem e por quê; pessoa suspensa perde o que recebeu e o que deu.
-- Valor nunca entra aqui (nem em evento, nem em auditoria).

ALTER TABLE chaves_cofre ADD COLUMN tipo TEXT NOT NULL DEFAULT 'api'
    CHECK (tipo IN ('senha', 'env', 'api', 'oauth'));
ALTER TABLE chaves_cofre ADD COLUMN uso TEXT NOT NULL DEFAULT 'intermediado'
    CHECK (uso IN ('intermediado', 'processo'));
ALTER TABLE chaves_cofre ADD COLUMN alvos_json TEXT NOT NULL DEFAULT '[]'
    CHECK (json_valid(alvos_json) AND json_type(alvos_json) = 'array'
           AND json_array_length(alvos_json) <= 16);
ALTER TABLE chaves_cofre ADD COLUMN area_id TEXT
    CHECK (area_id IS NULL OR length(area_id) BETWEEN 1 AND 64);

CREATE INDEX IF NOT EXISTS idx_chaves_cofre_area ON chaves_cofre(area_id) WHERE area_id IS NOT NULL;

-- `senha` é do navegador (o servidor preenche o campo); nunca vai a processo do agente.
CREATE TRIGGER IF NOT EXISTS trg_chaves_senha_nao_vai_a_processo_ins
BEFORE INSERT ON chaves_cofre
WHEN NEW.tipo = 'senha' AND NEW.uso = 'processo'
BEGIN
    SELECT RAISE(ABORT, 'chave.senha_nao_vai_a_processo');
END;

CREATE TRIGGER IF NOT EXISTS trg_chaves_senha_nao_vai_a_processo_upd
BEFORE UPDATE OF tipo, uso ON chaves_cofre
WHEN NEW.tipo = 'senha' AND NEW.uso = 'processo'
BEGIN
    SELECT RAISE(ABORT, 'chave.senha_nao_vai_a_processo');
END;

CREATE TABLE IF NOT EXISTS cofre_concessoes (
    concessao_id        TEXT PRIMARY KEY CHECK (length(concessao_id) BETWEEN 8 AND 64),
    chave_id            TEXT NOT NULL REFERENCES chaves_cofre(id) ON DELETE CASCADE,
    a_quem_tipo         TEXT NOT NULL CHECK (a_quem_tipo IN ('pessoa', 'funcionario')),
    a_quem_id           TEXT NOT NULL CHECK (length(a_quem_id) BETWEEN 1 AND 128),
    concedida_por       TEXT NOT NULL CHECK (length(concedida_por) BETWEEN 1 AND 128),
    area_id             TEXT CHECK (area_id IS NULL OR length(area_id) BETWEEN 1 AND 64),
    expira_em           INTEGER,
    desafio_id          TEXT,
    criada_em           INTEGER NOT NULL,
    revogada_em         INTEGER,
    revogada_por        TEXT,
    motivo_revogacao    TEXT CHECK (motivo_revogacao IS NULL OR motivo_revogacao IN (
                            'dono', 'quem_recebeu', 'administrador', 'sistema',
                            'prazo', 'pessoa_saiu', 'chave_trocada')),
    CHECK (expira_em IS NULL OR expira_em > criada_em),
    CHECK ((revogada_em IS NULL) = (revogada_por IS NULL)),
    CHECK ((revogada_em IS NULL) = (motivo_revogacao IS NULL))
);

-- Uma concessão viva por (item, a quem).
CREATE UNIQUE INDEX IF NOT EXISTS uq_cofre_concessoes_viva
    ON cofre_concessoes(chave_id, a_quem_tipo, a_quem_id) WHERE revogada_em IS NULL;
CREATE INDEX IF NOT EXISTS idx_cofre_concessoes_a_quem
    ON cofre_concessoes(a_quem_tipo, a_quem_id) WHERE revogada_em IS NULL;
CREATE INDEX IF NOT EXISTS idx_cofre_concessoes_por
    ON cofre_concessoes(concedida_por) WHERE revogada_em IS NULL;

-- Ninguém concede a si mesmo.
CREATE TRIGGER IF NOT EXISTS trg_cofre_concessoes_nao_a_si
BEFORE INSERT ON cofre_concessoes
WHEN NEW.a_quem_tipo = 'pessoa' AND NEW.a_quem_id = NEW.concedida_por
BEGIN
    SELECT RAISE(ABORT, 'concessao.a_si_mesmo');
END;

-- Nasce viva.
CREATE TRIGGER IF NOT EXISTS trg_cofre_concessoes_nasce_viva
BEFORE INSERT ON cofre_concessoes
WHEN NEW.revogada_em IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'concessao.nasce_revogada');
END;

-- Imutável: só a revogação muda a linha, e uma vez só.
CREATE TRIGGER IF NOT EXISTS trg_cofre_concessoes_imutavel
BEFORE UPDATE ON cofre_concessoes
WHEN OLD.revogada_em IS NOT NULL
  OR NEW.concessao_id IS NOT OLD.concessao_id
  OR NEW.chave_id IS NOT OLD.chave_id
  OR NEW.a_quem_tipo IS NOT OLD.a_quem_tipo
  OR NEW.a_quem_id IS NOT OLD.a_quem_id
  OR NEW.concedida_por IS NOT OLD.concedida_por
  OR NEW.area_id IS NOT OLD.area_id
  OR NEW.expira_em IS NOT OLD.expira_em
  OR NEW.desafio_id IS NOT OLD.desafio_id
  OR NEW.criada_em IS NOT OLD.criada_em
  OR NEW.revogada_em IS NULL
BEGIN
    SELECT RAISE(ABORT, 'concessao.imutavel');
END;

-- Quem revoga confere com o motivo: `dono` é quem concedeu; `quem_recebeu` é a pessoa que recebeu;
-- `administrador` é administrador ativo; o resto é do sistema.
CREATE TRIGGER IF NOT EXISTS trg_cofre_concessoes_quem_revoga
BEFORE UPDATE OF revogada_em ON cofre_concessoes
WHEN NEW.revogada_em IS NOT NULL AND NOT (
       (NEW.motivo_revogacao = 'dono' AND NEW.revogada_por = OLD.concedida_por)
    OR (NEW.motivo_revogacao = 'quem_recebeu' AND OLD.a_quem_tipo = 'pessoa'
        AND NEW.revogada_por = OLD.a_quem_id)
    OR (NEW.motivo_revogacao = 'administrador' AND EXISTS (
            SELECT 1 FROM auth_contas a
             WHERE a.pessoa = NEW.revogada_por AND a.papel = 'administrador' AND a.estado = 'ativa'))
    OR (NEW.motivo_revogacao IN ('sistema', 'prazo', 'pessoa_saiu', 'chave_trocada')
        AND NEW.revogada_por = '_sistema')
)
BEGIN
    SELECT RAISE(ABORT, 'concessao.revogacao_nao_permitida');
END;

-- Pessoa suspensa perde o que recebeu e o que deu.
CREATE TRIGGER IF NOT EXISTS trg_cofre_concessoes_pessoa_saiu
AFTER UPDATE OF estado ON auth_contas
WHEN NEW.estado = 'suspensa' AND OLD.estado != 'suspensa'
BEGIN
    UPDATE cofre_concessoes
       SET revogada_em = CAST(strftime('%s', 'now') AS INTEGER),
           revogada_por = '_sistema',
           motivo_revogacao = 'pessoa_saiu'
     WHERE revogada_em IS NULL
       AND ((a_quem_tipo = 'pessoa' AND a_quem_id = NEW.pessoa) OR concedida_por = NEW.pessoa);
END;

-- Administrador rebaixado perde o que deu de chave que não é pessoal dele (chave do time, restrita
-- ou de app: só administrador concede). O que ele recebeu fica: receber não depende de papel.
CREATE TRIGGER IF NOT EXISTS trg_cofre_concessoes_admin_rebaixado
AFTER UPDATE OF papel ON auth_contas
WHEN OLD.papel = 'administrador' AND NEW.papel != 'administrador'
BEGIN
    UPDATE cofre_concessoes
       SET revogada_em = CAST(strftime('%s', 'now') AS INTEGER),
           revogada_por = '_sistema',
           motivo_revogacao = 'pessoa_saiu'
     WHERE revogada_em IS NULL
       AND concedida_por = NEW.pessoa
       AND chave_id IN (SELECT k.id FROM chaves_cofre k
                         WHERE NOT (k.escopo = 'pessoal' AND k.dono_ou_app_id = NEW.pessoa));
END;
