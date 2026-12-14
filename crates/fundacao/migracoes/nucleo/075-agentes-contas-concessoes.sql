-- Migração 075 em nucleo.db: compartilhar conta de IA pessoal com outra pessoa da mesma instalação
-- (pedido do Leo; número da coordenação). Desenho em
-- `docs/contas-compartilhadas.md` (2.2 a 2.7, 3 e F3).
--
-- O que entra:
-- - `agentes_contas_concessoes`: o dono de uma conta pessoal libera o USO dela a outra pessoa
--   (opcionalmente só numa área e com prazo) e pode tirar. Linha revogada fica como histórico;
--   revogação é irreversível (concessão nova = linha nova).
-- - `agentes_contas_tetos_pessoa`: teto diário por pessoa numa conta que ela usa sem ser dona
--   (concessão ou conta do time), para um não esgotar a cota de todos.
-- - `agentes_contas_permissao` ganha o ramo da concessão. `agentes_contas_alcance` (que lê a
--   permissão) passa a incluir as contas compartilhadas com a pessoa, e com isso padrão, fila,
--   conversa e reserva de modelo as enxergam sem mudança. A escolha automática do servidor separa
--   "minha" de "compartilhada comigo" pelo `dono_pessoa` (a compartilhada só vale como padrão ou
--   fila, escolha da pessoa).
-- - `agentes_contas_mantenedores` deixa de herdar a conta pessoal pelo alcance: quem recebe uma
--   concessão NÃO vira mantenedor, então o gatilho de isolamento de perfis da 050 (que não
--   muda) continua recusando materializar o perfil da conta de A no usuário do SO do nó de B.
--   A credencial nunca vai para o nó de quem recebe; o uso passa pelo servidor (F8 do desenho).
--
-- Funciona com e sem a 061 das reservas de modelo: não toca tabela nem visão daquela migração, e a
-- 061 só lê `agentes_contas_alcance` no código.
--
-- `IF NOT EXISTS` em todo objeto novo e `DROP VIEW IF EXISTS` nas duas visões trocadas:
-- reaplicar sobre banco já nesta forma (user_version rebaixado) não falha e não muda nada; a guarda
-- de forma do executor confere antes que o que existe está nesta forma.

CREATE TABLE IF NOT EXISTS agentes_contas_concessoes (
    concessao_id        TEXT PRIMARY KEY
                        CHECK (length(concessao_id) BETWEEN 8 AND 64
                               AND concessao_id NOT GLOB '*[^A-Za-z0-9._:-]*'),
    conta_id            TEXT NOT NULL REFERENCES agentes_contas(conta_id) ON DELETE CASCADE,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    concedida_por       TEXT NOT NULL CHECK (length(concedida_por) BETWEEN 1 AND 128),
    area_id             TEXT REFERENCES areas(id) ON DELETE CASCADE,
    expira_em           INTEGER,
    aviso_termos_versao TEXT NOT NULL DEFAULT '' CHECK (length(aviso_termos_versao) <= 32),
    desafio_hash        TEXT NOT NULL CHECK (length(desafio_hash) = 64),
    desafio_id          TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    criada_em           INTEGER NOT NULL,
    revogada_em         INTEGER,
    revogada_por        TEXT CHECK (revogada_por IS NULL OR length(revogada_por) BETWEEN 1 AND 128),
    motivo_revogacao    TEXT NOT NULL DEFAULT ''
                        CHECK (motivo_revogacao IN ('', 'dono', 'administrador', 'beneficiario',
                                                    'prazo', 'pessoa_removida', 'conta_removida')),
    CHECK (expira_em IS NULL OR expira_em > criada_em),
    CHECK ((revogada_em IS NULL) = (motivo_revogacao = '')),
    CHECK ((revogada_em IS NULL) = (revogada_por IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_ag_concessoes_viva
    ON agentes_contas_concessoes(conta_id, pessoa) WHERE revogada_em IS NULL;
CREATE INDEX IF NOT EXISTS idx_ag_concessoes_pessoa ON agentes_contas_concessoes(pessoa, revogada_em);

-- Só o dono concede, a outra pessoa ativa com acesso completo, de conta pessoal viva que não seja
-- `sem_conta`; nasce viva.
CREATE TRIGGER IF NOT EXISTS trg_ag_concessoes_valida_ins
BEFORE INSERT ON agentes_contas_concessoes
WHEN NEW.revogada_em IS NOT NULL
  OR NOT EXISTS (
        SELECT 1 FROM agentes_contas c
          JOIN auth_contas d ON d.pessoa = c.dono_pessoa
         WHERE c.conta_id = NEW.conta_id
           AND c.escopo_conta = 'pessoal' AND c.tipo != 'sem_conta' AND c.ciclo = 'vigente'
           AND c.dono_pessoa = NEW.concedida_por
           AND c.dono_pessoa != NEW.pessoa
           AND d.estado = 'ativa' AND d.escopo_acesso = 'completo'
     )
  OR NOT EXISTS (
        SELECT 1 FROM auth_contas p
         WHERE p.pessoa = NEW.pessoa AND p.estado = 'ativa' AND p.escopo_acesso = 'completo'
     )
BEGIN
    SELECT RAISE(ABORT, 'concessao.invalida');
END;

-- Só a revogação muda a linha, uma vez, e quem revoga confere com o motivo.
CREATE TRIGGER IF NOT EXISTS trg_ag_concessoes_imutaveis
BEFORE UPDATE ON agentes_contas_concessoes
WHEN NEW.concessao_id != OLD.concessao_id
  OR NEW.conta_id != OLD.conta_id
  OR NEW.pessoa != OLD.pessoa
  OR NEW.concedida_por != OLD.concedida_por
  OR NEW.area_id IS NOT OLD.area_id
  OR NEW.expira_em IS NOT OLD.expira_em
  OR NEW.aviso_termos_versao != OLD.aviso_termos_versao
  OR NEW.desafio_hash != OLD.desafio_hash
  OR NEW.criada_em != OLD.criada_em
  OR OLD.revogada_em IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'concessao.imutavel');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_concessoes_quem_revoga
BEFORE UPDATE OF revogada_em, revogada_por, motivo_revogacao ON agentes_contas_concessoes
WHEN NEW.revogada_em IS NOT NULL
 AND NOT (
        (NEW.motivo_revogacao = 'dono'
         AND NEW.revogada_por = (SELECT c.dono_pessoa FROM agentes_contas c WHERE c.conta_id = NEW.conta_id))
     OR (NEW.motivo_revogacao = 'beneficiario' AND NEW.revogada_por = NEW.pessoa)
     OR (NEW.motivo_revogacao = 'administrador'
         AND EXISTS (SELECT 1 FROM auth_contas a
                      WHERE a.pessoa = NEW.revogada_por AND a.papel = 'administrador'
                        AND a.escopo_acesso = 'completo' AND a.estado = 'ativa'))
     OR (NEW.motivo_revogacao IN ('prazo', 'pessoa_removida', 'conta_removida')
         AND NEW.revogada_por = 'sistema')
 )
BEGIN
    SELECT RAISE(ABORT, 'concessao.revogacao_invalida');
END;

-- Revogar tira o alcance na mesma transação: o sinal limpa padrão, fila e conversa de quem perdeu
-- (`trg_ag_alcance_limpa`, 050). O encerramento da sessão viva é do servidor (F6).
CREATE TRIGGER IF NOT EXISTS trg_ag_concessoes_revogada
AFTER UPDATE OF revogada_em ON agentes_contas_concessoes
WHEN NEW.revogada_em IS NOT NULL AND OLD.revogada_em IS NULL
BEGIN
    INSERT INTO agentes_alcance_sinais (pessoa, motivo, em)
    VALUES (NEW.pessoa, 'acesso_retirado', NEW.revogada_em);
END;

-- Conta em remoção leva as concessões junto.
CREATE TRIGGER IF NOT EXISTS trg_ag_concessoes_conta_removendo
AFTER UPDATE OF ciclo ON agentes_contas
WHEN NEW.ciclo = 'removendo' AND OLD.ciclo != 'removendo'
BEGIN
    UPDATE agentes_contas_concessoes
       SET revogada_em = NEW.atualizada_em, revogada_por = 'sistema', motivo_revogacao = 'conta_removida'
     WHERE conta_id = NEW.conta_id AND revogada_em IS NULL;
END;

-- Pessoa suspensa, desativada ou rebaixada perde tudo o que recebeu e tudo o que deu.
CREATE TRIGGER IF NOT EXISTS trg_ag_concessoes_pessoa_saiu
AFTER UPDATE OF estado, escopo_acesso ON auth_contas
WHEN (OLD.estado = 'ativa' AND NEW.estado != 'ativa')
  OR (OLD.escopo_acesso = 'completo' AND NEW.escopo_acesso != 'completo')
BEGIN
    UPDATE agentes_contas_concessoes
       SET revogada_em = CAST(strftime('%s', 'now') AS INTEGER),
           revogada_por = 'sistema', motivo_revogacao = 'pessoa_removida'
     WHERE revogada_em IS NULL
       AND (pessoa = NEW.pessoa
            OR conta_id IN (SELECT conta_id FROM agentes_contas WHERE dono_pessoa = NEW.pessoa));
END;

-- Teto diário por pessoa numa conta que ela usa sem ser dona. Quem define: o dono (pessoal) ou um
-- administrador (do time).
CREATE TABLE IF NOT EXISTS agentes_contas_tetos_pessoa (
    conta_id                TEXT NOT NULL REFERENCES agentes_contas(conta_id) ON DELETE CASCADE,
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    teto_turnos_dia         INTEGER CHECK (teto_turnos_dia IS NULL OR teto_turnos_dia BETWEEN 1 AND 1000000),
    teto_custo_micros_dia   INTEGER CHECK (teto_custo_micros_dia IS NULL OR teto_custo_micros_dia >= 1),
    definido_por            TEXT NOT NULL CHECK (length(definido_por) BETWEEN 1 AND 128),
    atualizado_em           INTEGER NOT NULL,
    PRIMARY KEY (conta_id, pessoa),
    CHECK (teto_turnos_dia IS NOT NULL OR teto_custo_micros_dia IS NOT NULL)
);

CREATE TRIGGER IF NOT EXISTS trg_ag_tetos_pessoa_quem_define_ins
BEFORE INSERT ON agentes_contas_tetos_pessoa
WHEN NOT EXISTS (
        SELECT 1 FROM agentes_contas c
         WHERE c.conta_id = NEW.conta_id AND c.tipo != 'sem_conta'
           AND ((c.escopo_conta = 'pessoal' AND c.dono_pessoa = NEW.definido_por
                 AND c.dono_pessoa != NEW.pessoa)
             OR (c.escopo_conta = 'time'
                 AND EXISTS (SELECT 1 FROM auth_contas a
                              WHERE a.pessoa = NEW.definido_por AND a.papel = 'administrador'
                                AND a.escopo_acesso = 'completo' AND a.estado = 'ativa')))
     )
BEGIN
    SELECT RAISE(ABORT, 'teto_pessoa.quem_define');
END;

CREATE TRIGGER IF NOT EXISTS trg_ag_tetos_pessoa_quem_define_upd
BEFORE UPDATE ON agentes_contas_tetos_pessoa
WHEN NEW.conta_id != OLD.conta_id
  OR NEW.pessoa != OLD.pessoa
  OR NOT EXISTS (
        SELECT 1 FROM agentes_contas c
         WHERE c.conta_id = NEW.conta_id
           AND ((c.escopo_conta = 'pessoal' AND c.dono_pessoa = NEW.definido_por)
             OR (c.escopo_conta = 'time'
                 AND EXISTS (SELECT 1 FROM auth_contas a
                              WHERE a.pessoa = NEW.definido_por AND a.papel = 'administrador'
                                AND a.escopo_acesso = 'completo' AND a.estado = 'ativa')))
     )
BEGIN
    SELECT RAISE(ABORT, 'teto_pessoa.quem_define');
END;

-- Permissão com o ramo da concessão (não depende da regra so_propria/sempre_time da pessoa: a
-- compartilhada só entra na escolha automática se a pessoa a puser como padrão ou na fila).
DROP VIEW IF EXISTS agentes_contas_permissao;
CREATE VIEW agentes_contas_permissao AS
SELECT p.pessoa         AS pessoa,
       c.conta_id       AS conta_id,
       c.provedor       AS provedor,
       c.escopo_conta   AS escopo_conta,
       c.tipo           AS tipo
  FROM auth_contas p
  JOIN agentes_contas c
 WHERE p.escopo_acesso = 'completo'
   AND c.ciclo = 'vigente'
   AND (
        c.tipo = 'sem_conta'
     OR (c.escopo_conta = 'pessoal'
         AND c.dono_pessoa = p.pessoa
         AND COALESCE((SELECT r.regra FROM agentes_contas_regras r
                        WHERE r.pessoa = p.pessoa AND r.provedor = c.provedor), 'so_propria') != 'sempre_time')
     OR (c.escopo_conta = 'pessoal'
         AND c.dono_pessoa != p.pessoa
         AND EXISTS (SELECT 1 FROM agentes_contas_concessoes k
                      WHERE k.conta_id = c.conta_id AND k.pessoa = p.pessoa
                        AND k.revogada_em IS NULL
                        AND (k.expira_em IS NULL
                             OR k.expira_em > CAST(strftime('%s', 'now') AS INTEGER)))
         AND EXISTS (SELECT 1 FROM auth_contas d
                      WHERE d.pessoa = c.dono_pessoa
                        AND d.estado = 'ativa' AND d.escopo_acesso = 'completo'))
     OR (c.escopo_conta = 'time'
         AND COALESCE((SELECT r.regra FROM agentes_contas_regras r
                        WHERE r.pessoa = p.pessoa AND r.provedor = c.provedor), 'so_propria') != 'so_propria'
         AND (c.quem_usa = 'todos'
              OR p.papel = 'administrador'
              OR EXISTS (SELECT 1 FROM agentes_contas_acessos a
                          WHERE a.conta_id = c.conta_id AND a.pessoa = p.pessoa)))
   );

-- Mantenedor (quem pode ter perfil da conta no próprio nó) só herda pelo alcance a conta do time;
-- a pessoal continua só do dono, mesmo compartilhada.
DROP VIEW IF EXISTS agentes_contas_mantenedores;
CREATE VIEW agentes_contas_mantenedores AS
SELECT p.pessoa         AS pessoa,
       c.conta_id       AS conta_id,
       c.provedor       AS provedor,
       c.escopo_conta   AS escopo_conta,
       c.tipo           AS tipo
  FROM auth_contas p
  JOIN agentes_contas c
 WHERE p.estado = 'ativa'
   AND p.escopo_acesso = 'completo'
   AND c.ciclo != 'removendo'
   AND (
        c.tipo = 'sem_conta'
     OR (c.escopo_conta = 'pessoal' AND c.dono_pessoa = p.pessoa)
     OR (c.escopo_conta = 'time' AND p.papel = 'administrador')
     OR (c.escopo_conta = 'time'
         AND EXISTS (SELECT 1 FROM agentes_contas_alcance v
                      WHERE v.pessoa = p.pessoa AND v.conta_id = c.conta_id))
   );

-- Rebaixar para "só apps" com concessão viva (dada ou recebida) é recusado, como com conta própria
-- (`trg_auth_contas_rebaixar_so_apps_c10`, 050).
CREATE TRIGGER IF NOT EXISTS trg_auth_contas_rebaixar_so_apps_concessoes
BEFORE UPDATE OF escopo_acesso ON auth_contas
WHEN NEW.escopo_acesso = 'so_apps'
 AND EXISTS (SELECT 1 FROM agentes_contas_concessoes WHERE pessoa = NEW.pessoa AND revogada_em IS NULL)
BEGIN
    SELECT RAISE(ABORT, 'conta.so_apps_contas_de_agentes');
END;
