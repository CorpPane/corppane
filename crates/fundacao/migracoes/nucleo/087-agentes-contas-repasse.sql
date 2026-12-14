-- Migração 087 em nucleo.db: perfil de repasse para quem recebe uma conta de chave de API
-- compartilhada (pedido do Leo; número da coordenação, após 084–086 do cofre na main). Desenho em
-- `docs/contas-compartilhadas.md` (2.9, F8).
--
-- Quem recebe (B) usa a conta pessoal de A sem que a chave vá para o nó de B: o agente de B fala com
-- um ouvinte local do motor, e o servidor põe a chave e repassa ao fornecedor. No nó de B fica só um
-- perfil sem credencial, com o endereço do ouvinte.
--
-- Diferença do plano (2.9): o plano dizia que `agentes_contas_perfis.origem` ganharia 'repasse'. O
-- SQLite não altera CHECK sem recriar a tabela, e recriar `agentes_contas_perfis` levaria junto os oito
-- gatilhos da 050 e as visões e gatilhos de outras tabelas que a citam. Em vez disso:
-- - o perfil de repasse usa a origem que já existe, `sem_credencial` (o nó de B não guarda credencial
--   nenhuma, que é o que a origem diz);
-- - a marca de repasse é uma tabela nova, `agentes_contas_perfis_repasse`, uma linha por (conta, nó)
--   ligada à concessão que a autoriza. Ela nasce ANTES do perfil, e é ela que abre os dois caminhos
--   novos nos gatilhos da 050.
--
-- O que muda:
-- - `trg_ag_perfis_isolamento` (050) é recriado com um segundo caminho, só para
--   `origem = 'sem_credencial'` com marca de repasse cuja concessão está viva e é do dono do nó. O
--   caminho de hoje (mantenedor) não muda.
-- - `trg_ag_perfis_origem_coerente` (050) é recriado com um ramo a mais: conta `chave_api` com
--   perfil `sem_credencial` só com marca de repasse. Os ramos de hoje não mudam.
-- - Revogar a concessão marca `removendo` nos perfis de repasse dela (o encerramento da sessão viva
--   e o cancelamento dos repasses em curso são do servidor, F6).
--
-- `IF NOT EXISTS` em todo objeto novo, e `DROP TRIGGER IF EXISTS` antes dos dois gatilhos
-- recriados: reaplicar sobre banco já nesta forma não falha e não muda nada.

CREATE TABLE IF NOT EXISTS agentes_contas_perfis_repasse (
    conta_id            TEXT NOT NULL REFERENCES agentes_contas(conta_id) ON DELETE CASCADE,
    no_id               TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    concessao_id        TEXT NOT NULL REFERENCES agentes_contas_concessoes(concessao_id) ON DELETE CASCADE,
    criado_em           INTEGER NOT NULL,
    PRIMARY KEY (conta_id, no_id)
);
CREATE INDEX IF NOT EXISTS idx_ag_perfis_repasse_concessao
    ON agentes_contas_perfis_repasse(concessao_id);

-- A marca só nasce para conta de chave de API com concessão viva dela para o dono do nó, em nó não
-- revogado.
CREATE TRIGGER IF NOT EXISTS trg_ag_perfis_repasse_valida_ins
BEFORE INSERT ON agentes_contas_perfis_repasse
WHEN NOT EXISTS (
    SELECT 1
      FROM agentes_contas_concessoes k
      JOIN agentes_contas c ON c.conta_id = k.conta_id
      JOIN nos_usuarios_so n ON n.no_id = NEW.no_id
     WHERE k.concessao_id = NEW.concessao_id
       AND k.conta_id = NEW.conta_id
       AND k.revogada_em IS NULL
       AND (k.expira_em IS NULL OR k.expira_em > NEW.criado_em)
       AND k.pessoa = n.dono_pessoa
       AND n.revogado_em IS NULL
       AND c.tipo = 'chave_api'
       AND c.ciclo = 'vigente'
)
BEGIN
    SELECT RAISE(ABORT, 'repasse.sem_alcance');
END;

-- A marca não muda: concessão nova é marca nova (a do perfil antigo some com o perfil removido).
CREATE TRIGGER IF NOT EXISTS trg_ag_perfis_repasse_imutavel
BEFORE UPDATE ON agentes_contas_perfis_repasse
BEGIN
    SELECT RAISE(ABORT, 'repasse.marca_imutavel');
END;

-- Perfil apagado (o nó confirmou a remoção) leva a marca junto, para uma concessão nova poder
-- marcar o mesmo (conta, nó).
CREATE TRIGGER IF NOT EXISTS trg_ag_perfis_repasse_some
AFTER DELETE ON agentes_contas_perfis
BEGIN
    DELETE FROM agentes_contas_perfis_repasse
     WHERE conta_id = OLD.conta_id AND no_id = OLD.no_id;
END;

-- Revogar a concessão (dono, quem recebeu, administrador, prazo, pessoa que saiu, conta removida)
-- tira o perfil de repasse do ar na mesma transação.
CREATE TRIGGER IF NOT EXISTS trg_ag_concessoes_revogada_repasse
AFTER UPDATE OF revogada_em ON agentes_contas_concessoes
WHEN NEW.revogada_em IS NOT NULL AND OLD.revogada_em IS NULL
BEGIN
    UPDATE agentes_contas_perfis
       SET estado_local = 'removendo', motivo_local = 'concessao_revogada',
           atualizado_em = NEW.revogada_em
     WHERE estado_local != 'removendo'
       AND origem = 'sem_credencial'
       AND EXISTS (
            SELECT 1 FROM agentes_contas_perfis_repasse r
             WHERE r.concessao_id = NEW.concessao_id
               AND r.conta_id = agentes_contas_perfis.conta_id
               AND r.no_id = agentes_contas_perfis.no_id
       );
END;

-- 050, recriado: o caminho do mantenedor fica como era; o segundo caminho é só o de repasse.
DROP TRIGGER IF EXISTS trg_ag_perfis_isolamento;
CREATE TRIGGER trg_ag_perfis_isolamento
BEFORE INSERT ON agentes_contas_perfis
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN agentes_contas_mantenedores m ON m.pessoa = n.dono_pessoa AND m.conta_id = NEW.conta_id
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
)
AND NOT (
    NEW.origem = 'sem_credencial'
    AND EXISTS (
        SELECT 1
          FROM agentes_contas_perfis_repasse r
          JOIN agentes_contas_concessoes k ON k.concessao_id = r.concessao_id
          JOIN nos_usuarios_so n ON n.no_id = r.no_id
         WHERE r.conta_id = NEW.conta_id
           AND r.no_id = NEW.no_id
           AND k.conta_id = NEW.conta_id
           AND k.revogada_em IS NULL
           AND (k.expira_em IS NULL OR k.expira_em > NEW.criado_em)
           AND k.pessoa = n.dono_pessoa
           AND n.revogado_em IS NULL
    )
)
BEGIN
    SELECT RAISE(ABORT, 'perfil.isolamento_no');
END;

-- 050, recriado: os três ramos de hoje ficam; o quarto é o perfil de repasse.
DROP TRIGGER IF EXISTS trg_ag_perfis_origem_coerente;
CREATE TRIGGER trg_ag_perfis_origem_coerente
BEFORE INSERT ON agentes_contas_perfis
WHEN NOT EXISTS (
    SELECT 1 FROM agentes_contas c
     WHERE c.conta_id = NEW.conta_id
       AND ((c.tipo = 'chave_api' AND NEW.origem = 'chave_do_cofre')
         OR (c.tipo = 'sem_conta' AND NEW.origem = 'sem_credencial')
         OR (c.tipo IN ('login_assinatura', 'token_longo')
             AND NEW.origem IN ('login_conduzido', 'login_terminal', 'importado_pasta', 'adotado_local'))
         OR (c.tipo = 'chave_api' AND NEW.origem = 'sem_credencial'
             AND EXISTS (SELECT 1 FROM agentes_contas_perfis_repasse r
                          WHERE r.conta_id = NEW.conta_id AND r.no_id = NEW.no_id)))
)
BEGIN
    SELECT RAISE(ABORT, 'perfil.origem_incoerente');
END;
