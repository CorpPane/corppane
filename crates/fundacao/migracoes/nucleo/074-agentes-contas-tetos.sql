-- Migração 074 em nucleo.db: teto do banco para contas de IA sobe para 1000 por provedor (pedido do
-- Leo, "não ter limite de contas"; número e valor da coordenação). Desenho em
-- `docs/contas-compartilhadas.md` (1.6 e F2).
--
-- O limite de uso fica no servidor (`[limites] contas_pessoais_por_provedor` e
-- `contas_time_por_provedor`, padrão igual a este teto). O banco guarda só um teto de segurança
-- contra lista enorme por engano ou script: a quantidade de contas não pesa em memória nem em vagas
-- (isso é de `sessoes_acordadas_max`, do teto de sessões do nó e dos tetos de login, que ficam).
--
-- Só recria os dois gatilhos da 050 com o mesmo nome; nenhuma tabela muda. `DROP TRIGGER IF EXISTS`
-- seguido do CREATE: reaplicar sobre banco já nesta forma não falha e não muda nada.

DROP TRIGGER IF EXISTS trg_ag_contas_teto_pessoal;
CREATE TRIGGER trg_ag_contas_teto_pessoal
BEFORE INSERT ON agentes_contas
WHEN NEW.escopo_conta = 'pessoal'
 AND (SELECT COUNT(*) FROM agentes_contas
       WHERE escopo_conta = 'pessoal' AND dono_pessoa = NEW.dono_pessoa
         AND provedor = NEW.provedor AND ciclo != 'removendo') >= 1000
BEGIN
    SELECT RAISE(ABORT, 'conta.teto_pessoal');
END;

DROP TRIGGER IF EXISTS trg_ag_contas_teto_time;
CREATE TRIGGER trg_ag_contas_teto_time
BEFORE INSERT ON agentes_contas
WHEN NEW.escopo_conta = 'time' AND NEW.tipo != 'sem_conta'
 AND (SELECT COUNT(*) FROM agentes_contas
       WHERE escopo_conta = 'time' AND tipo != 'sem_conta'
         AND provedor = NEW.provedor AND ciclo != 'removendo') >= 1000
BEGIN
    SELECT RAISE(ABORT, 'conta.teto_time');
END;
