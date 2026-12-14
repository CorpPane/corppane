-- Migração 068 em nucleo.db: preferência "Onde roda" de cada pessoa em cada área (fatia D3,
-- `docs/distribuicao-entre-nos.md` 3.7). Número dado pela coordenação.
--
-- `distribuicao_preferencias`: uma linha por (pessoa, área), só se a pessoa escolheu algo; sem
-- linha vale o padrão (`auto`, sem nó de casa, sem nós alheios).
-- - `modo`: `auto` (decisão do servidor), `fixo` (sempre `no_fixo`) ou `so_este` (como `fixo`, e
--   também sem sucessão nem subchat em outro nó);
-- - `no_casa`: nó preferido da pessoa na área, no automático (afinidade "casa");
-- - `incluir_autorizados`: aceita redistribuição para nós em que a pessoa é só autorizada.
--
-- Regras no banco: o nó fixado e o de casa têm de estar ligados à área (`nos_areas`) e a pessoa tem
-- de poder usá-los (dona ou autorizada). Desligar um nó da área tira o "casa" que apontava para ele;
-- o "fixo" fica, e a decisão recusa com `fixado_inelegivel` até a pessoa escolher de novo (a tela
-- mostra o motivo; o servidor não muda a escolha dela sozinho).
--
-- O "Onde roda" por conversa e por rotina (colunas em `conversas` e `agenda_itens`) fica para as
-- fatias D7/D8, que as usam.
--
-- Só cria objetos, todos com `IF NOT EXISTS`: banco que já tem a forma desta migração (por exemplo, o
-- esquema atual com `user_version` rebaixado) é adotado sem erro; a guarda de forma do executor
-- confere antes que todo objeto já presente está exatamente na forma daqui.

CREATE TABLE IF NOT EXISTS distribuicao_preferencias (
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    modo                TEXT NOT NULL DEFAULT 'auto' CHECK (modo IN ('auto', 'fixo', 'so_este')),
    no_fixo             TEXT CHECK (no_fixo IS NULL OR length(no_fixo) BETWEEN 1 AND 128),
    no_casa             TEXT CHECK (no_casa IS NULL OR length(no_casa) BETWEEN 1 AND 128),
    incluir_autorizados INTEGER NOT NULL DEFAULT 0 CHECK (incluir_autorizados IN (0, 1)),
    atualizado_em       INTEGER NOT NULL,
    PRIMARY KEY (pessoa, area_id),
    CHECK ((modo = 'auto') = (no_fixo IS NULL))
);

-- Nó fixado ou de casa: ligado à área e utilizável pela pessoa.
CREATE TRIGGER IF NOT EXISTS trg_dist_pref_nos_validos_ins
BEFORE INSERT ON distribuicao_preferencias
WHEN (NEW.no_fixo IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM nos_areas na JOIN nos_usuarios_so n ON n.no_id = na.no_id
         WHERE na.no_id = NEW.no_fixo AND na.area_id = NEW.area_id AND n.revogado_em IS NULL
           AND (n.dono_pessoa = NEW.pessoa OR EXISTS (
                SELECT 1 FROM nos_autorizados_so a WHERE a.no_id = n.no_id AND a.pessoa = NEW.pessoa))))
  OR (NEW.no_casa IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM nos_areas na JOIN nos_usuarios_so n ON n.no_id = na.no_id
         WHERE na.no_id = NEW.no_casa AND na.area_id = NEW.area_id AND n.revogado_em IS NULL
           AND (n.dono_pessoa = NEW.pessoa OR EXISTS (
                SELECT 1 FROM nos_autorizados_so a WHERE a.no_id = n.no_id AND a.pessoa = NEW.pessoa))))
BEGIN
    SELECT RAISE(ABORT, 'dist_pref.no_invalido');
END;

CREATE TRIGGER IF NOT EXISTS trg_dist_pref_nos_validos_upd
BEFORE UPDATE OF no_fixo, no_casa, pessoa, area_id ON distribuicao_preferencias
WHEN (NEW.no_fixo IS NOT NULL AND NEW.no_fixo IS NOT OLD.no_fixo AND NOT EXISTS (
        SELECT 1 FROM nos_areas na JOIN nos_usuarios_so n ON n.no_id = na.no_id
         WHERE na.no_id = NEW.no_fixo AND na.area_id = NEW.area_id AND n.revogado_em IS NULL
           AND (n.dono_pessoa = NEW.pessoa OR EXISTS (
                SELECT 1 FROM nos_autorizados_so a WHERE a.no_id = n.no_id AND a.pessoa = NEW.pessoa))))
  OR (NEW.no_casa IS NOT NULL AND NEW.no_casa IS NOT OLD.no_casa AND NOT EXISTS (
        SELECT 1 FROM nos_areas na JOIN nos_usuarios_so n ON n.no_id = na.no_id
         WHERE na.no_id = NEW.no_casa AND na.area_id = NEW.area_id AND n.revogado_em IS NULL
           AND (n.dono_pessoa = NEW.pessoa OR EXISTS (
                SELECT 1 FROM nos_autorizados_so a WHERE a.no_id = n.no_id AND a.pessoa = NEW.pessoa))))
  OR NEW.pessoa IS NOT OLD.pessoa
  OR NEW.area_id IS NOT OLD.area_id
BEGIN
    SELECT RAISE(ABORT, 'dist_pref.no_invalido');
END;

-- Nó desligado da área: sai como "casa" de quem o tinha.
CREATE TRIGGER IF NOT EXISTS trg_dist_pref_casa_desligada
AFTER DELETE ON nos_areas
BEGIN
    UPDATE distribuicao_preferencias
       SET no_casa = NULL
     WHERE area_id = OLD.area_id AND no_casa = OLD.no_id;
END;
