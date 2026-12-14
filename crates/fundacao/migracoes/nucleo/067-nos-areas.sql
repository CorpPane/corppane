-- Migração 067 em nucleo.db: vínculo de um nó com uma área, para a distribuição de trabalho entre
-- nós (fatia D3, `docs/distribuicao-entre-nos.md` 3.3, 3.6 e 4). Número dado pela coordenação
-- (061 reservas, 062 D1-WIRE e 063..066 plugins já têm dono).
--
-- `nos_areas`: o dono do nó liga o nó a uma área e diz onde fica, naquela máquina, a raiz da área
-- (`raiz_no`, caminho absoluto do nó). Só nó ligado recebe trabalho **redistribuído** da área; nó
-- sem linha nenhuma continua valendo para o próprio dono como hoje (3.8). `teto_sessoes`: teto de
-- sessões da área neste nó (nulo = sem teto extra).
--
-- Regras no banco (falha fechada, a rota confere antes e o gatilho garante):
-- - só nó ativo (`revogado_em IS NULL`) e só o dono do nó liga (`ligado_por = dono_pessoa`), em
--   área que existe e não está arquivada;
-- - `no_id`, `area_id` e `ligado_por` não mudam por UPDATE (desligar = DELETE);
-- - nó revogado, nó que troca de dono e área arquivada desligam tudo o que tinham.
--
-- Só cria objetos, todos com `IF NOT EXISTS`: banco que já tem a forma desta migração (por exemplo, o
-- esquema atual com `user_version` rebaixado) é adotado sem erro; a guarda de forma do executor
-- confere antes que todo objeto já presente está exatamente na forma daqui.

CREATE TABLE IF NOT EXISTS nos_areas (
    no_id           TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    area_id         TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    raiz_no         TEXT NOT NULL
                    CHECK (length(raiz_no) BETWEEN 2 AND 1024
                           AND (substr(raiz_no, 1, 1) = '/' OR raiz_no GLOB '[A-Za-z]:[\/]*')
                           AND instr(raiz_no, '/../') = 0 AND substr(raiz_no, -3) != '/..'
                           AND instr(raiz_no, char(0)) = 0),
    teto_sessoes    INTEGER CHECK (teto_sessoes IS NULL OR teto_sessoes BETWEEN 1 AND 1000),
    ligado_por      TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    ligado_em       INTEGER NOT NULL,
    atualizado_em   INTEGER NOT NULL CHECK (atualizado_em >= ligado_em),
    PRIMARY KEY (no_id, area_id)
);
CREATE INDEX IF NOT EXISTS idx_nos_areas_area ON nos_areas(area_id);

CREATE TRIGGER IF NOT EXISTS trg_nos_areas_dono_ativo_ins
BEFORE INSERT ON nos_areas
WHEN NOT EXISTS (
    SELECT 1 FROM nos_usuarios_so n
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND n.dono_pessoa = NEW.ligado_por
)
BEGIN
    SELECT RAISE(ABORT, 'no_area.so_dono_de_no_ativo');
END;

CREATE TRIGGER IF NOT EXISTS trg_nos_areas_area_ativa_ins
BEFORE INSERT ON nos_areas
WHEN NOT EXISTS (SELECT 1 FROM areas a WHERE a.id = NEW.area_id AND a.arquivada = 0)
BEGIN
    SELECT RAISE(ABORT, 'no_area.area_inativa');
END;

CREATE TRIGGER IF NOT EXISTS trg_nos_areas_imutavel_upd
BEFORE UPDATE OF no_id, area_id, ligado_por, ligado_em ON nos_areas
WHEN NEW.no_id IS NOT OLD.no_id
  OR NEW.area_id IS NOT OLD.area_id
  OR NEW.ligado_por IS NOT OLD.ligado_por
  OR NEW.ligado_em IS NOT OLD.ligado_em
BEGIN
    SELECT RAISE(ABORT, 'no_area.imutavel');
END;

CREATE TRIGGER IF NOT EXISTS trg_nos_areas_desliga_no_revogado
AFTER UPDATE OF revogado_em ON nos_usuarios_so
WHEN NEW.revogado_em IS NOT NULL
BEGIN
    DELETE FROM nos_areas WHERE no_id = NEW.no_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_nos_areas_desliga_dono_trocado
AFTER UPDATE OF dono_pessoa ON nos_usuarios_so
WHEN NEW.dono_pessoa IS NOT OLD.dono_pessoa
BEGIN
    DELETE FROM nos_areas WHERE no_id = NEW.no_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_nos_areas_desliga_area_arquivada
AFTER UPDATE OF arquivada ON areas
WHEN NEW.arquivada = 1
BEGIN
    DELETE FROM nos_areas WHERE area_id = NEW.id;
END;
