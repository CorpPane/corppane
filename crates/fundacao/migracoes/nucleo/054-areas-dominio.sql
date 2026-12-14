-- Migração 054: área no domínio de Drive, Wiki e Memórias (A-3a; decisão do Leo na,
-- 29/11/2026, "A-3 opção b"; achado A-3 da AUDITORIA-ONDA1 da casca de abas). Numeração final
-- : 052 de prompts prontos, 053 reservada à M1-WIRE (clientes nativos, ainda não
-- pousou), 054 esta, 055 dos Servidores Remotos SSH (S2-WIRE). A cadeia oficial aceita o buraco 053.
--
-- Cada dado passa a ter dono de área em `areas` (forma canônica do Caderno 3, migração 049):
-- - `drive_arquivos.area_id`: a área do arquivo (as versões em `drive_versoes` seguem o arquivo);
-- - `wiki_projetos.area_id`: a área do projeto (fontes, ingestões, páginas e revisões seguem o
--   projeto por `projeto_id`);
-- - `memorias.area_id`: a área da memória (deduplicação e disputa só dentro da mesma área).
--
-- `ON DELETE RESTRICT`: área com conteúdo não some apagando o conteúdo junto (arquive a área).
-- A coluna é anulável porque `ALTER TABLE ... ADD COLUMN` com `REFERENCES` exige padrão `NULL`; a
-- linha sem área (dado de um banco que ainda não tinha área nenhuma) só administrador enxerga.
--
-- Dado antigo vai para a área padrão: `trabalho` ativa (a `area_casa` padrão do serviço) ou, se ela
-- não existe, a área ativa mais antiga. A expressão é a mesma de
-- `nucleo_arquivos_eventos::drive::SQL_AREA_PADRAO` (há teste que compara as duas).
--
-- Sem `IF NOT EXISTS`: coluna ou índice já presente aborta (a guarda de forma do executor confere
-- antes do snapshot e adota o banco que já está inteiro na forma desta migração).

ALTER TABLE drive_arquivos ADD COLUMN area_id TEXT REFERENCES areas(id) ON DELETE RESTRICT;
ALTER TABLE wiki_projetos ADD COLUMN area_id TEXT REFERENCES areas(id) ON DELETE RESTRICT;
ALTER TABLE memorias ADD COLUMN area_id TEXT REFERENCES areas(id) ON DELETE RESTRICT;

CREATE INDEX idx_drive_arquivos_area ON drive_arquivos(area_id, apagado_em);
CREATE INDEX idx_wiki_projetos_area ON wiki_projetos(area_id);
CREATE INDEX idx_memorias_area ON memorias(area_id, estado);

UPDATE drive_arquivos SET area_id = COALESCE((SELECT id FROM areas WHERE id = 'trabalho' AND arquivada = 0), (SELECT id FROM areas WHERE arquivada = 0 ORDER BY criado_em, id LIMIT 1)) WHERE area_id IS NULL;
UPDATE wiki_projetos SET area_id = COALESCE((SELECT id FROM areas WHERE id = 'trabalho' AND arquivada = 0), (SELECT id FROM areas WHERE arquivada = 0 ORDER BY criado_em, id LIMIT 1)) WHERE area_id IS NULL;
UPDATE memorias SET area_id = COALESCE((SELECT id FROM areas WHERE id = 'trabalho' AND arquivada = 0), (SELECT id FROM areas WHERE arquivada = 0 ORDER BY criado_em, id LIMIT 1)) WHERE area_id IS NULL;
