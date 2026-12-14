-- Migração 105 em nucleo.db: opção explícita `hospedagem_config.mesmo_site_aceito` (decisão
-- do Leo na: portal, apps e publicados no mesmo eTLD+1, exemplo.com).
--
-- Desligada por padrão (0): a validação dos domínios segue recusando portal, apps e publicados no
-- mesmo eTLD+1. Ligada (1): aceita o mesmo eTLD+1 só se os três hosts forem irmãos (mesmo pai,
-- nenhum é pai ou filho de outro), e o portal endurece (só `__Host-`, mutação de origem irmã dá 403).
-- Liga-se só por `servico operar hospedagem configurar ... --mesmo-site-aceito`, com auditoria.
--
-- Sem `IF NOT EXISTS`: a guarda de forma (`C3-40.1`) confere a sentinela antes de aplicar.

ALTER TABLE hospedagem_config ADD COLUMN mesmo_site_aceito INTEGER NOT NULL DEFAULT 0
    CHECK (mesmo_site_aceito IN (0, 1));
