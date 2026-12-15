-- Migração 106 em nucleo.db: hospedagem por caminho (decisão do Leo nas dúvidas
-- -: sem subdomínio por página, apps e publicados em `https://<host>/<nome>/`).
--
-- NULL (padrão): modo subdomínio, o de antes (`<rótulo>.<dominio_apps>` e
-- `<rótulo>.<dominio_publicados>`). Preenchida: modo caminho, um host só para apps e publicados,
-- distinto do portal; a regra de mesmo site, pai/filho do portal e do host de webhook mora na
-- validação (`validar_hospedagem_por_caminho`). Grava-se só por
-- `servico operar hospedagem configurar --modo caminho --host <host>`, com auditoria.
--
-- Sem `IF NOT EXISTS`: a guarda de forma (`C3-40.1`) confere a sentinela antes de aplicar.

ALTER TABLE hospedagem_config ADD COLUMN host_hospedagem TEXT
    CHECK (host_hospedagem IS NULL OR (
        length(host_hospedagem) BETWEEN 3 AND 253
        AND host_hospedagem = lower(host_hospedagem)
        AND host_hospedagem != dominio_portal
    ));
