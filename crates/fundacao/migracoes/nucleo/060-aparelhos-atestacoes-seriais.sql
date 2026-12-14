-- Migração 060 em nucleo.db: séries da cadeia de certificados da atestação do aparelho (CADERNO-9
-- CM-27; M1(b) do parecer R1 da atestação Android). Número dado pela coordenação
--  na (059 e eventos 011 são do P11; 061 e eventos 012 ficam com a D1-WIRE).
--
-- `aparelhos_atestacoes.seriais_cadeia`: os números de série dos certificados da cadeia aceita, em
-- hex minúsculo sem zeros à esquerda (a forma da lista de revogação do Google), separados por
-- vírgula, folha primeiro. Com ela o método `aparelho` reconfere a cada uso, contra a lista em
-- cache, se alguma série foi revogada depois do registro (antes só se conferia no registro).
-- `NULL` nas linhas antigas e nos formatos sem cadeia X.509; a linha Android sem séries não
-- confirma Nível 3 (o aparelho atesta de novo).
--
-- Teto do tamanho: até 8 certificados (`CADEIA_MAX_CERTS`) de até 20 bytes de série (RFC 5280), ou
-- seja 8 × 40 dígitos + 7 vírgulas = 327; 400 com folga.
--
-- Sem `IF NOT EXISTS`: coluna ou gatilho já presente aborta (a guarda de forma do executor confere
-- antes do snapshot e adota o banco que já está inteiro na forma desta migração), como na 054.

ALTER TABLE aparelhos_atestacoes ADD COLUMN seriais_cadeia TEXT
    CHECK (seriais_cadeia IS NULL OR length(seriais_cadeia) BETWEEN 1 AND 400);

-- As séries não mudam por UPDATE, como o resto da atestação (`trg_ap_atest_imutavel_upd`, que não
-- dá para estender sem recriar): atestação nova = DELETE + INSERT.
CREATE TRIGGER trg_ap_atest_seriais_imutavel_upd
BEFORE UPDATE OF seriais_cadeia ON aparelhos_atestacoes
BEGIN
    SELECT RAISE(ABORT, 'atestacao.imutavel');
END;
