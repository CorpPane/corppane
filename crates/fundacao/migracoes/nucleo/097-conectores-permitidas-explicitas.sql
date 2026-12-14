-- Migração 097 em nucleo.db: lista `permitidas` dos conectores passa a ser explícita (F0a da frente de
-- plugins,; número dado pela coordenação, antes 063).
--
-- Até aqui `ferramenta_permitida` (crates/conectores/src/conectores.rs) tratava lista vazia como
-- "todas as ferramentas liberadas" (fail-open). Daqui pra frente lista vazia nega tudo e `"*"` é a
-- única forma de liberar todas. Pra ninguém perder acesso calado, os vínculos que hoje caem no
-- "libera tudo" ganham `["*"]` explícito. Caem nesse caso, porque o código lia como lista vazia
-- (`permitidas_de` devolve `[]` quando o JSON não vira `Vec<String>`):
--   - texto que não é JSON válido;
--   - JSON que não é array;
--   - array vazio;
--   - array com algum item que não é texto.
--
-- Depois do acerto dos dados, dois gatilhos impedem que a forma volte a ser ambígua: `permitidas`
-- só entra (INSERT) ou muda (UPDATE) como array JSON de textos. Lista vazia continua aceita (é
-- "nenhuma ferramenta"). O de INSERT é a sentinela desta migração (`SENTINELAS_NUCLEO`).
--
-- O `CASE` evita chamar `json_type`/`json_each` sobre texto inválido (que daria erro). Gatilhos com
-- `IF NOT EXISTS`, como na 057..059: esta migração só cria (não altera tabela), então a guarda de
-- forma decide `Aplicar` e confere antes que gatilho já presente está exatamente nesta forma (senão
-- aborta); o `IF NOT EXISTS` o adota. O `UPDATE` acima é idempotente (só toca forma ambígua).

UPDATE conectores_funcionario
SET permitidas = '["*"]'
WHERE CASE
    WHEN permitidas IS NULL OR json_valid(permitidas) = 0 THEN 1
    WHEN json_type(permitidas) <> 'array' THEN 1
    WHEN json_array_length(permitidas) = 0 THEN 1
    WHEN EXISTS (SELECT 1 FROM json_each(conectores_funcionario.permitidas) WHERE type <> 'text') THEN 1
    ELSE 0
END = 1;

CREATE TRIGGER IF NOT EXISTS trg_conectores_funcionario_permitidas_ins
BEFORE INSERT ON conectores_funcionario
WHEN CASE
    WHEN NEW.permitidas IS NULL OR json_valid(NEW.permitidas) = 0 THEN 1
    WHEN json_type(NEW.permitidas) <> 'array' THEN 1
    WHEN EXISTS (SELECT 1 FROM json_each(NEW.permitidas) WHERE type <> 'text') THEN 1
    ELSE 0
END = 1
BEGIN
    SELECT RAISE(ABORT, 'conectores_funcionario.permitidas: array JSON de textos');
END;

CREATE TRIGGER IF NOT EXISTS trg_conectores_funcionario_permitidas_upd
BEFORE UPDATE OF permitidas ON conectores_funcionario
WHEN CASE
    WHEN NEW.permitidas IS NULL OR json_valid(NEW.permitidas) = 0 THEN 1
    WHEN json_type(NEW.permitidas) <> 'array' THEN 1
    WHEN EXISTS (SELECT 1 FROM json_each(NEW.permitidas) WHERE type <> 'text') THEN 1
    ELSE 0
END = 1
BEGIN
    SELECT RAISE(ABORT, 'conectores_funcionario.permitidas: array JSON de textos');
END;
