-- Migração 116 em nucleo.db: aceita o provedor `deepseek` (DeepSeek Harness) nas contas de agentes.
--
-- Sete tabelas da 050 trazem `CHECK (provedor IN ('claude', 'codex', 'grok', 'opencode',
-- 'antigravity', 'gemini'))`: `agentes_contas`, `agentes_provedores_nos`, `agentes_contas_regras`,
-- `agentes_contas_padrao`, `agentes_contas_conversas`, `agentes_contas_logins` e
-- `agentes_consumo_diario`. Reconstruí-las derrubaria as dezenas de gatilhos, índices e visões que
-- dependem delas e as chaves estrangeiras que apontam para `agentes_contas`. Como a mudança só
-- afrouxa o CHECK (toda linha que existe continua válida), troca-se o texto do CHECK em
-- `sqlite_master` pelo procedimento que o SQLite documenta para isso (ALTER TABLE, "Making Other
-- Kinds Of Table Schema Changes"), sem reconstruir nada.
--
-- Num banco de verdade quem aplica é o código (`aplicar_migracao_116`, em
-- `crates/fundacao/src/banco.rs`): confere o CHECK de cada tabela antes de trocar (recusa tabela
-- ausente ou com CHECK diferente do da 050), sobe o `schema_version` (as outras conexões releem o
-- esquema) e roda o `integrity_check`, tudo numa transação só. O SQL abaixo faz a mesma troca de
-- texto para quem executa só o arquivo: o banco rascunho da guarda de forma, que monta o esquema
-- oficial rodando o SQL de cada migração em ordem, e o `sqlite3` à mão (o shell liga o modo
-- defensivo e só deixa o `writable_schema` valer com `sqlite3 -unsafe-testing`). Sem ele a forma
-- final oficial ficaria com o CHECK antigo e um banco já migrado, de `user_version` rebaixado,
-- seria recusado como "forma divergente" quando a 113 (`ALTER TABLE agentes_contas`) fosse
-- reavaliada. Repetir a troca é inofensivo: o CHECK novo não contém o texto do antigo.
-- Quem mudar os literais abaixo muda também `CHECK_PROVEDOR_ANTES_116` e `CHECK_PROVEDOR_DEPOIS_116`
-- no `banco.rs` (um teste de lá confere que os dois lados dizem a mesma coisa).

PRAGMA writable_schema = ON;

UPDATE sqlite_master
   SET sql = replace(
         sql,
         'provedor IN (''claude'', ''codex'', ''grok'', ''opencode'', ''antigravity'', ''gemini'')',
         'provedor IN (''claude'', ''codex'', ''grok'', ''opencode'', ''antigravity'', ''gemini'', ''deepseek'')')
 WHERE type = 'table'
   AND name IN ('agentes_contas', 'agentes_provedores_nos', 'agentes_contas_regras',
                'agentes_contas_padrao', 'agentes_contas_conversas', 'agentes_contas_logins',
                'agentes_consumo_diario');

-- `RESET` desliga o `writable_schema` e faz a conexão reler o esquema do arquivo.
PRAGMA writable_schema = RESET;
