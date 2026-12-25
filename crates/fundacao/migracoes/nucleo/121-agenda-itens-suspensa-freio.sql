-- Migração 120 em nucleo.db: aceita `suspensa_por = 'freio'` em `agenda_itens` para que o freio
-- de falhas seguidas pause a rotina com recuo automático (+1 h, +6 h, +24 h) em vez de gravar
-- `'manual'` (indistinguível de desligada à mão).
--
-- A 050 cria `agenda_itens` com:
--   CHECK (suspensa_por IN ('', 'conta_suspensa', 'conta_so_apps', 'manual',
--                           'erro_aprovacao', 'area_arquivada', 'sem_acesso_area'))
-- Como a mudança apenas afrouxa o CHECK (toda linha existente segue válida), aplica-se o mesmo
-- procedimento documentado pelo SQLite e adotado nas migrações 116 e 119 (`PRAGMA writable_schema`),
-- sem derrubar índices, chaves estrangeiras nem gatilhos. Num banco real quem aplica é
-- `aplicar_migracao_120` em `crates/fundacao/src/banco.rs`, com checagem prévia do DDL, bump de
-- `schema_version` e `PRAGMA integrity_check` na mesma transação. O teste
-- `sql_da_120_diz_o_mesmo_que_o_executor` amarra este SQL aos literais do executor.
-- Repetir a troca é idempotente: o trecho novo não contém o trecho antigo.

PRAGMA writable_schema = ON;

UPDATE sqlite_master
   SET sql = replace(
         sql,
         '''erro_aprovacao'', ''area_arquivada'', ''sem_acesso_area''',
         '''erro_aprovacao'', ''area_arquivada'', ''freio'', ''sem_acesso_area''')
 WHERE type = 'table'
   AND name = 'agenda_itens';

-- `RESET` desliga o `writable_schema` e faz a conexão reler o esquema do arquivo.
PRAGMA writable_schema = RESET;
