-- Migração 119 em nucleo.db: remove o limite de 10 minutos (600 s) nos pedidos S-24
-- (`servidores_ssh_pedidos_s24`), afrouxando o CHECK de `vence_em` para até 10 anos
-- (`315360000` s) para que pedidos aguardando aprovação humana não vençam em 10 min.
--
-- A 055 cria `servidores_ssh_pedidos_s24` com `CHECK (vence_em > criado_em AND vence_em <= criado_em + 600)`.
-- Como a mudança apenas afrouxa o CHECK (toda linha existente segue válida), aplica-se o mesmo
-- procedimento documentado pelo SQLite e adotado na 116 (`PRAGMA writable_schema`), sem derrubar
-- gatilhos ou índices. Num banco real quem aplica é `aplicar_migracao_119` em
-- `crates/fundacao/src/banco.rs`, com checagem prévia do DDL, bump de `schema_version` e
-- `PRAGMA integrity_check` na mesma transação. O teste `sql_da_119_diz_o_mesmo_que_o_executor`
-- amarra este SQL aos literais do executor.

PRAGMA writable_schema = ON;

UPDATE sqlite_master
   SET sql = replace(
         sql,
         'vence_em > criado_em AND vence_em <= criado_em + 600',
         'vence_em > criado_em AND vence_em <= criado_em + 315360000')
 WHERE type = 'table'
   AND name = 'servidores_ssh_pedidos_s24';

-- `RESET` desliga o `writable_schema` e faz a conexão reler o esquema do arquivo.
PRAGMA writable_schema = RESET;
