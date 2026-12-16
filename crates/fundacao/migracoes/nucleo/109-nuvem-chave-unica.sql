-- Migração 109 em nucleo.db: unicidade de `(destino_id, chave_remota)` em `nuvem_vinculos`
-- para impedir colisão/sobrescrita cruzada entre áreas em destinos compartilhados (#4).
--
-- Antes de criar o índice único, resolve com segurança qualquer duplicata histórica mantendo a
-- linha sincronizada mais recentemente e isolando as deslocadas sob `__conflito_109/<id>/...`
-- com `estado_local = 'erro'` (sem apagar registros nem perder cópia local).
--
-- Idempotente (`IF NOT EXISTS` + `UPDATE` só afeta duplicatas) e compatível com a guarda de forma.

UPDATE nuvem_vinculos
SET chave_remota = substr('__conflito_109/' || id || '/' || chave_remota, 1, 1024),
    estado_local = 'erro',
    ultimo_erro = 'Conflito histórico de chave_remota em destino compartilhado (migração 109).'
WHERE EXISTS (
    SELECT 1
    FROM nuvem_vinculos AS mais_nova
    WHERE mais_nova.destino_id = nuvem_vinculos.destino_id
      AND mais_nova.chave_remota = nuvem_vinculos.chave_remota
      AND (
          mais_nova.sincronizado_em > nuvem_vinculos.sincronizado_em
          OR (
              mais_nova.sincronizado_em = nuvem_vinculos.sincronizado_em
              AND mais_nova.atualizado_em > nuvem_vinculos.atualizado_em
          )
          OR (
              mais_nova.sincronizado_em = nuvem_vinculos.sincronizado_em
              AND mais_nova.atualizado_em = nuvem_vinculos.atualizado_em
              AND mais_nova.rowid > nuvem_vinculos.rowid
          )
      )
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_nuvem_vinculos_destino_chave
    ON nuvem_vinculos(destino_id, chave_remota);
