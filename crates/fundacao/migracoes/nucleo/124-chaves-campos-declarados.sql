-- Migração 124 em nucleo.db: campos declarados pela conversa em pedidos de chave e
-- suporte a credenciais compostas (ex.: usuário + senha + TOTP em login de site ou múltiplos
-- campos em integrações OAuth/API) no cofre (`chaves_pedidos` e `chaves_cofre`).
--
-- Classe A (aditiva): colunas com DEFAULT constante / NULL em tabelas existentes; sem
-- DROP/recreate e sem REFERENCES. Todos os valores ficam cifrados em `campos_enc` (HKDF-v2);
-- `campos_meta_json` guarda apenas metadados sem segredos (chave, rótulo, tipo, sufixo).

ALTER TABLE chaves_pedidos ADD COLUMN tipo TEXT NOT NULL DEFAULT 'api'
    CHECK (tipo IN ('senha', 'env', 'api', 'oauth'));
ALTER TABLE chaves_pedidos ADD COLUMN uso TEXT NOT NULL DEFAULT 'intermediado'
    CHECK (uso IN ('intermediado', 'processo'));
ALTER TABLE chaves_pedidos ADD COLUMN alvos_json TEXT NOT NULL DEFAULT '[]'
    CHECK (json_valid(alvos_json) AND json_type(alvos_json) = 'array'
           AND json_array_length(alvos_json) <= 16);
ALTER TABLE chaves_pedidos ADD COLUMN campos_json TEXT NOT NULL DEFAULT '[]'
    CHECK (json_valid(campos_json) AND json_type(campos_json) = 'array'
           AND json_array_length(campos_json) <= 16);

ALTER TABLE chaves_cofre ADD COLUMN campos_enc TEXT;
ALTER TABLE chaves_cofre ADD COLUMN campos_meta_json TEXT NOT NULL DEFAULT '[]'
    CHECK (json_valid(campos_meta_json) AND json_type(campos_meta_json) = 'array'
           AND json_array_length(campos_meta_json) <= 16);
