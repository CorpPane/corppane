-- Migração 048: Áreas reais de trabalho (PS-A1, PS-C1) e tabela de reconciliação
-- de identidade entre a casca (`Conta.pessoa`) e o domínio N2 (`pessoas.email`/`usuario`).
-- Mantida em arquivo isolado para evolução limpa da versão de esquema.

CREATE TABLE IF NOT EXISTS areas (
    id TEXT PRIMARY KEY NOT NULL,
    nome TEXT NOT NULL,
    descricao TEXT NOT NULL DEFAULT '',
    caminho TEXT NOT NULL UNIQUE,
    cor TEXT NOT NULL DEFAULT 'azul',
    origem TEXT NOT NULL DEFAULT 'pasta_existente',
    arquivada INTEGER NOT NULL DEFAULT 0,
    arquivada_em INTEGER,
    etag TEXT NOT NULL,
    criada_por TEXT NOT NULL DEFAULT '',
    criada_em INTEGER NOT NULL,
    atualizada_em INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS areas_membros (
    area_id TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    pessoa TEXT NOT NULL,
    papel_area TEXT NOT NULL DEFAULT 'operador',
    adicionado_em INTEGER NOT NULL,
    PRIMARY KEY (area_id, pessoa)
);

CREATE INDEX IF NOT EXISTS idx_areas_membros_pessoa ON areas_membros(pessoa);

-- C-B1: uma conta da casca por linha e um e-mail do domínio por linha. Os valores
-- chegam já em minúsculas (`--mapear-pessoa` e `registrar_identidade` normalizam),
-- então o `UNIQUE` vale sem `lower()`. Dois apelidos da mesma pessoa não cabem aqui.
CREATE TABLE IF NOT EXISTS pessoa_identidades (
    pessoa_casca TEXT PRIMARY KEY NOT NULL,
    email TEXT NOT NULL,
    usuario TEXT NOT NULL DEFAULT '',
    atualizado_em INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pessoa_identidades_email ON pessoa_identidades(email);

-- C-B9: consultas das rotas quentes sem varredura (provado por EXPLAIN QUERY PLAN no
-- teste `onda1_regressao::c_b9_consultas_sem_varredura`).
-- `GET /api/v1/sessao-web/atual` e `GET /api/orq/por-ti/resumo`: dúvidas abertas por área.
CREATE INDEX IF NOT EXISTS idx_duvidas_email_estado_area ON duvidas(email, estado, area_trabalho);
-- `GET /api/orq/equipe/trocas`: as trocas da pessoa, das mais novas.
CREATE INDEX IF NOT EXISTS idx_trocas_email_id ON trocas(email, id);
-- Token anterior do nó desktop (janela de troca de token): `token_hash = ? OR token_anterior_hash = ?`.
CREATE INDEX IF NOT EXISTS idx_desktop_nos_token_anterior ON desktop_nos(token_anterior_hash);
