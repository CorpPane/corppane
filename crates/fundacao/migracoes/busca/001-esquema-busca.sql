-- Migração 001: índices FTS5 reconstruíveis de busca.db (fora do backup de estado)

CREATE VIRTUAL TABLE IF NOT EXISTS memorias_fts USING fts5(
  memoria_id UNINDEXED,
  escopo UNINDEXED,
  escopo_id UNINDEXED,
  titulo,
  conteudo,
  tokenize='unicode61 remove_diacritics 2'
);

CREATE VIRTUAL TABLE IF NOT EXISTS wiki_paginas_fts USING fts5(
  pagina_id UNINDEXED,
  projeto_id UNINDEXED,
  caminho UNINDEXED,
  titulo,
  resumo,
  tags_json,
  conteudo,
  tokenize='unicode61 remove_diacritics 2'
);

CREATE VIRTUAL TABLE IF NOT EXISTS conversas_fts USING fts5(
  conversa_id UNINDEXED,
  email UNINDEXED,
  area UNINDEXED,
  titulo,
  resumo,
  inicio,
  tokenize='unicode61 remove_diacritics 2'
);
