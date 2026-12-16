-- Migração 113 em nucleo.db: e-mail inteiro da conta de agente (Leo #104672).
--
-- `identificacao` guarda o rótulo que o nó devolve na conferência da conta (o e-mail da conta no
-- fornecedor), para o dono ver em Configurações › Agentes. Só a projeção da conta
-- (`/api/v1/config/agentes/contas`) devolve o campo, com a mesma visibilidade da
-- `identificacao_mascarada`: dono da conta pessoal e administrador na conta do time. Nenhum evento,
-- auditoria ou rota de limites leva o campo. Fica NULL até a próxima conferência trazer o rótulo.
--
-- Sem `IF NOT EXISTS`: a guarda de forma (`C3-40.1`) confere a sentinela antes de aplicar.

ALTER TABLE agentes_contas ADD COLUMN identificacao TEXT
    CHECK (identificacao IS NULL OR length(identificacao) BETWEEN 1 AND 254);
