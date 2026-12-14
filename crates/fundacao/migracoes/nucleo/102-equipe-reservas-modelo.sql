-- 102: reservas de modelo da equipe (M4 + M5, pedido do Leo; reservada como 062 pela coordenação
-- , 061 no rebase sobre bf3572c, 103 no candidato 3 e 102 sobre a main a56be913
-- (a 101 fica para a rede): produção já está na 94 e o
-- executor só aplica versão > user_version). Três tabelas, nada alterado:
--
-- equipe_aplicacoes: prévia e aplicação em massa pelo benchmark (perfil escolhido na aplicação,
--   filtro por especialidade e por funcionário). A prévia expira (`expira_em`); aplicada, guarda
--   em `itens_json` o antes e o depois de cada funcionário, para desfazer. `dono` é o e-mail de
--   quem fez (só ele aplica a prévia) e `dono_nome` o nome dele na hora; qualquer administrador
--   vê e desfaz a aplicada, e `desfeita_por` / `desfeita_por_nome` guardam o e-mail e o nome de
--   quem desfez.
-- funcionarios_reserva: a lista explícita de um funcionário, na ordem (0 = o modelo em que a
--   conversa nasce; 1..5 = a reserva no limite). `origem` diz se veio da mão (`manual`) ou do
--   benchmark (recalcular ou aplicação em massa, com `perfil` e `aplicacao_id`). Sem linhas, o
--   funcionário segue o benchmark calculado na hora, como antes.
-- conversas_troca_limite: a última troca de modelo ou de conta por limite de cada conversa (M2,
--   ): de/para, contas, motivo, a frase mostrada e quando. Uma linha por conversa (a troca
--   seguinte substitui); a tela da conversa lê daqui a faixa "trocou de modelo" depois de recarregar.

CREATE TABLE IF NOT EXISTS equipe_aplicacoes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    dono        TEXT NOT NULL CHECK (length(dono) BETWEEN 3 AND 254),
    dono_nome   TEXT NOT NULL DEFAULT '' CHECK (length(dono_nome) <= 120),
    perfil      TEXT NOT NULL CHECK (perfil IN ('desempenho', 'custo_beneficio')),
    filtro_json TEXT NOT NULL DEFAULT '{}'
                CHECK (json_valid(filtro_json) AND length(filtro_json) <= 65536),
    itens_json  TEXT NOT NULL DEFAULT '[]'
                CHECK (json_valid(itens_json) AND length(itens_json) <= 4194304),
    estado      TEXT NOT NULL CHECK (estado IN ('previa', 'aplicada', 'desfeita')),
    criada_em   INTEGER NOT NULL,
    expira_em   INTEGER NOT NULL,
    aplicada_em INTEGER,
    desfeita_em INTEGER,
    desfeita_por TEXT NOT NULL DEFAULT '' CHECK (length(desfeita_por) <= 254),
    desfeita_por_nome TEXT NOT NULL DEFAULT '' CHECK (length(desfeita_por_nome) <= 120),
    CHECK ((estado = 'previa') = (aplicada_em IS NULL)),
    CHECK ((estado = 'desfeita') = (desfeita_em IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_equipe_aplicacoes_dono
    ON equipe_aplicacoes(dono, estado, criada_em);

CREATE TABLE IF NOT EXISTS funcionarios_reserva (
    funcionario_id INTEGER NOT NULL REFERENCES funcionarios(id) ON DELETE CASCADE,
    ordem          INTEGER NOT NULL CHECK (ordem BETWEEN 0 AND 5),
    agente         TEXT NOT NULL CHECK (length(agente) BETWEEN 1 AND 32),
    modelo         TEXT NOT NULL CHECK (length(modelo) BETWEEN 1 AND 80),
    esforco        TEXT NOT NULL DEFAULT '' CHECK (length(esforco) <= 24),
    origem         TEXT NOT NULL CHECK (origem IN ('manual', 'benchmark')),
    perfil         TEXT NOT NULL DEFAULT ''
                   CHECK (perfil IN ('', 'desempenho', 'custo_beneficio')),
    aplicacao_id   INTEGER REFERENCES equipe_aplicacoes(id) ON DELETE SET NULL,
    atualizado_em  INTEGER NOT NULL,
    PRIMARY KEY (funcionario_id, ordem),
    CHECK (origem = 'benchmark' OR (perfil = '' AND aplicacao_id IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_funcionarios_reserva_aplicacao
    ON funcionarios_reserva(aplicacao_id);

CREATE TABLE IF NOT EXISTS conversas_troca_limite (
    conversa_id INTEGER PRIMARY KEY REFERENCES conversas(id) ON DELETE CASCADE,
    agente      TEXT NOT NULL CHECK (length(agente) BETWEEN 1 AND 32),
    de_modelo   TEXT NOT NULL DEFAULT '' CHECK (length(de_modelo) <= 80),
    para_modelo TEXT NOT NULL DEFAULT '' CHECK (length(para_modelo) <= 80),
    de_conta    TEXT NOT NULL DEFAULT '' CHECK (length(de_conta) <= 64),
    para_conta  TEXT NOT NULL DEFAULT '' CHECK (length(para_conta) <= 64),
    motivo      TEXT NOT NULL DEFAULT '' CHECK (length(motivo) <= 40),
    detalhe     TEXT NOT NULL DEFAULT '' CHECK (length(detalhe) <= 400),
    em          INTEGER NOT NULL
);
