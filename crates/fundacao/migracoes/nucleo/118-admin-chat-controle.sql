-- Fila S-24 genérica de alterações administrativas pedidas pelo chat/Caixa (Fase 1).
CREATE TABLE IF NOT EXISTS admin_chat_pedidos (
    id TEXT PRIMARY KEY,
    dominio TEXT NOT NULL,
    acao TEXT NOT NULL,
    titulo TEXT NOT NULL,
    previa TEXT NOT NULL,
    parametros_json TEXT NOT NULL DEFAULT '{}',
    carga_cifrada TEXT NOT NULL,
    resumo_hmac TEXT NOT NULL,
    solicitante_email TEXT NOT NULL,
    solicitante_pessoa TEXT NOT NULL,
    agente TEXT NOT NULL DEFAULT '',
    conversa_id INTEGER,
    area_trabalho TEXT NOT NULL DEFAULT '',
    estado TEXT NOT NULL DEFAULT 'pendente'
        CHECK (estado IN ('pendente', 'aprovado', 'negado', 'expirado', 'erro')),
    criado_em INTEGER NOT NULL,
    vence_em INTEGER NOT NULL,
    decidido_em INTEGER,
    decidido_por TEXT,
    motivo_negacao TEXT,
    resultado_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_admin_chat_pedidos_pendentes
    ON admin_chat_pedidos (solicitante_email, estado, criado_em DESC);
