-- Migração 103 em nucleo.db: estratégia de ordenação da fila de contas de IA.
-- Slot atribuído pelo integrador (a coordenação): 101 = borda/rede, 102 = reservas da equipe,
-- 103 para `agentes_fila_config.estrategia`.
--
-- Estratégias aceitas:
--   - `renova_primeiro` (padrão — decisão Leo): foca na conta cuja cota renova antes
--                       (semanal futura → 5 h futura → maior uso → fila) para consumir 100% antes da renovação.
--   - `menor_uso`:      menor uso máximo (5 h / semanal).
--   - `ordem_fila`:     segue estritamente a posição manual definida na fila.
--   - `equilibrado`:    conta mais atrás do ritmo da janela primeiro (uso − ritmo), desempatando por menor uso e fila.
--
-- Sem `IF NOT EXISTS`: a guarda de forma (`C3-40.1`) confere a sentinela antes de aplicar.

ALTER TABLE agentes_fila_config ADD COLUMN estrategia TEXT NOT NULL DEFAULT 'renova_primeiro'
    CHECK (estrategia IN ('menor_uso', 'renova_primeiro', 'ordem_fila', 'equilibrado'));
