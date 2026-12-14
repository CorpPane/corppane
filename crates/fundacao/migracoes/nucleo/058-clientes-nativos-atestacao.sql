-- Migração 058 em nucleo.db: atestação da chave do aparelho e tetos do pareamento
-- (CADERNO-9 CM-9.3, CM-10.1, CM-27, CM-7.2; M1-WIRE-1b-b1).
-- (1) `aparelhos_atestacao_desafios`: o nonce de uso único (120 s) que o aparelho põe dentro da
--     atestação da plataforma. Uma linha por aparelho (pedir outro troca o anterior), então a tabela
--     nunca passa do número de aparelhos.
-- (2) `aparelhos_atestacoes`: a atestação aceita por um verificador de plataforma, uma por aparelho.
--     Guarda a chave atestada (a que assina o Nível 3 pelo método `aparelho`), a proteção dela e se a
--     política da chave exige verificação do usuário: é daqui que sai a verificação do usuário, nunca
--     de booleano do cliente. Sem linha válida, o método `aparelho` recusa.
-- (3) `aparelhos_pareamento_origens`: de que origem (chave de IP, `/32` ou `/64`) saiu cada pedido
--     de pareamento, para o teto de pendentes simultâneos por origem contar por índice, com LIMIT.
-- O teto por conta das falhas contra o código curto (15 / 15 min) usa `auth_tentativas_conta`
-- (`rota_grupo = 'pareamento_15m'`), que a 049 já criou.
-- Número: 058, depois da 057 (o executor só aplica versão > user_version; 053 é buraco permanente).
-- Executa com PRAGMA foreign_keys = ON e recursive_triggers = ON, numa transação só, sob a guarda de
-- forma do C3-40.1. Só cria objetos; nenhuma tabela existente muda de forma.

-- 1. Desafio (nonce) da atestação, uso único, 120 s.
CREATE TABLE IF NOT EXISTS aparelhos_atestacao_desafios (
    aparelho_id     TEXT PRIMARY KEY REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE CASCADE,
    desafio_id      TEXT NOT NULL UNIQUE CHECK (length(desafio_id) = 32),
    nonce_hash      TEXT NOT NULL CHECK (length(nonce_hash) = 64),
    criado_em       INTEGER NOT NULL,
    expira_em       INTEGER NOT NULL,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 120)
);
CREATE INDEX IF NOT EXISTS idx_ap_atest_desafio_expira ON aparelhos_atestacao_desafios(expira_em);

-- 2. Atestação aceita, uma por aparelho.
CREATE TABLE IF NOT EXISTS aparelhos_atestacoes (
    aparelho_id                 TEXT PRIMARY KEY REFERENCES sessoes_dispositivo(aparelho_id) ON DELETE CASCADE,
    pessoa                      TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    formato                     TEXT NOT NULL CHECK (formato IN ('apple_app_attest', 'android_key_attestation', 'windows_tpm')),
    protecao                    TEXT NOT NULL CHECK (protecao IN ('secure_enclave', 'strongbox', 'tee', 'tpm')),
    algoritmo                   TEXT NOT NULL CHECK (algoritmo IN ('ed25519', 'p256')),
    chave_publica               TEXT NOT NULL CHECK (length(chave_publica) BETWEEN 40 AND 200),
    chave_sha256                TEXT NOT NULL CHECK (length(chave_sha256) = 64),
    exige_verificacao_usuario   INTEGER NOT NULL CHECK (exige_verificacao_usuario IN (0, 1)),
    emissor                     TEXT NOT NULL CHECK (length(emissor) BETWEEN 1 AND 128),
    contador                    INTEGER NOT NULL DEFAULT 0 CHECK (contador >= 0),
    verificada_em               INTEGER NOT NULL,
    valida_ate                  INTEGER NOT NULL,
    usada_em                    INTEGER,
    CHECK (valida_ate > verificada_em)
);
CREATE INDEX IF NOT EXISTS idx_ap_atest_pessoa ON aparelhos_atestacoes(pessoa);

-- A atestação só nasce para aparelho ativo da própria pessoa.
CREATE TRIGGER IF NOT EXISTS trg_ap_atest_dono_ins
BEFORE INSERT ON aparelhos_atestacoes
WHEN NOT EXISTS (
    SELECT 1 FROM sessoes_dispositivo
     WHERE aparelho_id = NEW.aparelho_id
       AND pessoa = NEW.pessoa
       AND revogado_em IS NULL
)
BEGIN
    SELECT RAISE(ABORT, 'atestacao.aparelho_invalido');
END;

-- Nada muda de dono, de chave ou de formato por UPDATE (atestação nova = DELETE + INSERT).
CREATE TRIGGER IF NOT EXISTS trg_ap_atest_imutavel_upd
BEFORE UPDATE OF aparelho_id, pessoa, formato, protecao, algoritmo, chave_publica, chave_sha256,
                 exige_verificacao_usuario, emissor, verificada_em, valida_ate
ON aparelhos_atestacoes
BEGIN
    SELECT RAISE(ABORT, 'atestacao.imutavel');
END;

-- O contador de assinaturas da chave atestada só sobe (anti-replay de asserção).
CREATE TRIGGER IF NOT EXISTS trg_ap_atest_contador_monotonico_upd
BEFORE UPDATE OF contador ON aparelhos_atestacoes
WHEN NEW.contador < OLD.contador
BEGIN
    SELECT RAISE(ABORT, 'atestacao.contador_regressivo');
END;

-- 3. Origem de cada pedido de pareamento (teto de pendentes por origem, CM-9.3).
CREATE TABLE IF NOT EXISTS aparelhos_pareamento_origens (
    desafio_id      TEXT PRIMARY KEY REFERENCES aparelhos_pareamento_desafios(desafio_id) ON DELETE CASCADE,
    origem_ip       TEXT NOT NULL CHECK (length(origem_ip) BETWEEN 3 AND 64),
    expira_em       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ap_par_origem ON aparelhos_pareamento_origens(origem_ip, expira_em);
