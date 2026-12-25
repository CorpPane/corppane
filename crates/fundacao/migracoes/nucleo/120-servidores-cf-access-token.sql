-- Migração 120 em nucleo.db: suporte opcional a Cloudflare Access Service Token no cofre
-- para servidores SSH com transporte `cloudflared_access`.
--
-- A coluna `cf_access_token_cofre_id` guarda apenas o identificador opaco de um segredo local
-- (`chaves_cofre.id`, `ON DELETE RESTRICT`), jamais o `client_id` nem o `client_secret` em texto
-- plano. Servidores sem Service Token (incluindo todos os pré-existentes) permanecem com `NULL`.
--
-- Sem `IF NOT EXISTS` no `ALTER TABLE`: a guarda de forma (`C3-40.1`) confere a sentinela antes
-- de aplicar.

ALTER TABLE servidores_ssh
    ADD COLUMN cf_access_token_cofre_id TEXT REFERENCES chaves_cofre(id) ON DELETE RESTRICT
    CHECK (
        cf_access_token_cofre_id IS NULL
        OR (
            length(cf_access_token_cofre_id) BETWEEN 1 AND 128
            AND instr(cf_access_token_cofre_id, ' ') = 0
            AND instr(cf_access_token_cofre_id, char(9)) = 0
            AND instr(cf_access_token_cofre_id, char(10)) = 0
            AND instr(cf_access_token_cofre_id, char(13)) = 0
            AND cf_access_token_cofre_id NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
        )
    );

CREATE INDEX IF NOT EXISTS idx_servidores_ssh_cf_access
    ON servidores_ssh(cf_access_token_cofre_id)
    WHERE cf_access_token_cofre_id IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_srv_cf_access_transporte_ins
BEFORE INSERT ON servidores_ssh
WHEN NEW.cf_access_token_cofre_id IS NOT NULL
 AND NEW.transporte != 'cloudflared_access'
BEGIN
    SELECT RAISE(ABORT, 'servidor.cf_access_token_so_cloudflared');
END;

CREATE TRIGGER IF NOT EXISTS trg_srv_cf_access_transporte_upd
BEFORE UPDATE OF transporte, cf_access_token_cofre_id ON servidores_ssh
WHEN NEW.cf_access_token_cofre_id IS NOT NULL
 AND NEW.transporte != 'cloudflared_access'
BEGIN
    SELECT RAISE(ABORT, 'servidor.cf_access_token_so_cloudflared');
END;
