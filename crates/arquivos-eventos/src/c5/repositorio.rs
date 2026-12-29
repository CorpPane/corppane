//! Camada de persistência SQLite (`sqlx`) tipada e atômica do `CADERNO-5` v1.3 (§8 · `C5-45`):
//! - Armazenamento exclusivo em `nucleo.db` e `eventos.db` (zero `redb`, leitura exclusivamente
//!   tipada via `sqlx::FromRow` / `try_get` / `query_as` / `query_scalar`, zero `sqlx::query!`
//!   offline, zero interpolação SQL, `#![forbid(unsafe_code)]`);
//! - DDL canônico idempotente (`2x`) com `PRAGMA foreign_keys = ON`, `CHECK`s normativos e
//!   triggers de integridade (`cofres_externos`, `chaves_cofre`, `ditado_glossario`,
//!   `eventos_consumo`, `auditoria_c5`, `habilidades_instaladas` + Nota B1, `habilidades_quarentena`);
//! - Transações `BEGIN IMMEDIATE` com cotas e CAS reais (zero TOCTOU):
//!   `uploads_sessoes` (`C5-11`/`CM-32`), `arquivos_estado_previa` (`C5-15.2`),
//!   `versoes_marcas_turno` / `versoes_sync_config` / `ARQ-34` (`C5-18..24`),
//!   `terminal_sessoes` (`C5-25..29`), `instrucoes_geradas_estado` (`C5-30`),
//!   `habilidades_instaladas` / `habilidades_quarentena` (`C5-31..34.3`),
//!   `ditado_config` / `ditado_glossario` (`C5-35..38`),
//!   `cofres_externos` / `cofres_acessos` / `chaves_cofre` / `chaves_pedidos` (`C5-39..43`)
//!   e trilha append-only em `eventos.db` (§8.2).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nucleo_fundacao::cofre::{Cofre, EscopoCofre};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::pool::PoolConnection;
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteConnection, SqliteJournalMode, SqlitePoolOptions, SqliteRow,
    SqliteSynchronous,
};
use sqlx::{FromRow, Row as _, Sqlite, SqlitePool};
use zeroize::Zeroizing;

use crate::c5::arquivos_e_previas::{
    AcaoConclusaoUpload, ContextoAutorizacaoC5, DestinoUpload, EscopoAcessoConta, EscopoAparelho,
    EstadoCotaPessoaUpload, EstadoSessaoUpload, EstadoVolumeUpload,
    PREVIA_ISOLADA_ESTADO_MAX_BYTES, PREVIA_ISOLADA_TTL_MAX_S, PapelArea, PedidoInicioUpload,
    PoliticaConflitoUpload, RegrasCaminhoAditivas, ResultadoConclusaoUpload, SessaoUpload,
    TETO_OCUPACAO_VOLUME_PCT, TTL_ABSOLUTO_UPLOAD_S, TTL_OCIOSIDADE_UPLOAD_S, TipoOperacaoC5,
    aplicar_fatia_upload, cancelar_sessao_upload, classificar_caminho_com_aditivas,
    concluir_sessao_upload, conferir_titular_upload, iniciar_sessao_upload_com_teto,
    normalizar_pasta_previa_isolada, sessao_upload_expirada, validar_autorizacao_c5,
};
use crate::c5::habilidades::{
    AlvoDiscoHabilidade, CamadaHabilidade, ClassificacaoLicencaSpdx, ContextoInstalacaoHabilidade,
    ContextoInstalacaoPacoteHabilidades, EntradaArquivoPacote, EscopoAlvoHabilidade,
    EstadoDiscoHabilidade, FiltroCatalogoHabilidade, ItemCatalogoHabilidade,
    ItemInspecaoPacoteHabilidade, LICENCA_SPDX_NOASSERTION, ManifestoHabilidadeLocal,
    ModoQuarentenaHabilidade, OrigemHabilidade, OrigemInstalacaoHabilidade,
    PedidoInspecaoHabilidade, PedidoInspecaoPacoteHabilidades, PedidoInstalacaoHabilidade,
    PedidoInstalacaoPacoteHabilidades, PlanoDesinstalacaoHabilidade, PlanoInstalacaoHabilidade,
    PlanoInstalacaoPacoteHabilidades, QuarentenaHabilidade, QuarentenaPacoteHabilidades,
    RegistroAutoritativoHabilidade, RelatorioInspecaoHabilidade, RelatorioIntegridadeHabilidade,
    RespostaCatalogoHabilidade, ResultadoDesinstalacaoDisco, SLUGS_FABRICA,
    TTL_QUARENTENA_SEGUNDOS, avaliar_alternar_habilidade, avaliar_instalacao_habilidade,
    avaliar_instalacao_pacote_habilidades, avaliar_promocao_habilidade, calcular_manifesto_sha256,
    calcular_resumo_sha256, classificar_licenca_spdx, consultar_catalogo_habilidades,
    detectar_motivos_executavel, executar_desinstalacao_habilidade_disco,
    inspecionar_pacote_habilidade, inspecionar_pacote_seletivo_habilidades,
    planejar_desinstalacao_habilidade, verificar_integridade_habilidade,
};
use crate::c5::instrucoes::{
    EntradaInstrucoesFixas, InstrucoesGeradas, gerar_instrucoes_fixas, precisa_regravar_instrucoes,
};
use crate::c5::prompts::{
    BYTES_ID_PROMPT, EscopoPrompt, FiltroPrompts, OrigemPrompt, PREFIXO_ID_PROMPT,
    PedidoAtualizarPrompt, PedidoCriarPrompt, PromptPronto, autorizar_escrita_prompt,
    conferir_id_prompt_para_escrita, erro_prompt_nao_encontrado, prompt_casa_busca,
    validar_campos_prompt, validar_categoria_prompt, validar_slug_prompt,
};
use crate::c5::terminal_e_ditado::{
    AcaoTerminal, BYTES_ENTROPIA_SESSAO_TERM, ContextoAcessoTerminal, EscopoGlossario, ModoDitado,
    MotivoEncerramentoTerminal, PedidoAtualizarConfigDitado, PoliticaTerminalNo,
    RegistroAuditoriaTerminal, RespostaGetConfigDitado, TermoGlossario, resolver_glossario_efetivo,
    selecionar_motor_ditado, validar_acesso_terminal, validar_atualizacao_config_ditado,
    validar_cwd_terminal, validar_dimensoes_terminal, validar_permissao_glossario,
    validar_termo_glossario,
};
use crate::c5::versoes::{
    ClassificacaoCaminho, ConfigSyncArea, EstadoSync, MarcaArquivoTurno, ModoIntegracaoSync,
    OperacaoHistoricoGit, avaliar_operacao_historico, avaliar_rate_limit_sync,
    classificar_caminho_relativo, deve_emitir_aviso_sync_deduplicado, validar_caminho_relativo_c5,
    validar_config_sync_area,
};
use crate::c5::cofre_externo::{
    ExecutorProtonPassCli, ItemProtonResumo, ReferenciaProtonPass, ResolvedorCofreExterno,
    ResultadoTesteProton,
};
pub use crate::c5::cofre_externo::{
    CofreProtonResumo, FutCofreExterno, ItemProtonResumo as ItemCofreProtonResumo,
    ReferenciaProtonPass as ReferenciaProtonPassC5, ResolvedorCofreExterno as PortaCofreExterno,
    ResultadoTesteProton as ResultadoTesteProtonC5,
};
use crate::c5::{
    ErroC5, PapelConta, TipoAtor, contem_controle_ou_m73, gerar_token_csprng_hex,
    igualdade_tempo_constante, sha256_hex, validar_id_area,
};

// Item do cofre para uso por agente e concessões (migração 084). Submódulo para usar os
// auxiliares privados deste arquivo sem abri-los.
#[path = "cofre_itens.rs"]
mod cofre_itens;
pub use cofre_itens::*;

/// Teto normativo de cofres restritos por instalação (`C5-40.1`).
pub const MAX_COFRES_RESTRITOS: usize = 20;

/// TTL obrigatório de pedidos `pedir_chave` (`24 h`, `C5-41.1`).
pub const TTL_PEDIDO_CHAVE_S: i64 = 86_400;

/// Retenção de entradas de deduplicação `idempotencia_http` (`7 dias`, `CM-31.1`).
pub const RETENCAO_IDEMPOTENCIA_HTTP_S: i64 = 7 * 86_400;

/// Teto de bytes aceito para valor de segredo em linha única (`C5-41.2`).
pub const MAX_BYTES_VALOR_SEGREDO: usize = 8_192;

/// Timeout padrão (30 min) para considerar uma rodada de sync GitHub (`estado = 'rodando'`)
/// órfã após queda do processo, permitindo reconciliação ou retomada segura (`C5-24`).
pub const TIMEOUT_RODADA_SYNC_ORFA_PADRAO_S: i64 = 1_800;

/// Janela de deduplicação de avisos repetidos de erro do sync GitHub (`6 h`, `C5-24`).
pub const JANELA_DEDUP_AVISO_SYNC_S: i64 = 6 * 3_600;

/// Tabelas pré-requisito da Onda 1 / Caderno 3 / `N2c-0` exigidas por `CADERNO-5` §8.1
/// (`auth_contas` entra porque `areas_membros` e `arquivos_estado_previa` a referenciam).
pub const TABELAS_PREREQUISITO_NUCLEO_C5: [&str; 5] = [
    "auth_contas",
    "areas",
    "areas_membros",
    "idempotencia_http",
    "uploads_sessoes",
];

/// Bloco DDL idempotente das tabelas pré-requisito (`CADERNO-5` §8.1 item 0), na forma oficial da
/// `049-banco-unico.sql` (texto copiado verbatim). Só para o teste isolado: em banco oficial o DDL
/// embutido recusa (`esquema.oficial_sem_ddl_embutido`).
pub const DDL_PREREQUISITOS_NUCLEO_C5: &str = r#"
-- Forma oficial de `auth_contas` (dono: 049-banco-unico.sql); copiada verbatim do esquema oficial.
CREATE TABLE IF NOT EXISTS auth_contas (
    pessoa                  TEXT PRIMARY KEY CHECK (length(pessoa) BETWEEN 1 AND 128),
    email                   TEXT NOT NULL UNIQUE
                            CHECK (length(email) BETWEEN 3 AND 254 AND instr(email, '@') > 1),
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 120),
    papel                   TEXT NOT NULL CHECK (papel IN ('administrador', 'usuario')),
    escopo_acesso           TEXT NOT NULL DEFAULT 'completo'
                            CHECK (escopo_acesso IN ('completo', 'so_apps')),
    estado                  TEXT NOT NULL DEFAULT 'ativa'
                            CHECK (estado IN ('convite_pendente', 'ativa', 'suspensa')),
    origem_auth             TEXT NOT NULL DEFAULT 'local'
                            CHECK (origem_auth IN ('local', 'oidc')),
    senha_hash              TEXT CHECK (senha_hash IS NULL OR senha_hash LIKE '$argon2id$v=19$%'),
    totp_segredo_enc        TEXT CHECK (totp_segredo_enc IS NULL OR totp_segredo_enc LIKE 'v2:%'),
    totp_ativo              INTEGER NOT NULL DEFAULT 0 CHECK (totp_ativo IN (0, 1)),
    totp_ultimo_passo       INTEGER CHECK (totp_ultimo_passo IS NULL OR totp_ultimo_passo >= 0),
    totp_pendente_enc       TEXT CHECK (totp_pendente_enc IS NULL OR totp_pendente_enc LIKE 'v2:%'),
    totp_pendente_expira_em INTEGER,
    versao_seguranca        INTEGER NOT NULL DEFAULT 1 CHECK (versao_seguranca >= 1),
    epoca_aparelhos         INTEGER NOT NULL DEFAULT 1 CHECK (epoca_aparelhos >= 1),
    usuario_so              TEXT UNIQUE
                            CHECK (usuario_so IS NULL OR (length(usuario_so) BETWEEN 2 AND 32 AND usuario_so != 'root')),
    uid_so                  INTEGER UNIQUE CHECK (uid_so IS NULL OR uid_so >= 1000),
    area_ativa_id           TEXT,
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    desativado_em           INTEGER,
    CHECK (papel != 'administrador' OR escopo_acesso = 'completo'),
    CHECK (origem_auth != 'local' OR estado = 'convite_pendente' OR senha_hash IS NOT NULL),
    CHECK (totp_ativo = 0 OR totp_segredo_enc IS NOT NULL),
    CHECK (escopo_acesso != 'so_apps' OR (usuario_so IS NULL AND uid_so IS NULL AND area_ativa_id IS NULL)),
    CHECK ((estado = 'suspensa') = (desativado_em IS NOT NULL))
);

-- Forma oficial de `areas` (dono: 049-banco-unico.sql); copiada verbatim do esquema oficial.
CREATE TABLE IF NOT EXISTS areas (
    id                  TEXT PRIMARY KEY
                        CHECK (length(id) BETWEEN 1 AND 63 AND id = lower(id) AND instr(id, '/') = 0 AND instr(id, '..') = 0),
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    raiz_rel            TEXT NOT NULL UNIQUE
                        CHECK (raiz_rel != '' AND substr(raiz_rel, 1, 1) != '/' AND instr(raiz_rel, '..') = 0 AND instr(raiz_rel, '\') = 0),
    arquivada           INTEGER NOT NULL DEFAULT 0 CHECK (arquivada IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    descricao           TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 500),
    cor                 TEXT NOT NULL DEFAULT 'neutro'
                        CHECK (cor IN ('neutro', 'azul', 'verde', 'ambar', 'coral', 'roxo', 'ciano', 'rosa')),
    grupo_so            TEXT NOT NULL DEFAULT '',
    politica_acesso     TEXT NOT NULL DEFAULT 'lista'
                        CHECK (politica_acesso IN ('lista', 'todos_membros', 'somente_admins')),
    dono_pessoa         TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    cota_bytes          INTEGER CHECK (cota_bytes IS NULL OR cota_bytes > 0),
    arquivada_em        INTEGER,
    arquivada_por       TEXT,
    etag                TEXT NOT NULL DEFAULT ''
);

-- Forma oficial de `areas_membros` (dono: 049-banco-unico.sql); copiada verbatim do esquema oficial.
CREATE TABLE IF NOT EXISTS areas_membros (
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    papel_area          TEXT NOT NULL CHECK (papel_area IN ('administrador', 'operador', 'somente_leitura')),
    adicionado_por      TEXT NOT NULL,
    adicionado_em       INTEGER NOT NULL,
    notificacoes_ativas INTEGER NOT NULL DEFAULT 1 CHECK (notificacoes_ativas IN (0, 1)),
    PRIMARY KEY (area_id, pessoa)
);
CREATE INDEX IF NOT EXISTS idx_areas_membros_pessoa ON areas_membros(pessoa);

CREATE TABLE IF NOT EXISTS idempotencia_http (
    pessoa              TEXT NOT NULL,
    metodo              TEXT NOT NULL CHECK (metodo IN ('POST', 'PUT', 'PATCH', 'DELETE')),
    rota                TEXT NOT NULL,
    idempotency_key     TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 16 AND 128),
    corpo_sha256        TEXT NOT NULL CHECK (length(corpo_sha256) = 64),
    status_http         INTEGER NOT NULL CHECK (status_http BETWEEN 100 AND 599),
    resposta_json       TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    PRIMARY KEY (pessoa, metodo, rota, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_idem_criado ON idempotencia_http(criado_em);

CREATE TABLE IF NOT EXISTS uploads_sessoes (
    upload_id           TEXT PRIMARY KEY,
    pessoa              TEXT NOT NULL,
    aparelho_id         TEXT,
    destino             TEXT NOT NULL CHECK (destino IN ('anexo', 'drive', 'arquivo_area', 'ditado')),
    area_id             TEXT REFERENCES areas(id) ON DELETE CASCADE,
    caminho_rel         TEXT,
    nome                TEXT,
    mime                TEXT NOT NULL,
    tamanho_bytes       INTEGER NOT NULL CHECK (tamanho_bytes BETWEEN 1 AND 2147483648),
    offset_bytes        INTEGER NOT NULL DEFAULT 0 CHECK (offset_bytes >= 0 AND offset_bytes <= tamanho_bytes),
    sha256_cliente      TEXT CHECK (sha256_cliente IS NULL OR length(sha256_cliente) = 64),
    politica_conflito   TEXT NOT NULL DEFAULT 'falhar'
                        CHECK (politica_conflito IN ('falhar', 'substituir', 'manter_ambos', 'pular')),
    arquivo_local_id    TEXT,
    estado              TEXT NOT NULL DEFAULT 'aberta'
                        CHECK (estado IN ('aberta', 'concluida', 'cancelada', 'expirada')),
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    ultimo_patch_em     INTEGER,
    CHECK (destino != 'arquivo_area' OR (area_id IS NOT NULL AND caminho_rel IS NOT NULL AND caminho_rel != '')),
    CHECK (destino = 'arquivo_area' OR tamanho_bytes <= 209715200),
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 86400)
);
CREATE INDEX IF NOT EXISTS idx_uploads_pessoa_estado ON uploads_sessoes(pessoa, estado);
CREATE INDEX IF NOT EXISTS idx_uploads_expira        ON uploads_sessoes(expira_em);

CREATE TABLE IF NOT EXISTS eventos_outbox (
    seq_global          INTEGER PRIMARY KEY AUTOINCREMENT,
    evento_id           INTEGER,
    sessao_id           TEXT NOT NULL DEFAULT '',
    no_id               TEXT NOT NULL DEFAULT '',
    area_id             TEXT NOT NULL DEFAULT '',
    pessoa              TEXT NOT NULL DEFAULT '',
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 128),
    hora                TEXT NOT NULL DEFAULT '',
    envelope_json       TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    copiado_em          INTEGER
);
CREATE INDEX IF NOT EXISTS idx_eventos_outbox_pendente ON eventos_outbox(seq_global) WHERE copiado_em IS NULL;
CREATE INDEX IF NOT EXISTS idx_eventos_outbox_copiado  ON eventos_outbox(copiado_em) WHERE copiado_em IS NOT NULL;
"#;

/// Bloco DDL exclusivamente das 14 tabelas, índices e triggers próprios do `CADERNO-5` §8.1
/// (blocos 1..11 e 7b, `prompts_prontos` do `C5-34.4`, cuja forma oficial vem da migração `052`), aplicado sobre bancos que já possuam os 4 pré-requisitos (`049-banco-unico.sql`).
pub const DDL_TABELAS_C5_NUCLEO: &str = r#"
-- 1. Estado opcional efêmero de prévia HTML isolada (C5-15.2, ARQ-16, opt-in)
CREATE TABLE IF NOT EXISTS arquivos_estado_previa (
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    pasta_hash          TEXT NOT NULL CHECK (length(pasta_hash) = 64),
    dados_blob          BLOB NOT NULL CHECK (length(dados_blob) <= 1048576),
    atualizado_em       INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    PRIMARY KEY (pessoa, area_id, pasta_hash),
    CHECK (expira_em > atualizado_em)
);
CREATE INDEX IF NOT EXISTS idx_previa_estado_exp ON arquivos_estado_previa(expira_em);

-- 2. Configuração e estado de sync GitHub por área (C5-24, orq-envio)
CREATE TABLE IF NOT EXISTS versoes_sync_config (
    area_id                 TEXT PRIMARY KEY REFERENCES areas(id) ON DELETE CASCADE,
    habilitado              INTEGER NOT NULL DEFAULT 0 CHECK (habilitado IN (0, 1)),
    pausado                 INTEGER NOT NULL DEFAULT 0 CHECK (pausado IN (0, 1)),
    remoto_url              TEXT NOT NULL DEFAULT ''
                            CHECK (remoto_url = '' OR (remoto_url LIKE 'https://%' AND instr(remoto_url, '@') = 0)),
    ramo                    TEXT NOT NULL DEFAULT 'main',
    intervalo_min           INTEGER NOT NULL DEFAULT 15 CHECK (intervalo_min BETWEEN 5 AND 1440),
    modo_integracao         TEXT NOT NULL DEFAULT 'ff_only' CHECK (modo_integracao IN ('ff_only', 'rebase')),
    cofre_ref               TEXT,
    estado                  TEXT NOT NULL DEFAULT 'inativo'
                            CHECK (estado IN ('inativo', 'ok', 'rodando', 'pausado', 'pausado_erro', 'travado')),
    ultimo_commit           TEXT,
    ultimo_sync_em          INTEGER,
    ultimo_erro_motivo      TEXT,
    ultimo_erro_avisado_em  INTEGER,
    rodada_token            TEXT,
    rodada_iniciada_em      INTEGER,
    etag                    TEXT NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    CHECK (habilitado = 0 OR remoto_url != '')
);

-- 3. Marca efêmera de início de turno para isolamento de commit automático (C5-20.1)
CREATE TABLE IF NOT EXISTS versoes_marcas_turno (
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    sessao_id           TEXT NOT NULL,
    turno_id            TEXT NOT NULL,
    pessoa              TEXT NOT NULL,
    retrato_sujo_json   TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    PRIMARY KEY (area_id, sessao_id, turno_id)
);
CREATE INDEX IF NOT EXISTS idx_marcas_turno_criado ON versoes_marcas_turno(criado_em);

-- 4. Metadados de sessões de terminal PTY (C5-25..C5-29; NUNCA armazena teclas/buffer)
CREATE TABLE IF NOT EXISTS terminal_sessoes (
    sessao_term_id      TEXT PRIMARY KEY,
    pessoa              TEXT NOT NULL,
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    no_id               TEXT NOT NULL,
    pasta_rel           TEXT NOT NULL DEFAULT '',
    cols                INTEGER NOT NULL CHECK (cols BETWEEN 20 AND 500),
    rows                INTEGER NOT NULL CHECK (rows BETWEEN 5 AND 200),
    estado              TEXT NOT NULL CHECK (estado IN ('ativa', 'encerrada')),
    criado_em           INTEGER NOT NULL,
    ultima_atividade_em INTEGER NOT NULL,
    encerrado_em        INTEGER,
    codigo_saida        INTEGER,
    motivo_encerramento TEXT,
    clientes_conectados INTEGER NOT NULL DEFAULT 0 CHECK (clientes_conectados >= 0),
    sem_cliente_desde   INTEGER
);
CREATE INDEX IF NOT EXISTS idx_term_pessoa_estado ON terminal_sessoes(pessoa, estado);
CREATE INDEX IF NOT EXISTS idx_term_area_estado   ON terminal_sessoes(area_id, estado);
CREATE INDEX IF NOT EXISTS idx_term_no_estado     ON terminal_sessoes(no_id, estado);

-- 5. Controle determinístico de instruções fixas geradas (C5-30, REC-04)
CREATE TABLE IF NOT EXISTS instrucoes_geradas_estado (
    escopo              TEXT NOT NULL CHECK (escopo IN ('global', 'pessoa', 'area')),
    alvo_id             TEXT NOT NULL,
    hash_sha256         TEXT NOT NULL,
    versao_gerador      INTEGER NOT NULL,
    gerado_em           INTEGER NOT NULL,
    PRIMARY KEY (escopo, alvo_id)
);

-- 6. Catálogo persistido de habilidades instaladas nas 3 camadas (C5-31..C5-34.3 + Nota B1)
CREATE TABLE IF NOT EXISTS habilidades_instaladas (
    id                      TEXT PRIMARY KEY,
    slug                    TEXT NOT NULL,
    camada                  TEXT NOT NULL CHECK (camada IN ('fabrica', 'area', 'pasta', 'pessoal')),
    area_id                 TEXT REFERENCES areas(id) ON DELETE CASCADE,
    pasta_rel               TEXT,
    pessoa                  TEXT,
    origem                  TEXT NOT NULL CHECK (origem IN ('fabrica', 'local', 'pasta', 'arquivo', 'repositorio')),
    origem_ref              TEXT NOT NULL DEFAULT '',
    versao                  TEXT NOT NULL DEFAULT '1.0.0',
    terceiro                INTEGER NOT NULL DEFAULT 0 CHECK (terceiro IN (0, 1)),
    licenca_spdx            TEXT NOT NULL DEFAULT ''
                            CHECK (
                                trim(licenca_spdx) = licenca_spdx AND
                                instr(licenca_spdx, char(9)) = 0 AND
                                instr(licenca_spdx, char(10)) = 0 AND
                                instr(licenca_spdx, char(13)) = 0 AND
                                upper(licenca_spdx) NOT LIKE '%AGPL%' AND
                                replace(upper(licenca_spdx), 'LGPL', 'L_PL') NOT LIKE '%GPL%' AND
                                upper(licenca_spdx) NOT LIKE '%GNU GENERAL PUBLIC%' AND
                                upper(licenca_spdx) NOT LIKE '%GNU AFFERO%'
                            ),
    licenca_aceite_por      TEXT,
    licenca_aceite_em       INTEGER,
    autor_origem            TEXT NOT NULL DEFAULT '',
    origem_url              TEXT NOT NULL DEFAULT ''
                            CHECK (origem_url = '' OR (origem_url LIKE 'https://%' AND length(origem_url) > 8 AND instr(origem_url, '@') = 0)),
    commit_sha              TEXT NOT NULL DEFAULT '',
    caminho_no_pacote       TEXT NOT NULL DEFAULT '',
    ligada                  INTEGER NOT NULL DEFAULT 1 CHECK (ligada IN (0, 1)),
    tem_scripts             INTEGER NOT NULL DEFAULT 0 CHECK (tem_scripts IN (0, 1)),
    manifesto_sha256        TEXT NOT NULL,
    arquivos_sha256_json    TEXT NOT NULL DEFAULT '{}',
    instalada_por           TEXT NOT NULL,
    instalada_em            INTEGER NOT NULL,
    atualizada_em           INTEGER NOT NULL,
    CHECK (
        (camada = 'fabrica' AND origem = 'fabrica' AND terceiro = 0 AND area_id IS NULL AND pasta_rel IS NULL AND pessoa IS NULL) OR
        (camada = 'area'    AND origem != 'fabrica' AND area_id IS NOT NULL AND pasta_rel IS NULL AND pessoa IS NULL) OR
        (camada = 'pasta'   AND origem != 'fabrica' AND area_id IS NOT NULL AND pasta_rel IS NOT NULL AND pasta_rel != '' AND pessoa IS NULL) OR
        (camada = 'pessoal' AND origem != 'fabrica' AND area_id IS NULL AND pasta_rel IS NULL AND pessoa IS NOT NULL)
    ),
    CHECK (origem NOT IN ('arquivo', 'repositorio') OR terceiro = 1),
    CHECK (terceiro = 0 OR trim(licenca_spdx) != ''),
    CHECK (terceiro = 0 OR trim(commit_sha) != ''),
    CHECK (origem != 'repositorio' OR (origem_ref LIKE 'https://%' AND length(origem_ref) > 8 AND instr(origem_ref, '@') = 0 AND origem_url LIKE 'https://%')),
    CHECK (
        (licenca_aceite_por IS NULL AND licenca_aceite_em IS NULL) OR
        (terceiro = 1 AND licenca_aceite_por IS NOT NULL AND trim(licenca_aceite_por) != '' AND licenca_aceite_em IS NOT NULL AND licenca_aceite_em > 0)
    ),
    CHECK (
        terceiro = 0 OR
        licenca_spdx IN ('MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', '0BSD', 'CC0-1.0') OR
        (licenca_aceite_por IS NOT NULL AND licenca_aceite_em IS NOT NULL)
    )
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_hab_unico_escopo
    ON habilidades_instaladas(slug, camada, COALESCE(area_id, ''), COALESCE(pasta_rel, ''), COALESCE(pessoa, ''));
CREATE INDEX IF NOT EXISTS idx_hab_camada_area ON habilidades_instaladas(camada, area_id);

-- 7. Quarentena temporária pré-instalação de habilidades (C5-34, única ou pacote seletivo)
CREATE TABLE IF NOT EXISTS habilidades_quarentena (
    inspecao_id             TEXT PRIMARY KEY,
    pessoa                  TEXT NOT NULL,
    modo                    TEXT NOT NULL DEFAULT 'unica' CHECK (modo IN ('unica', 'pacote')),
    origem                  TEXT NOT NULL CHECK (origem IN ('pasta', 'arquivo', 'repositorio')),
    origem_ref              TEXT NOT NULL,
    itens_selecionados_json TEXT NOT NULL DEFAULT '[]',
    escopo_alvo             TEXT NOT NULL CHECK (escopo_alvo IN ('pessoal', 'equipe', 'pasta')),
    area_id                 TEXT REFERENCES areas(id) ON DELETE CASCADE,
    pasta_rel               TEXT,
    resumo_sha256           TEXT NOT NULL,
    tem_scripts             INTEGER NOT NULL DEFAULT 0 CHECK (tem_scripts IN (0, 1)),
    relatorio_json          TEXT NOT NULL,
    caminho_temp            TEXT NOT NULL,
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER,
    CHECK (
        (escopo_alvo = 'pessoal' AND area_id IS NULL AND pasta_rel IS NULL) OR
        (escopo_alvo = 'equipe'  AND area_id IS NOT NULL AND pasta_rel IS NULL) OR
        (escopo_alvo = 'pasta'   AND area_id IS NOT NULL AND pasta_rel IS NOT NULL AND pasta_rel != '')
    ),
    CHECK (origem != 'repositorio' OR (origem_ref LIKE 'https://%' AND length(origem_ref) > 8 AND instr(origem_ref, '@') = 0)),
    CHECK (
        (modo = 'unica' AND itens_selecionados_json = '[]') OR
        (modo = 'pacote' AND origem IN ('arquivo', 'repositorio') AND json_valid(itens_selecionados_json) AND json_type(itens_selecionados_json) = 'array' AND json_array_length(itens_selecionados_json) > 0)
    ),
    CHECK (expira_em > criado_em)
);
CREATE INDEX IF NOT EXISTS idx_hab_quar_exp ON habilidades_quarentena(expira_em);

-- 7b. Prompts prontos customizados e ativações por escopo (C5-34.4; os 17 embarcados ficam em dados/catalogo-fabrica/)
CREATE TABLE IF NOT EXISTS prompts_prontos (
    id                      TEXT PRIMARY KEY,       -- prm_<ulid>
    slug                    TEXT NOT NULL
                            CHECK (
                                length(slug) BETWEEN 1 AND 63 AND
                                slug GLOB '[a-z0-9]*' AND
                                slug NOT GLOB '*[^a-z0-9-]*'
                            ),
    escopo                  TEXT NOT NULL CHECK (escopo IN ('pessoal', 'equipe')),
    origem                  TEXT NOT NULL DEFAULT 'customizado' CHECK (origem IN ('customizado', 'catalogo')),
    area_id                 TEXT REFERENCES areas(id) ON DELETE CASCADE,
    pessoa                  TEXT,
    categoria               TEXT NOT NULL
                            CHECK (categoria IN (
                                'essencial', 'rust', 'frontend-web', 'api-dados',
                                'seguranca', 'agentes-ia', 'qualidade-testes',
                                'operacao-docs', 'pesquisa-conteudo'
                            )),
    nome                    TEXT NOT NULL CHECK (length(nome) <= 120 AND length(trim(nome)) >= 1),
    resumo                  TEXT NOT NULL DEFAULT '' CHECK (length(resumo) <= 400),
    corpo                   TEXT NOT NULL CHECK (length(corpo) <= 32768 AND length(trim(corpo)) >= 1),
    variaveis_json          TEXT NOT NULL DEFAULT '[]'
                            CHECK (json_valid(variaveis_json) AND json_type(variaveis_json) = 'array'),
    ligado                  INTEGER NOT NULL DEFAULT 1 CHECK (ligado IN (0, 1)),
    etag                    TEXT NOT NULL CHECK (trim(etag) != ''),
    criado_por              TEXT NOT NULL CHECK (trim(criado_por) != ''),
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    CHECK (
        (escopo = 'pessoal' AND area_id IS NULL AND pessoa IS NOT NULL AND trim(pessoa) != '') OR
        (escopo = 'equipe'  AND area_id IS NOT NULL AND pessoa IS NULL)
    )
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_prompts_unico_escopo
    ON prompts_prontos(slug, escopo, COALESCE(area_id, ''), COALESCE(pessoa, ''));
CREATE INDEX IF NOT EXISTS idx_prompts_escopo_area ON prompts_prontos(escopo, area_id);

-- 8. Configuração do motor de ditado (C5-35, C5-36, C5-38)
CREATE TABLE IF NOT EXISTS ditado_config (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    modo                TEXT NOT NULL DEFAULT 'auto' CHECK (modo IN ('auto', 'local', 'externo')),
    idioma_padrao       TEXT NOT NULL DEFAULT 'pt-BR',
    provedor_externo    TEXT,
    chave_ref           TEXT,
    modelo_local        TEXT,
    ociosidade_min      INTEGER NOT NULL DEFAULT 10 CHECK (ociosidade_min BETWEEN 1 AND 60),
    etag                TEXT NOT NULL,
    atualizado_em       INTEGER NOT NULL
);

-- 9. Glossário de termos de ditado (C5-37, teto 100 por (escopo, escopo_id))
CREATE TABLE IF NOT EXISTS ditado_glossario (
    id                  TEXT PRIMARY KEY,
    escopo              TEXT NOT NULL CHECK (escopo IN ('global', 'area', 'pessoa')),
    escopo_id           TEXT NOT NULL,
    termo_canonico      TEXT NOT NULL CHECK (length(termo_canonico) BETWEEN 1 AND 80),
    termo_normalizado   TEXT NOT NULL,
    variacoes_json      TEXT NOT NULL DEFAULT '[]',
    criado_por          TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    UNIQUE (escopo, escopo_id, termo_normalizado)
);
CREATE INDEX IF NOT EXISTS idx_ditado_gloss_escopo ON ditado_glossario(escopo, escopo_id);

CREATE TRIGGER IF NOT EXISTS trg_ditado_glossario_limite_ins
BEFORE INSERT ON ditado_glossario
WHEN (SELECT COUNT(*) FROM ditado_glossario WHERE escopo = NEW.escopo AND escopo_id = NEW.escopo_id) >= 100
BEGIN
    SELECT RAISE(ABORT, 'ditado.glossario_cheio');
END;
CREATE TRIGGER IF NOT EXISTS trg_ditado_glossario_limite_upd
BEFORE UPDATE OF escopo, escopo_id ON ditado_glossario
WHEN (NEW.escopo != OLD.escopo OR NEW.escopo_id != OLD.escopo_id)
 AND (SELECT COUNT(*) FROM ditado_glossario WHERE escopo = NEW.escopo AND escopo_id = NEW.escopo_id) >= 100
BEGIN
    SELECT RAISE(ABORT, 'ditado.glossario_cheio');
END;

-- 10. Cofres externos e locais (C5-39, C5-40; máx. 20 restritos)
CREATE TABLE IF NOT EXISTS cofres_externos (
    id                      TEXT PRIMARY KEY,
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 64),
    provedor                TEXT NOT NULL CHECK (provedor IN ('local_hkdf', 'proton_pass', 'onepassword', 'lastpass', 'bitwarden')),
    escopo                  TEXT NOT NULL CHECK (escopo IN ('pessoal', 'restrito', 'time')),
    dono_pessoa             TEXT,
    prioridade              INTEGER NOT NULL DEFAULT 100,
    credencial_enc          TEXT,
    estado                  TEXT NOT NULL DEFAULT 'nao_testado'
                            CHECK (estado IN ('ativo', 'erro', 'nao_testado')),
    cofres_visiveis_json    TEXT NOT NULL DEFAULT '[]',
    ultimo_teste_em         INTEGER,
    ultimo_erro_sanitizado  TEXT,
    criado_por              TEXT NOT NULL,
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    etag                    TEXT NOT NULL,
    CHECK ((escopo = 'pessoal' AND dono_pessoa IS NOT NULL) OR (escopo IN ('restrito', 'time') AND dono_pessoa IS NULL)),
    CHECK (provedor = 'local_hkdf' OR credencial_enc IS NOT NULL)
);
CREATE TRIGGER IF NOT EXISTS trg_cofres_limite_restritos
BEFORE INSERT ON cofres_externos
WHEN NEW.escopo = 'restrito'
 AND (SELECT COUNT(*) FROM cofres_externos WHERE escopo = 'restrito') >= 20
BEGIN
    SELECT RAISE(ABORT, 'cofre.limite_restritos');
END;
CREATE TRIGGER IF NOT EXISTS trg_cofres_limite_restritos_upd
BEFORE UPDATE OF escopo ON cofres_externos
WHEN OLD.escopo != 'restrito'
 AND NEW.escopo = 'restrito'
 AND (SELECT COUNT(*) FROM cofres_externos WHERE escopo = 'restrito') >= 20
BEGIN
    SELECT RAISE(ABORT, 'cofre.limite_restritos');
END;
CREATE INDEX IF NOT EXISTS idx_cofres_escopo_prio ON cofres_externos(escopo, prioridade);
CREATE INDEX IF NOT EXISTS idx_cofres_dono        ON cofres_externos(dono_pessoa) WHERE dono_pessoa IS NOT NULL;

CREATE TABLE IF NOT EXISTS cofres_acessos (
    cofre_id            TEXT NOT NULL REFERENCES cofres_externos(id) ON DELETE CASCADE,
    pessoa              TEXT NOT NULL,
    adicionado_por      TEXT NOT NULL,
    adicionado_em       INTEGER NOT NULL,
    PRIMARY KEY (cofre_id, pessoa)
);
CREATE INDEX IF NOT EXISTS idx_cofres_acessos_pessoa ON cofres_acessos(pessoa);

-- 11. Chaves gerenciadas e pedidos seguros pedir_chave (C5-41)
CREATE TABLE IF NOT EXISTS chaves_cofre (
    id                  TEXT PRIMARY KEY,
    nome                TEXT NOT NULL,
    escopo              TEXT NOT NULL CHECK (escopo IN ('pessoal', 'restrito', 'time', 'app')),
    dono_ou_app_id      TEXT NOT NULL,
    cofre_id            TEXT NOT NULL REFERENCES cofres_externos(id) ON DELETE RESTRICT,
    tipo_valor          TEXT NOT NULL CHECK (tipo_valor IN ('secreto_local', 'referencia_externa')),
    valor_enc           TEXT NOT NULL,
    sufixo_mascarado    TEXT NOT NULL,
    servico             TEXT NOT NULL DEFAULT '',
    finalidade          TEXT NOT NULL DEFAULT '',
    expira_em           INTEGER,
    criado_por          TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    rotacionado_em      INTEGER NOT NULL,
    etag                TEXT NOT NULL,
    tipo                TEXT NOT NULL DEFAULT 'api'
        CHECK (tipo IN ('senha', 'env', 'api', 'oauth')),
    uso                 TEXT NOT NULL DEFAULT 'intermediado'
        CHECK (uso IN ('intermediado', 'processo')),
    alvos_json          TEXT NOT NULL DEFAULT '[]'
        CHECK (json_valid(alvos_json) AND json_type(alvos_json) = 'array'
               AND json_array_length(alvos_json) <= 16),
    area_id             TEXT CHECK (area_id IS NULL OR length(area_id) BETWEEN 1 AND 64),
    campos_enc          TEXT,
    campos_meta_json    TEXT NOT NULL DEFAULT '[]'
        CHECK (json_valid(campos_meta_json) AND json_type(campos_meta_json) = 'array'
               AND json_array_length(campos_meta_json) <= 16),
    UNIQUE (nome, escopo, dono_ou_app_id),
    CHECK (escopo != 'time'     OR dono_ou_app_id = '_'),
    CHECK (escopo != 'restrito' OR dono_ou_app_id = cofre_id),
    CHECK (escopo NOT IN ('pessoal', 'app') OR dono_ou_app_id NOT IN ('', '_'))
);
CREATE INDEX IF NOT EXISTS idx_chaves_escopo_dono ON chaves_cofre(escopo, dono_ou_app_id);
CREATE INDEX IF NOT EXISTS idx_chaves_cofre_id    ON chaves_cofre(cofre_id);

CREATE TRIGGER IF NOT EXISTS trg_chaves_coerencia_ins
BEFORE INSERT ON chaves_cofre
WHEN NOT EXISTS (
    SELECT 1 FROM cofres_externos c
     WHERE c.id = NEW.cofre_id
       AND ((NEW.escopo = 'pessoal'  AND c.escopo = 'pessoal'  AND c.dono_pessoa = NEW.dono_ou_app_id)
         OR (NEW.escopo = 'restrito' AND c.escopo = 'restrito')
         OR (NEW.escopo = 'time'     AND c.escopo = 'time')
         OR (NEW.escopo = 'app'      AND c.escopo = 'time' AND c.provedor = 'local_hkdf'))
       AND ((NEW.tipo_valor = 'secreto_local'      AND c.provedor = 'local_hkdf')
         OR (NEW.tipo_valor = 'referencia_externa' AND c.provedor != 'local_hkdf'))
)
BEGIN
    SELECT RAISE(ABORT, 'chave.cofre_incompativel');
END;
CREATE TRIGGER IF NOT EXISTS trg_chaves_coerencia_upd
BEFORE UPDATE OF escopo, dono_ou_app_id, cofre_id, tipo_valor ON chaves_cofre
WHEN NOT EXISTS (
    SELECT 1 FROM cofres_externos c
     WHERE c.id = NEW.cofre_id
       AND ((NEW.escopo = 'pessoal'  AND c.escopo = 'pessoal'  AND c.dono_pessoa = NEW.dono_ou_app_id)
         OR (NEW.escopo = 'restrito' AND c.escopo = 'restrito')
         OR (NEW.escopo = 'time'     AND c.escopo = 'time')
         OR (NEW.escopo = 'app'      AND c.escopo = 'time' AND c.provedor = 'local_hkdf'))
       AND ((NEW.tipo_valor = 'secreto_local'      AND c.provedor = 'local_hkdf')
         OR (NEW.tipo_valor = 'referencia_externa' AND c.provedor != 'local_hkdf'))
)
BEGIN
    SELECT RAISE(ABORT, 'chave.cofre_incompativel');
END;

CREATE TABLE IF NOT EXISTS chaves_pedidos (
    id                  TEXT PRIMARY KEY,
    pessoa_alvo         TEXT NOT NULL,
    sessao_id           TEXT NOT NULL,
    agente              TEXT NOT NULL,
    nome                TEXT NOT NULL,
    servico             TEXT NOT NULL,
    pra                 TEXT NOT NULL,
    onde                TEXT,
    app_slug            TEXT,
    estado              TEXT NOT NULL DEFAULT 'pendente'
                        CHECK (estado IN ('pendente', 'guardada', 'recusada', 'expirada')),
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    resolvido_em        INTEGER,
    tipo                TEXT NOT NULL DEFAULT 'api'
                        CHECK (tipo IN ('senha', 'env', 'api', 'oauth')),
    uso                 TEXT NOT NULL DEFAULT 'intermediado'
                        CHECK (uso IN ('intermediado', 'processo')),
    alvos_json          TEXT NOT NULL DEFAULT '[]'
                        CHECK (json_valid(alvos_json) AND json_type(alvos_json) = 'array'
                               AND json_array_length(alvos_json) <= 16),
    campos_json         TEXT NOT NULL DEFAULT '[]'
                        CHECK (json_valid(campos_json) AND json_type(campos_json) = 'array'
                               AND json_array_length(campos_json) <= 16)
);
CREATE INDEX IF NOT EXISTS idx_chaves_pedidos_alvo ON chaves_pedidos(pessoa_alvo, estado, expira_em);

-- 12. Outbox transacional único (`CM-2.4` / `049-banco-unico.sql`: fonte única de seq_global)
CREATE TABLE IF NOT EXISTS eventos_outbox (
    seq_global          INTEGER PRIMARY KEY AUTOINCREMENT,
    evento_id           INTEGER,
    sessao_id           TEXT NOT NULL DEFAULT '',
    no_id               TEXT NOT NULL DEFAULT '',
    area_id             TEXT NOT NULL DEFAULT '',
    pessoa              TEXT NOT NULL DEFAULT '',
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 128),
    hora                TEXT NOT NULL DEFAULT '',
    envelope_json       TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    copiado_em          INTEGER
);
CREATE INDEX IF NOT EXISTS idx_eventos_outbox_pendente ON eventos_outbox(seq_global) WHERE copiado_em IS NULL;
CREATE INDEX IF NOT EXISTS idx_eventos_outbox_copiado  ON eventos_outbox(copiado_em) WHERE copiado_em IS NOT NULL;
CREATE TRIGGER IF NOT EXISTS trg_eventos_outbox_bloqueia_efemeros
BEFORE INSERT ON eventos_outbox
WHEN NEW.nome IN ('tela.abrir_arquivo', 'tela.abrir_pasta')
BEGIN
    SELECT RAISE(ABORT, 'evento.efemero_proibido');
END;
"#;

/// DDL completo canônico idempotente (`2x`) de `nucleo.db` para `CADERNO-5` §8.1
/// (pré-requisitos mínimos + todas as 14 tabelas, índices e triggers do Caderno 5, zero `redb`).
pub const DDL_NUCLEO_C5: &str = r#"
-- 0. Pré-requisitos na forma oficial da 049 (Onda 1 / Caderno 3 / N2c-0); só teste isolado
-- Forma oficial de `auth_contas` (dono: 049-banco-unico.sql); copiada verbatim do esquema oficial.
CREATE TABLE IF NOT EXISTS auth_contas (
    pessoa                  TEXT PRIMARY KEY CHECK (length(pessoa) BETWEEN 1 AND 128),
    email                   TEXT NOT NULL UNIQUE
                            CHECK (length(email) BETWEEN 3 AND 254 AND instr(email, '@') > 1),
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 120),
    papel                   TEXT NOT NULL CHECK (papel IN ('administrador', 'usuario')),
    escopo_acesso           TEXT NOT NULL DEFAULT 'completo'
                            CHECK (escopo_acesso IN ('completo', 'so_apps')),
    estado                  TEXT NOT NULL DEFAULT 'ativa'
                            CHECK (estado IN ('convite_pendente', 'ativa', 'suspensa')),
    origem_auth             TEXT NOT NULL DEFAULT 'local'
                            CHECK (origem_auth IN ('local', 'oidc')),
    senha_hash              TEXT CHECK (senha_hash IS NULL OR senha_hash LIKE '$argon2id$v=19$%'),
    totp_segredo_enc        TEXT CHECK (totp_segredo_enc IS NULL OR totp_segredo_enc LIKE 'v2:%'),
    totp_ativo              INTEGER NOT NULL DEFAULT 0 CHECK (totp_ativo IN (0, 1)),
    totp_ultimo_passo       INTEGER CHECK (totp_ultimo_passo IS NULL OR totp_ultimo_passo >= 0),
    totp_pendente_enc       TEXT CHECK (totp_pendente_enc IS NULL OR totp_pendente_enc LIKE 'v2:%'),
    totp_pendente_expira_em INTEGER,
    versao_seguranca        INTEGER NOT NULL DEFAULT 1 CHECK (versao_seguranca >= 1),
    epoca_aparelhos         INTEGER NOT NULL DEFAULT 1 CHECK (epoca_aparelhos >= 1),
    usuario_so              TEXT UNIQUE
                            CHECK (usuario_so IS NULL OR (length(usuario_so) BETWEEN 2 AND 32 AND usuario_so != 'root')),
    uid_so                  INTEGER UNIQUE CHECK (uid_so IS NULL OR uid_so >= 1000),
    area_ativa_id           TEXT,
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    desativado_em           INTEGER,
    CHECK (papel != 'administrador' OR escopo_acesso = 'completo'),
    CHECK (origem_auth != 'local' OR estado = 'convite_pendente' OR senha_hash IS NOT NULL),
    CHECK (totp_ativo = 0 OR totp_segredo_enc IS NOT NULL),
    CHECK (escopo_acesso != 'so_apps' OR (usuario_so IS NULL AND uid_so IS NULL AND area_ativa_id IS NULL)),
    CHECK ((estado = 'suspensa') = (desativado_em IS NOT NULL))
);

-- Forma oficial de `areas` (dono: 049-banco-unico.sql); copiada verbatim do esquema oficial.
CREATE TABLE IF NOT EXISTS areas (
    id                  TEXT PRIMARY KEY
                        CHECK (length(id) BETWEEN 1 AND 63 AND id = lower(id) AND instr(id, '/') = 0 AND instr(id, '..') = 0),
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    raiz_rel            TEXT NOT NULL UNIQUE
                        CHECK (raiz_rel != '' AND substr(raiz_rel, 1, 1) != '/' AND instr(raiz_rel, '..') = 0 AND instr(raiz_rel, '\') = 0),
    arquivada           INTEGER NOT NULL DEFAULT 0 CHECK (arquivada IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    descricao           TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 500),
    cor                 TEXT NOT NULL DEFAULT 'neutro'
                        CHECK (cor IN ('neutro', 'azul', 'verde', 'ambar', 'coral', 'roxo', 'ciano', 'rosa')),
    grupo_so            TEXT NOT NULL DEFAULT '',
    politica_acesso     TEXT NOT NULL DEFAULT 'lista'
                        CHECK (politica_acesso IN ('lista', 'todos_membros', 'somente_admins')),
    dono_pessoa         TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    cota_bytes          INTEGER CHECK (cota_bytes IS NULL OR cota_bytes > 0),
    arquivada_em        INTEGER,
    arquivada_por       TEXT,
    etag                TEXT NOT NULL DEFAULT ''
);

-- Forma oficial de `areas_membros` (dono: 049-banco-unico.sql); copiada verbatim do esquema oficial.
CREATE TABLE IF NOT EXISTS areas_membros (
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    papel_area          TEXT NOT NULL CHECK (papel_area IN ('administrador', 'operador', 'somente_leitura')),
    adicionado_por      TEXT NOT NULL,
    adicionado_em       INTEGER NOT NULL,
    notificacoes_ativas INTEGER NOT NULL DEFAULT 1 CHECK (notificacoes_ativas IN (0, 1)),
    PRIMARY KEY (area_id, pessoa)
);
CREATE INDEX IF NOT EXISTS idx_areas_membros_pessoa ON areas_membros(pessoa);

CREATE TABLE IF NOT EXISTS idempotencia_http (
    pessoa              TEXT NOT NULL,
    metodo              TEXT NOT NULL CHECK (metodo IN ('POST', 'PUT', 'PATCH', 'DELETE')),
    rota                TEXT NOT NULL,
    idempotency_key     TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 16 AND 128),
    corpo_sha256        TEXT NOT NULL CHECK (length(corpo_sha256) = 64),
    status_http         INTEGER NOT NULL CHECK (status_http BETWEEN 100 AND 599),
    resposta_json       TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    PRIMARY KEY (pessoa, metodo, rota, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_idem_criado ON idempotencia_http(criado_em);

CREATE TABLE IF NOT EXISTS uploads_sessoes (
    upload_id           TEXT PRIMARY KEY,
    pessoa              TEXT NOT NULL,
    aparelho_id         TEXT,
    destino             TEXT NOT NULL CHECK (destino IN ('anexo', 'drive', 'arquivo_area', 'ditado')),
    area_id             TEXT REFERENCES areas(id) ON DELETE CASCADE,
    caminho_rel         TEXT,
    nome                TEXT,
    mime                TEXT NOT NULL,
    tamanho_bytes       INTEGER NOT NULL CHECK (tamanho_bytes BETWEEN 1 AND 2147483648),
    offset_bytes        INTEGER NOT NULL DEFAULT 0 CHECK (offset_bytes >= 0 AND offset_bytes <= tamanho_bytes),
    sha256_cliente      TEXT CHECK (sha256_cliente IS NULL OR length(sha256_cliente) = 64),
    politica_conflito   TEXT NOT NULL DEFAULT 'falhar'
                        CHECK (politica_conflito IN ('falhar', 'substituir', 'manter_ambos', 'pular')),
    arquivo_local_id    TEXT,
    estado              TEXT NOT NULL DEFAULT 'aberta'
                        CHECK (estado IN ('aberta', 'concluida', 'cancelada', 'expirada')),
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    ultimo_patch_em     INTEGER,
    CHECK (destino != 'arquivo_area' OR (area_id IS NOT NULL AND caminho_rel IS NOT NULL AND caminho_rel != '')),
    CHECK (destino = 'arquivo_area' OR tamanho_bytes <= 209715200),
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 86400)
);
CREATE INDEX IF NOT EXISTS idx_uploads_pessoa_estado ON uploads_sessoes(pessoa, estado);
CREATE INDEX IF NOT EXISTS idx_uploads_expira        ON uploads_sessoes(expira_em);

-- 1. Estado opcional efêmero de prévia HTML isolada (C5-15.2, ARQ-16, opt-in)
CREATE TABLE IF NOT EXISTS arquivos_estado_previa (
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    pasta_hash          TEXT NOT NULL CHECK (length(pasta_hash) = 64),
    dados_blob          BLOB NOT NULL CHECK (length(dados_blob) <= 1048576),
    atualizado_em       INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    PRIMARY KEY (pessoa, area_id, pasta_hash),
    CHECK (expira_em > atualizado_em)
);
CREATE INDEX IF NOT EXISTS idx_previa_estado_exp ON arquivos_estado_previa(expira_em);

-- 2. Configuração e estado de sync GitHub por área (C5-24, orq-envio)
CREATE TABLE IF NOT EXISTS versoes_sync_config (
    area_id                 TEXT PRIMARY KEY REFERENCES areas(id) ON DELETE CASCADE,
    habilitado              INTEGER NOT NULL DEFAULT 0 CHECK (habilitado IN (0, 1)),
    pausado                 INTEGER NOT NULL DEFAULT 0 CHECK (pausado IN (0, 1)),
    remoto_url              TEXT NOT NULL DEFAULT ''
                            CHECK (remoto_url = '' OR (remoto_url LIKE 'https://%' AND instr(remoto_url, '@') = 0)),
    ramo                    TEXT NOT NULL DEFAULT 'main',
    intervalo_min           INTEGER NOT NULL DEFAULT 15 CHECK (intervalo_min BETWEEN 5 AND 1440),
    modo_integracao         TEXT NOT NULL DEFAULT 'ff_only' CHECK (modo_integracao IN ('ff_only', 'rebase')),
    cofre_ref               TEXT,
    estado                  TEXT NOT NULL DEFAULT 'inativo'
                            CHECK (estado IN ('inativo', 'ok', 'rodando', 'pausado', 'pausado_erro', 'travado')),
    ultimo_commit           TEXT,
    ultimo_sync_em          INTEGER,
    ultimo_erro_motivo      TEXT,
    ultimo_erro_avisado_em  INTEGER,
    rodada_token            TEXT,
    rodada_iniciada_em      INTEGER,
    etag                    TEXT NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    CHECK (habilitado = 0 OR remoto_url != '')
);

-- 3. Marca efêmera de início de turno para isolamento de commit automático (C5-20.1)
CREATE TABLE IF NOT EXISTS versoes_marcas_turno (
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    sessao_id           TEXT NOT NULL,
    turno_id            TEXT NOT NULL,
    pessoa              TEXT NOT NULL,
    retrato_sujo_json   TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    PRIMARY KEY (area_id, sessao_id, turno_id)
);
CREATE INDEX IF NOT EXISTS idx_marcas_turno_criado ON versoes_marcas_turno(criado_em);

-- 4. Metadados de sessões de terminal PTY (C5-25..C5-29; NUNCA armazena teclas/buffer)
CREATE TABLE IF NOT EXISTS terminal_sessoes (
    sessao_term_id      TEXT PRIMARY KEY,
    pessoa              TEXT NOT NULL,
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    no_id               TEXT NOT NULL,
    pasta_rel           TEXT NOT NULL DEFAULT '',
    cols                INTEGER NOT NULL CHECK (cols BETWEEN 20 AND 500),
    rows                INTEGER NOT NULL CHECK (rows BETWEEN 5 AND 200),
    estado              TEXT NOT NULL CHECK (estado IN ('ativa', 'encerrada')),
    criado_em           INTEGER NOT NULL,
    ultima_atividade_em INTEGER NOT NULL,
    encerrado_em        INTEGER,
    codigo_saida        INTEGER,
    motivo_encerramento TEXT,
    clientes_conectados INTEGER NOT NULL DEFAULT 0 CHECK (clientes_conectados >= 0),
    sem_cliente_desde   INTEGER
);
CREATE INDEX IF NOT EXISTS idx_term_pessoa_estado ON terminal_sessoes(pessoa, estado);
CREATE INDEX IF NOT EXISTS idx_term_area_estado   ON terminal_sessoes(area_id, estado);
CREATE INDEX IF NOT EXISTS idx_term_no_estado     ON terminal_sessoes(no_id, estado);

-- 5. Controle determinístico de instruções fixas geradas (C5-30, REC-04)
CREATE TABLE IF NOT EXISTS instrucoes_geradas_estado (
    escopo              TEXT NOT NULL CHECK (escopo IN ('global', 'pessoa', 'area')),
    alvo_id             TEXT NOT NULL,
    hash_sha256         TEXT NOT NULL,
    versao_gerador      INTEGER NOT NULL,
    gerado_em           INTEGER NOT NULL,
    PRIMARY KEY (escopo, alvo_id)
);

-- 6. Catálogo persistido de habilidades instaladas nas 3 camadas (C5-31..C5-34.3 + Nota B1)
CREATE TABLE IF NOT EXISTS habilidades_instaladas (
    id                      TEXT PRIMARY KEY,
    slug                    TEXT NOT NULL,
    camada                  TEXT NOT NULL CHECK (camada IN ('fabrica', 'area', 'pasta', 'pessoal')),
    area_id                 TEXT REFERENCES areas(id) ON DELETE CASCADE,
    pasta_rel               TEXT,
    pessoa                  TEXT,
    origem                  TEXT NOT NULL CHECK (origem IN ('fabrica', 'local', 'pasta', 'arquivo', 'repositorio')),
    origem_ref              TEXT NOT NULL DEFAULT '',
    versao                  TEXT NOT NULL DEFAULT '1.0.0',
    terceiro                INTEGER NOT NULL DEFAULT 0 CHECK (terceiro IN (0, 1)),
    licenca_spdx            TEXT NOT NULL DEFAULT ''
                            CHECK (
                                trim(licenca_spdx) = licenca_spdx AND
                                instr(licenca_spdx, char(9)) = 0 AND
                                instr(licenca_spdx, char(10)) = 0 AND
                                instr(licenca_spdx, char(13)) = 0 AND
                                upper(licenca_spdx) NOT LIKE '%AGPL%' AND
                                replace(upper(licenca_spdx), 'LGPL', 'L_PL') NOT LIKE '%GPL%' AND
                                upper(licenca_spdx) NOT LIKE '%GNU GENERAL PUBLIC%' AND
                                upper(licenca_spdx) NOT LIKE '%GNU AFFERO%'
                            ),
    licenca_aceite_por      TEXT,
    licenca_aceite_em       INTEGER,
    autor_origem            TEXT NOT NULL DEFAULT '',
    origem_url              TEXT NOT NULL DEFAULT ''
                            CHECK (origem_url = '' OR (origem_url LIKE 'https://%' AND length(origem_url) > 8 AND instr(origem_url, '@') = 0)),
    commit_sha              TEXT NOT NULL DEFAULT '',
    caminho_no_pacote       TEXT NOT NULL DEFAULT '',
    ligada                  INTEGER NOT NULL DEFAULT 1 CHECK (ligada IN (0, 1)),
    tem_scripts             INTEGER NOT NULL DEFAULT 0 CHECK (tem_scripts IN (0, 1)),
    manifesto_sha256        TEXT NOT NULL,
    arquivos_sha256_json    TEXT NOT NULL DEFAULT '{}',
    instalada_por           TEXT NOT NULL,
    instalada_em            INTEGER NOT NULL,
    atualizada_em           INTEGER NOT NULL,
    CHECK (
        (camada = 'fabrica' AND origem = 'fabrica' AND terceiro = 0 AND area_id IS NULL AND pasta_rel IS NULL AND pessoa IS NULL) OR
        (camada = 'area'    AND origem != 'fabrica' AND area_id IS NOT NULL AND pasta_rel IS NULL AND pessoa IS NULL) OR
        (camada = 'pasta'   AND origem != 'fabrica' AND area_id IS NOT NULL AND pasta_rel IS NOT NULL AND pasta_rel != '' AND pessoa IS NULL) OR
        (camada = 'pessoal' AND origem != 'fabrica' AND area_id IS NULL AND pasta_rel IS NULL AND pessoa IS NOT NULL)
    ),
    CHECK (origem NOT IN ('arquivo', 'repositorio') OR terceiro = 1),
    CHECK (terceiro = 0 OR trim(licenca_spdx) != ''),
    CHECK (terceiro = 0 OR trim(commit_sha) != ''),
    CHECK (origem != 'repositorio' OR (origem_ref LIKE 'https://%' AND length(origem_ref) > 8 AND instr(origem_ref, '@') = 0 AND origem_url LIKE 'https://%')),
    CHECK (
        (licenca_aceite_por IS NULL AND licenca_aceite_em IS NULL) OR
        (terceiro = 1 AND licenca_aceite_por IS NOT NULL AND trim(licenca_aceite_por) != '' AND licenca_aceite_em IS NOT NULL AND licenca_aceite_em > 0)
    ),
    CHECK (
        terceiro = 0 OR
        licenca_spdx IN ('MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', '0BSD', 'CC0-1.0') OR
        (licenca_aceite_por IS NOT NULL AND licenca_aceite_em IS NOT NULL)
    )
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_hab_unico_escopo
    ON habilidades_instaladas(slug, camada, COALESCE(area_id, ''), COALESCE(pasta_rel, ''), COALESCE(pessoa, ''));
CREATE INDEX IF NOT EXISTS idx_hab_camada_area ON habilidades_instaladas(camada, area_id);

-- 7. Quarentena temporária pré-instalação de habilidades (C5-34, única ou pacote seletivo)
CREATE TABLE IF NOT EXISTS habilidades_quarentena (
    inspecao_id             TEXT PRIMARY KEY,
    pessoa                  TEXT NOT NULL,
    modo                    TEXT NOT NULL DEFAULT 'unica' CHECK (modo IN ('unica', 'pacote')),
    origem                  TEXT NOT NULL CHECK (origem IN ('pasta', 'arquivo', 'repositorio')),
    origem_ref              TEXT NOT NULL,
    itens_selecionados_json TEXT NOT NULL DEFAULT '[]',
    escopo_alvo             TEXT NOT NULL CHECK (escopo_alvo IN ('pessoal', 'equipe', 'pasta')),
    area_id                 TEXT REFERENCES areas(id) ON DELETE CASCADE,
    pasta_rel               TEXT,
    resumo_sha256           TEXT NOT NULL,
    tem_scripts             INTEGER NOT NULL DEFAULT 0 CHECK (tem_scripts IN (0, 1)),
    relatorio_json          TEXT NOT NULL,
    caminho_temp            TEXT NOT NULL,
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER,
    CHECK (
        (escopo_alvo = 'pessoal' AND area_id IS NULL AND pasta_rel IS NULL) OR
        (escopo_alvo = 'equipe'  AND area_id IS NOT NULL AND pasta_rel IS NULL) OR
        (escopo_alvo = 'pasta'   AND area_id IS NOT NULL AND pasta_rel IS NOT NULL AND pasta_rel != '')
    ),
    CHECK (origem != 'repositorio' OR (origem_ref LIKE 'https://%' AND length(origem_ref) > 8 AND instr(origem_ref, '@') = 0)),
    CHECK (
        (modo = 'unica' AND itens_selecionados_json = '[]') OR
        (modo = 'pacote' AND origem IN ('arquivo', 'repositorio') AND json_valid(itens_selecionados_json) AND json_type(itens_selecionados_json) = 'array' AND json_array_length(itens_selecionados_json) > 0)
    ),
    CHECK (expira_em > criado_em)
);
CREATE INDEX IF NOT EXISTS idx_hab_quar_exp ON habilidades_quarentena(expira_em);

-- 7b. Prompts prontos customizados e ativações por escopo (C5-34.4; os 17 embarcados ficam em dados/catalogo-fabrica/)
CREATE TABLE IF NOT EXISTS prompts_prontos (
    id                      TEXT PRIMARY KEY,       -- prm_<ulid>
    slug                    TEXT NOT NULL
                            CHECK (
                                length(slug) BETWEEN 1 AND 63 AND
                                slug GLOB '[a-z0-9]*' AND
                                slug NOT GLOB '*[^a-z0-9-]*'
                            ),
    escopo                  TEXT NOT NULL CHECK (escopo IN ('pessoal', 'equipe')),
    origem                  TEXT NOT NULL DEFAULT 'customizado' CHECK (origem IN ('customizado', 'catalogo')),
    area_id                 TEXT REFERENCES areas(id) ON DELETE CASCADE,
    pessoa                  TEXT,
    categoria               TEXT NOT NULL
                            CHECK (categoria IN (
                                'essencial', 'rust', 'frontend-web', 'api-dados',
                                'seguranca', 'agentes-ia', 'qualidade-testes',
                                'operacao-docs', 'pesquisa-conteudo'
                            )),
    nome                    TEXT NOT NULL CHECK (length(nome) <= 120 AND length(trim(nome)) >= 1),
    resumo                  TEXT NOT NULL DEFAULT '' CHECK (length(resumo) <= 400),
    corpo                   TEXT NOT NULL CHECK (length(corpo) <= 32768 AND length(trim(corpo)) >= 1),
    variaveis_json          TEXT NOT NULL DEFAULT '[]'
                            CHECK (json_valid(variaveis_json) AND json_type(variaveis_json) = 'array'),
    ligado                  INTEGER NOT NULL DEFAULT 1 CHECK (ligado IN (0, 1)),
    etag                    TEXT NOT NULL CHECK (trim(etag) != ''),
    criado_por              TEXT NOT NULL CHECK (trim(criado_por) != ''),
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    CHECK (
        (escopo = 'pessoal' AND area_id IS NULL AND pessoa IS NOT NULL AND trim(pessoa) != '') OR
        (escopo = 'equipe'  AND area_id IS NOT NULL AND pessoa IS NULL)
    )
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_prompts_unico_escopo
    ON prompts_prontos(slug, escopo, COALESCE(area_id, ''), COALESCE(pessoa, ''));
CREATE INDEX IF NOT EXISTS idx_prompts_escopo_area ON prompts_prontos(escopo, area_id);

-- 8. Configuração do motor de ditado (C5-35, C5-36, C5-38)
CREATE TABLE IF NOT EXISTS ditado_config (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    modo                TEXT NOT NULL DEFAULT 'auto' CHECK (modo IN ('auto', 'local', 'externo')),
    idioma_padrao       TEXT NOT NULL DEFAULT 'pt-BR',
    provedor_externo    TEXT,
    chave_ref           TEXT,
    modelo_local        TEXT,
    ociosidade_min      INTEGER NOT NULL DEFAULT 10 CHECK (ociosidade_min BETWEEN 1 AND 60),
    etag                TEXT NOT NULL,
    atualizado_em       INTEGER NOT NULL
);

-- 9. Glossário de termos de ditado (C5-37, teto 100 por (escopo, escopo_id))
CREATE TABLE IF NOT EXISTS ditado_glossario (
    id                  TEXT PRIMARY KEY,
    escopo              TEXT NOT NULL CHECK (escopo IN ('global', 'area', 'pessoa')),
    escopo_id           TEXT NOT NULL,
    termo_canonico      TEXT NOT NULL CHECK (length(termo_canonico) BETWEEN 1 AND 80),
    termo_normalizado   TEXT NOT NULL,
    variacoes_json      TEXT NOT NULL DEFAULT '[]',
    criado_por          TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    UNIQUE (escopo, escopo_id, termo_normalizado)
);
CREATE INDEX IF NOT EXISTS idx_ditado_gloss_escopo ON ditado_glossario(escopo, escopo_id);

CREATE TRIGGER IF NOT EXISTS trg_ditado_glossario_limite_ins
BEFORE INSERT ON ditado_glossario
WHEN (SELECT COUNT(*) FROM ditado_glossario WHERE escopo = NEW.escopo AND escopo_id = NEW.escopo_id) >= 100
BEGIN
    SELECT RAISE(ABORT, 'ditado.glossario_cheio');
END;
CREATE TRIGGER IF NOT EXISTS trg_ditado_glossario_limite_upd
BEFORE UPDATE OF escopo, escopo_id ON ditado_glossario
WHEN (NEW.escopo != OLD.escopo OR NEW.escopo_id != OLD.escopo_id)
 AND (SELECT COUNT(*) FROM ditado_glossario WHERE escopo = NEW.escopo AND escopo_id = NEW.escopo_id) >= 100
BEGIN
    SELECT RAISE(ABORT, 'ditado.glossario_cheio');
END;

-- 10. Cofres externos e locais (C5-39, C5-40; máx. 20 restritos)
CREATE TABLE IF NOT EXISTS cofres_externos (
    id                      TEXT PRIMARY KEY,
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 64),
    provedor                TEXT NOT NULL CHECK (provedor IN ('local_hkdf', 'proton_pass', 'onepassword', 'lastpass', 'bitwarden')),
    escopo                  TEXT NOT NULL CHECK (escopo IN ('pessoal', 'restrito', 'time')),
    dono_pessoa             TEXT,
    prioridade              INTEGER NOT NULL DEFAULT 100,
    credencial_enc          TEXT,
    estado                  TEXT NOT NULL DEFAULT 'nao_testado'
                            CHECK (estado IN ('ativo', 'erro', 'nao_testado')),
    cofres_visiveis_json    TEXT NOT NULL DEFAULT '[]',
    ultimo_teste_em         INTEGER,
    ultimo_erro_sanitizado  TEXT,
    criado_por              TEXT NOT NULL,
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    etag                    TEXT NOT NULL,
    CHECK ((escopo = 'pessoal' AND dono_pessoa IS NOT NULL) OR (escopo IN ('restrito', 'time') AND dono_pessoa IS NULL)),
    CHECK (provedor = 'local_hkdf' OR credencial_enc IS NOT NULL)
);
CREATE TRIGGER IF NOT EXISTS trg_cofres_limite_restritos
BEFORE INSERT ON cofres_externos
WHEN NEW.escopo = 'restrito'
 AND (SELECT COUNT(*) FROM cofres_externos WHERE escopo = 'restrito') >= 20
BEGIN
    SELECT RAISE(ABORT, 'cofre.limite_restritos');
END;
CREATE TRIGGER IF NOT EXISTS trg_cofres_limite_restritos_upd
BEFORE UPDATE OF escopo ON cofres_externos
WHEN OLD.escopo != 'restrito'
 AND NEW.escopo = 'restrito'
 AND (SELECT COUNT(*) FROM cofres_externos WHERE escopo = 'restrito') >= 20
BEGIN
    SELECT RAISE(ABORT, 'cofre.limite_restritos');
END;
CREATE INDEX IF NOT EXISTS idx_cofres_escopo_prio ON cofres_externos(escopo, prioridade);
CREATE INDEX IF NOT EXISTS idx_cofres_dono        ON cofres_externos(dono_pessoa) WHERE dono_pessoa IS NOT NULL;

CREATE TABLE IF NOT EXISTS cofres_acessos (
    cofre_id            TEXT NOT NULL REFERENCES cofres_externos(id) ON DELETE CASCADE,
    pessoa              TEXT NOT NULL,
    adicionado_por      TEXT NOT NULL,
    adicionado_em       INTEGER NOT NULL,
    PRIMARY KEY (cofre_id, pessoa)
);
CREATE INDEX IF NOT EXISTS idx_cofres_acessos_pessoa ON cofres_acessos(pessoa);

-- 11. Chaves gerenciadas e pedidos seguros pedir_chave (C5-41)
CREATE TABLE IF NOT EXISTS chaves_cofre (
    id                  TEXT PRIMARY KEY,
    nome                TEXT NOT NULL,
    escopo              TEXT NOT NULL CHECK (escopo IN ('pessoal', 'restrito', 'time', 'app')),
    dono_ou_app_id      TEXT NOT NULL,
    cofre_id            TEXT NOT NULL REFERENCES cofres_externos(id) ON DELETE RESTRICT,
    tipo_valor          TEXT NOT NULL CHECK (tipo_valor IN ('secreto_local', 'referencia_externa')),
    valor_enc           TEXT NOT NULL,
    sufixo_mascarado    TEXT NOT NULL,
    servico             TEXT NOT NULL DEFAULT '',
    finalidade          TEXT NOT NULL DEFAULT '',
    expira_em           INTEGER,
    criado_por          TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    rotacionado_em      INTEGER NOT NULL,
    etag                TEXT NOT NULL,
    tipo                TEXT NOT NULL DEFAULT 'api'
        CHECK (tipo IN ('senha', 'env', 'api', 'oauth')),
    uso                 TEXT NOT NULL DEFAULT 'intermediado'
        CHECK (uso IN ('intermediado', 'processo')),
    alvos_json          TEXT NOT NULL DEFAULT '[]'
        CHECK (json_valid(alvos_json) AND json_type(alvos_json) = 'array'
               AND json_array_length(alvos_json) <= 16),
    area_id             TEXT CHECK (area_id IS NULL OR length(area_id) BETWEEN 1 AND 64),
    campos_enc          TEXT,
    campos_meta_json    TEXT NOT NULL DEFAULT '[]'
        CHECK (json_valid(campos_meta_json) AND json_type(campos_meta_json) = 'array'
               AND json_array_length(campos_meta_json) <= 16),
    UNIQUE (nome, escopo, dono_ou_app_id),
    CHECK (escopo != 'time'     OR dono_ou_app_id = '_'),
    CHECK (escopo != 'restrito' OR dono_ou_app_id = cofre_id),
    CHECK (escopo NOT IN ('pessoal', 'app') OR dono_ou_app_id NOT IN ('', '_'))
);
CREATE INDEX IF NOT EXISTS idx_chaves_escopo_dono ON chaves_cofre(escopo, dono_ou_app_id);
CREATE INDEX IF NOT EXISTS idx_chaves_cofre_id    ON chaves_cofre(cofre_id);

CREATE TRIGGER IF NOT EXISTS trg_chaves_coerencia_ins
BEFORE INSERT ON chaves_cofre
WHEN NOT EXISTS (
    SELECT 1 FROM cofres_externos c
     WHERE c.id = NEW.cofre_id
       AND ((NEW.escopo = 'pessoal'  AND c.escopo = 'pessoal'  AND c.dono_pessoa = NEW.dono_ou_app_id)
         OR (NEW.escopo = 'restrito' AND c.escopo = 'restrito')
         OR (NEW.escopo = 'time'     AND c.escopo = 'time')
         OR (NEW.escopo = 'app'      AND c.escopo = 'time' AND c.provedor = 'local_hkdf'))
       AND ((NEW.tipo_valor = 'secreto_local'      AND c.provedor = 'local_hkdf')
         OR (NEW.tipo_valor = 'referencia_externa' AND c.provedor != 'local_hkdf'))
)
BEGIN
    SELECT RAISE(ABORT, 'chave.cofre_incompativel');
END;
CREATE TRIGGER IF NOT EXISTS trg_chaves_coerencia_upd
BEFORE UPDATE OF escopo, dono_ou_app_id, cofre_id, tipo_valor ON chaves_cofre
WHEN NOT EXISTS (
    SELECT 1 FROM cofres_externos c
     WHERE c.id = NEW.cofre_id
       AND ((NEW.escopo = 'pessoal'  AND c.escopo = 'pessoal'  AND c.dono_pessoa = NEW.dono_ou_app_id)
         OR (NEW.escopo = 'restrito' AND c.escopo = 'restrito')
         OR (NEW.escopo = 'time'     AND c.escopo = 'time')
         OR (NEW.escopo = 'app'      AND c.escopo = 'time' AND c.provedor = 'local_hkdf'))
       AND ((NEW.tipo_valor = 'secreto_local'      AND c.provedor = 'local_hkdf')
         OR (NEW.tipo_valor = 'referencia_externa' AND c.provedor != 'local_hkdf'))
)
BEGIN
    SELECT RAISE(ABORT, 'chave.cofre_incompativel');
END;

CREATE TABLE IF NOT EXISTS chaves_pedidos (
    id                  TEXT PRIMARY KEY,
    pessoa_alvo         TEXT NOT NULL,
    sessao_id           TEXT NOT NULL,
    agente              TEXT NOT NULL,
    nome                TEXT NOT NULL,
    servico             TEXT NOT NULL,
    pra                 TEXT NOT NULL,
    onde                TEXT,
    app_slug            TEXT,
    estado              TEXT NOT NULL DEFAULT 'pendente'
                        CHECK (estado IN ('pendente', 'guardada', 'recusada', 'expirada')),
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    resolvido_em        INTEGER,
    tipo                TEXT NOT NULL DEFAULT 'api'
                        CHECK (tipo IN ('senha', 'env', 'api', 'oauth')),
    uso                 TEXT NOT NULL DEFAULT 'intermediado'
                        CHECK (uso IN ('intermediado', 'processo')),
    alvos_json          TEXT NOT NULL DEFAULT '[]'
                        CHECK (json_valid(alvos_json) AND json_type(alvos_json) = 'array'
                               AND json_array_length(alvos_json) <= 16),
    campos_json         TEXT NOT NULL DEFAULT '[]'
                        CHECK (json_valid(campos_json) AND json_type(campos_json) = 'array'
                               AND json_array_length(campos_json) <= 16)
);
CREATE INDEX IF NOT EXISTS idx_chaves_pedidos_alvo ON chaves_pedidos(pessoa_alvo, estado, expira_em);

-- 12. Outbox transacional único (`CM-2.4` / `049-banco-unico.sql`: fonte única de seq_global)
CREATE TABLE IF NOT EXISTS eventos_outbox (
    seq_global          INTEGER PRIMARY KEY AUTOINCREMENT,
    evento_id           INTEGER,
    sessao_id           TEXT NOT NULL DEFAULT '',
    no_id               TEXT NOT NULL DEFAULT '',
    area_id             TEXT NOT NULL DEFAULT '',
    pessoa              TEXT NOT NULL DEFAULT '',
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 128),
    hora                TEXT NOT NULL DEFAULT '',
    envelope_json       TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    copiado_em          INTEGER
);
CREATE INDEX IF NOT EXISTS idx_eventos_outbox_pendente ON eventos_outbox(seq_global) WHERE copiado_em IS NULL;
CREATE INDEX IF NOT EXISTS idx_eventos_outbox_copiado  ON eventos_outbox(copiado_em) WHERE copiado_em IS NOT NULL;
CREATE TRIGGER IF NOT EXISTS trg_eventos_outbox_bloqueia_efemeros
BEFORE INSERT ON eventos_outbox
WHEN NEW.nome IN ('tela.abrir_arquivo', 'tela.abrir_pasta')
BEGIN
    SELECT RAISE(ABORT, 'evento.efemero_proibido');
END;
"#;

/// DDL canônico idempotente (`2x`) de `eventos.db` para `CADERNO-5` §8.2:
/// - `eventos_consumo` + `eventos_consumo_meta` compatíveis com `003-eventos-consumo.sql` (sem
///   `AUTOINCREMENT` em `seq_global`, preservando 1:1 o `seq_global` de `nucleo.db::eventos_outbox`)
///   e trigger bloqueando persistência dos eventos efêmeros `tela.abrir_arquivo` / `tela.abrir_pasta`;
/// - `auditoria_c5` append-only (retenção 365 dias, `S-38`: trigger bloqueando `UPDATE` e `DELETE` de
///   linha com menos de 365 dias; a forma oficial é a da `006-auditoria-c5-retencao.sql`);
/// - `registro` compatível com `001-esquema-eventos.sql`.
pub const DDL_EVENTOS_C5: &str = r#"
CREATE TABLE IF NOT EXISTS eventos_consumo (
    seq_global          INTEGER PRIMARY KEY,
    evento_id           INTEGER UNIQUE,
    sessao_id           TEXT NOT NULL DEFAULT '',
    no_id               TEXT NOT NULL DEFAULT '',
    area_id             TEXT NOT NULL DEFAULT '',
    pessoa              TEXT NOT NULL DEFAULT '',
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 128),
    hora                TEXT NOT NULL DEFAULT '',
    envelope_json       TEXT NOT NULL,
    tamanho_bytes       INTEGER NOT NULL DEFAULT 0 CHECK (tamanho_bytes >= 0),
    criado_em           INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ev_consumo_sessao_ev  ON eventos_consumo(sessao_id, evento_id) WHERE sessao_id != '' AND evento_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_ev_consumo_sessao_seq ON eventos_consumo(sessao_id, seq_global) WHERE sessao_id != '';
CREATE INDEX IF NOT EXISTS idx_ev_consumo_no_seq     ON eventos_consumo(no_id, seq_global) WHERE no_id != '';
CREATE INDEX IF NOT EXISTS idx_ev_consumo_area_seq   ON eventos_consumo(area_id, seq_global) WHERE area_id != '';
CREATE INDEX IF NOT EXISTS idx_ev_consumo_criado     ON eventos_consumo(criado_em, seq_global);

CREATE TABLE IF NOT EXISTS eventos_consumo_meta (
    id                          INTEGER PRIMARY KEY CHECK (id = 1),
    total_bytes                 INTEGER NOT NULL DEFAULT 0 CHECK (total_bytes >= 0),
    total_linhas                INTEGER NOT NULL DEFAULT 0 CHECK (total_linhas >= 0),
    ultimo_evento_id            INTEGER NOT NULL DEFAULT 0 CHECK (ultimo_evento_id >= 0),
    ultimo_auditoria_outbox_id  INTEGER NOT NULL DEFAULT 0 CHECK (ultimo_auditoria_outbox_id >= 0)
);

INSERT INTO eventos_consumo_meta (id, total_bytes, total_linhas, ultimo_evento_id, ultimo_auditoria_outbox_id)
VALUES (1, 0, 0, 0, 0)
ON CONFLICT(id) DO NOTHING;

CREATE TRIGGER IF NOT EXISTS trg_ev_consumo_meta_ins
AFTER INSERT ON eventos_consumo
BEGIN
    UPDATE eventos_consumo_meta
       SET total_bytes = total_bytes + NEW.tamanho_bytes,
           total_linhas = total_linhas + 1,
           ultimo_evento_id = CASE
               WHEN NEW.evento_id IS NOT NULL AND NEW.evento_id > ultimo_evento_id THEN NEW.evento_id
               ELSE ultimo_evento_id
           END
     WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_ev_consumo_meta_del
AFTER DELETE ON eventos_consumo
BEGIN
    UPDATE eventos_consumo_meta
       SET total_bytes = CASE
               WHEN total_bytes >= OLD.tamanho_bytes THEN total_bytes - OLD.tamanho_bytes
               ELSE 0
           END,
           total_linhas = CASE
               WHEN total_linhas > 0 THEN total_linhas - 1
               ELSE 0
           END
     WHERE id = 1;
END;

-- Garantia em banco de C5-17.3 / §8.2: eventos efêmeros NUNCA entram em eventos_consumo.
CREATE TRIGGER IF NOT EXISTS trg_ev_consumo_bloqueia_efemeros
BEFORE INSERT ON eventos_consumo
WHEN NEW.nome IN ('tela.abrir_arquivo', 'tela.abrir_pasta')
BEGIN
    SELECT RAISE(ABORT, 'evento.efemero_proibido');
END;

CREATE TABLE IF NOT EXISTS registro (
    id      INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    email   TEXT NOT NULL,
    via     TEXT NOT NULL,
    acao    TEXT NOT NULL,
    alvo    TEXT DEFAULT '' NOT NULL,
    detalhe TEXT DEFAULT '' NOT NULL,
    em      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS registro_em ON registro (em);

-- Auditoria append-only do Caderno 5 (C5-07.3, C5-18..24, C5-29.4, C5-34, C5-42, C5-44; retenção 365 d).
-- NUNCA armazena conteúdo de arquivo, teclas/saída de terminal ou valores secretos em claro.
CREATE TABLE IF NOT EXISTS auditoria_c5 (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    categoria       TEXT NOT NULL CHECK (categoria IN (
                        'caminho_trancado',
                        'execucao_automatica',
                        'historico_protegido',
                        'git_seg12',
                        'git_lock_orfao',
                        'terminal',
                        'habilidade',
                        'prompt',
                        'catalogo',
                        'cofre',
                        'chave',
                        'ditado',
                        'upload',
                        'wrapper_transitorio'
                    )),
    acao            TEXT NOT NULL CHECK (length(acao) BETWEEN 1 AND 80),
    pessoa          TEXT NOT NULL DEFAULT '',
    area_id         TEXT NOT NULL DEFAULT '',
    alvo            TEXT NOT NULL DEFAULT '',
    motivo          TEXT NOT NULL DEFAULT '',
    resultado       TEXT NOT NULL DEFAULT '',
    detalhes_json   TEXT NOT NULL DEFAULT '{}',
    criado_em       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auditoria_c5_criado   ON auditoria_c5(criado_em);
CREATE INDEX IF NOT EXISTS idx_auditoria_c5_pessoa   ON auditoria_c5(pessoa, criado_em);
CREATE INDEX IF NOT EXISTS idx_auditoria_c5_cat_area ON auditoria_c5(categoria, area_id, criado_em);

CREATE TRIGGER IF NOT EXISTS trg_auditoria_c5_imutavel_upd
BEFORE UPDATE ON auditoria_c5
BEGIN
    SELECT RAISE(ABORT, 'auditoria_c5.somente_acrescimo');
END;

-- Só a purga de linha com 365 dias ou mais passa (S-38; 006-auditoria-c5-retencao.sql).
CREATE TRIGGER IF NOT EXISTS trg_auditoria_c5_imutavel_del
BEFORE DELETE ON auditoria_c5
WHEN OLD.criado_em > CAST(strftime('%s', 'now') AS INTEGER) - 31536000
BEGIN
    SELECT RAISE(ABORT, 'auditoria_c5.somente_acrescimo');
END;
"#;

const CAMPOS_SENSIVEIS_PROIBIDOS_LOG: [&str; 20] = [
    "valor",
    "valor_enc",
    "credencial",
    "credencial_enc",
    "chave_externa",
    "nova_chave_externa",
    "teclas",
    "saida_bruta",
    "conteudo",
    "senha",
    "token",
    "segredo",
    "secret",
    "password",
    "api_key",
    "dados_b64",
    "access_token",
    "refresh_token",
    "private_key",
    "chave_privada",
];

// =========================================================================
// Utilitários de transação `BEGIN IMMEDIATE`, conversões seguras e erros
// =========================================================================

enum DesfechoTx<T> {
    Confirmar(T),
    ConfirmarComErro(ErroC5),
    Reverter(ErroC5),
}

fn erro_sqlite_ocupado(err: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db_err) = err {
        let msg = db_err.message().to_ascii_lowercase();
        return msg.contains("database is locked")
            || msg.contains("database table is locked")
            || db_err.code().as_deref() == Some("5")
            || db_err.code().as_deref() == Some("6");
    }
    false
}

fn mapear_erro_sqlx(contexto: &str, err: sqlx::Error) -> ErroC5 {
    if let sqlx::Error::Database(db_err) = &err {
        let msg = db_err.message();
        if msg.contains("cofre.limite_restritos") {
            return ErroC5::improprio(
                "cofre.limite_restritos",
                "Limite máximo de 20 cofres restritos por instalação atingido.",
            );
        }
        if msg.contains("chave.cofre_incompativel") {
            return ErroC5::invalido(
                "chave.cofre_incompativel",
                "Escopo, titular ou tipo de valor da chave incompatível com o cofre informado.",
            );
        }
        if msg.contains("colab.conta_estritamente_pessoal") {
            return ErroC5::proibido(
                "colab.conta_estritamente_pessoal",
                "Contas Google Colab são estritamente pessoais e não aceitam concessões.",
            );
        }
        if msg.contains("colab.chave_cofre_incompativel") {
            return ErroC5::improprio(
                "colab.chave_cofre_incompativel",
                "Chave OAuth de conta Google Colab deve permanecer pessoal, tipo oauth e uso intermediado.",
            );
        }
        if msg.contains("ditado.glossario_cheio") {
            return ErroC5::improprio(
                "ditado.glossario_cheio",
                "Teto de 100 termos por escopo atingido no glossário.",
            );
        }
        if msg.contains("evento.efemero_proibido") {
            return ErroC5::invalido(
                "evento.efemero_proibido",
                "Eventos efêmeros tela.abrir_arquivo e tela.abrir_pasta não podem ser persistidos.",
            );
        }
        if msg.contains("auditoria_c5.somente_acrescimo") {
            return ErroC5::proibido(
                "auditoria.somente_acrescimo",
                "Trilha de auditoria C5 é estritamente somente acréscimo.",
            );
        }
        if db_err.is_unique_violation() {
            return ErroC5::conflito(
                "banco.duplicado",
                format!("{contexto}: registro já existente (violação de unicidade)."),
            );
        }
        if db_err.is_foreign_key_violation() {
            return ErroC5::conflito(
                "banco.integridade_referencial",
                format!("{contexto}: referência inexistente ou protegida por chave estrangeira."),
            );
        }
        if db_err.is_check_violation() {
            return ErroC5::invalido(
                "banco.restricao_invalida",
                format!("{contexto}: violação de restrição CHECK no esquema."),
            );
        }
    }
    ErroC5::interno(
        "banco.erro_sqlite",
        format!("{contexto}: falha de persistência SQLite."),
    )
}

/// Guarda RAII para conexões usadas em `BEGIN IMMEDIATE`: só desarma após `commit`/`rollback`
/// confirmado com `!is_in_transaction()`. Qualquer cancelamento/drop em `.await` (inclusive dentro
/// de `begin_with("BEGIN IMMEDIATE")`) fecha a conexão via `close_on_drop()`, impedindo vazamento
/// de transação suja para o pool (`pool = 1`).
struct GuardaConexaoImediata {
    conn: PoolConnection<Sqlite>,
    limpa: bool,
}

impl GuardaConexaoImediata {
    fn nova(conn: PoolConnection<Sqlite>) -> Self {
        Self { conn, limpa: false }
    }

    fn conexao_ref(&self) -> &SqliteConnection {
        &self.conn
    }

    fn conexao_mut(&mut self) -> &mut SqliteConnection {
        &mut self.conn
    }

    fn desarmar_se_limpa(&mut self) {
        if !sqlx::Connection::is_in_transaction(&*self.conn) {
            self.limpa = true;
        } else {
            self.conn.close_on_drop();
        }
    }
}

impl Drop for GuardaConexaoImediata {
    fn drop(&mut self) {
        if !self.limpa || sqlx::Connection::is_in_transaction(&*self.conn) {
            self.conn.close_on_drop();
        }
    }
}

/// Abre um `SqlitePool` configurado para o Caderno 5 (`WAL`, `NORMAL`, `foreign_keys = ON`,
/// `busy_timeout = 15 s`) com `.after_release` descartando conexões que ainda estejam com
/// transação aberta (segunda linha de defesa contra cancelamento/drop de futures sob `pool = 1`).
pub async fn abrir_pool_sqlite_c5(
    caminho: &Path,
    max_connections: u32,
) -> Result<SqlitePool, ErroC5> {
    let opts = SqliteConnectOptions::new()
        .filename(caminho)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(15));
    SqlitePoolOptions::new()
        .max_connections(max_connections.max(1))
        .after_release(|conn, _| {
            Box::pin(async move { Ok(!sqlx::Connection::is_in_transaction(conn)) })
        })
        .connect_with(opts)
        .await
        .map_err(|e| mapear_erro_sqlx("abrir_pool_sqlite_c5", e))
}

async fn adquirir_guarda_conexao_preparada(
    pool: &SqlitePool,
    contexto: &'static str,
) -> Result<GuardaConexaoImediata, ErroC5> {
    let conn = pool
        .acquire()
        .await
        .map_err(|e| mapear_erro_sqlx(contexto, e))?;
    let mut guarda = GuardaConexaoImediata::nova(conn);
    sqlx::Executor::execute(guarda.conexao_mut(), "PRAGMA foreign_keys = ON;")
        .await
        .map_err(|e| mapear_erro_sqlx(contexto, e))?;
    sqlx::Executor::execute(guarda.conexao_mut(), "PRAGMA busy_timeout = 15000;")
        .await
        .map_err(|e| mapear_erro_sqlx(contexto, e))?;
    Ok(guarda)
}

macro_rules! tx_imediata_desfecho {
    ($pool:expr, $ctx:expr, $lbl:lifetime, async |$conn:ident| $corpo:expr $(,)?) => {{
        let _tx_ctx: &'static str = $ctx;
        let mut _tx_guarda = adquirir_guarda_conexao_preparada($pool, _tx_ctx).await?;
        let (_tx_res, _tx_limpa): (Result<_, ErroC5>, bool) = {
            let mut _tx_guard = {
                const MAX_TENTATIVAS: usize = 32;
                let mut tentativa = 0usize;
                loop {
                    if tentativa > 0
                        && sqlx::Connection::is_in_transaction(_tx_guarda.conexao_ref())
                    {
                        return Err(ErroC5::indisponivel(
                            "banco.ocupado",
                            format!(
                                "{_tx_ctx}: conexão SQLite permaneceu em transação durante retry."
                            ),
                        ));
                    }
                    match sqlx::Connection::begin_with(
                        _tx_guarda.conexao_mut(),
                        "BEGIN IMMEDIATE",
                    )
                    .await
                    {
                        Ok(tx) => break tx,
                        Err(e) if erro_sqlite_ocupado(&e) && tentativa + 1 < MAX_TENTATIVAS => {
                            tentativa += 1;
                            tokio::task::yield_now().await;
                        }
                        Err(e) if erro_sqlite_ocupado(&e) => {
                            return Err(ErroC5::indisponivel(
                                "banco.ocupado",
                                format!(
                                    "{_tx_ctx}: banco SQLite ocupado após tentativas de BEGIN IMMEDIATE."
                                ),
                            ));
                        }
                        Err(e) => return Err(mapear_erro_sqlx(_tx_ctx, e)),
                    }
                }
            };
            let _tx_desfecho: DesfechoTx<_> = async {
                $lbl: {
                    let $conn: &mut SqliteConnection = &mut *_tx_guard;
                    $corpo
                }
            }
            .await;
            match _tx_desfecho {
                DesfechoTx::Confirmar(valor) => match _tx_guard.commit().await {
                    Ok(()) => (Ok(valor), true),
                    Err(e) => (Err(mapear_erro_sqlx(_tx_ctx, e)), false),
                },
                DesfechoTx::ConfirmarComErro(erro) => match _tx_guard.commit().await {
                    Ok(()) => (Err(erro), true),
                    Err(e) => (Err(mapear_erro_sqlx(_tx_ctx, e)), false),
                },
                DesfechoTx::Reverter(erro) => {
                    let rb_ok = _tx_guard.rollback().await.is_ok();
                    (Err(erro), rb_ok)
                }
            }
        };
        if _tx_limpa {
            _tx_guarda.desarmar_se_limpa();
        }
        _tx_res
    }};
}

macro_rules! tx_imediata {
    ($pool:expr, $ctx:expr, $lbl:lifetime, async |$conn:ident| $corpo:expr $(,)?) => {{
        let _tx_ctx: &'static str = $ctx;
        let mut _tx_guarda = adquirir_guarda_conexao_preparada($pool, _tx_ctx).await?;
        let (_tx_res, _tx_limpa): (Result<_, ErroC5>, bool) = {
            let mut _tx_guard = {
                const MAX_TENTATIVAS: usize = 32;
                let mut tentativa = 0usize;
                loop {
                    if tentativa > 0
                        && sqlx::Connection::is_in_transaction(_tx_guarda.conexao_ref())
                    {
                        return Err(ErroC5::indisponivel(
                            "banco.ocupado",
                            format!(
                                "{_tx_ctx}: conexão SQLite permaneceu em transação durante retry."
                            ),
                        ));
                    }
                    match sqlx::Connection::begin_with(
                        _tx_guarda.conexao_mut(),
                        "BEGIN IMMEDIATE",
                    )
                    .await
                    {
                        Ok(tx) => break tx,
                        Err(e) if erro_sqlite_ocupado(&e) && tentativa + 1 < MAX_TENTATIVAS => {
                            tentativa += 1;
                            tokio::task::yield_now().await;
                        }
                        Err(e) if erro_sqlite_ocupado(&e) => {
                            return Err(ErroC5::indisponivel(
                                "banco.ocupado",
                                format!(
                                    "{_tx_ctx}: banco SQLite ocupado após tentativas de BEGIN IMMEDIATE."
                                ),
                            ));
                        }
                        Err(e) => return Err(mapear_erro_sqlx(_tx_ctx, e)),
                    }
                }
            };
            let _res: Result<_, ErroC5> = async {
                $lbl: {
                    let $conn: &mut SqliteConnection = &mut *_tx_guard;
                    $corpo
                }
            }
            .await;
            match _res {
                Ok(valor) => match _tx_guard.commit().await {
                    Ok(()) => (Ok(valor), true),
                    Err(e) => (Err(mapear_erro_sqlx(_tx_ctx, e)), false),
                },
                Err(erro) => {
                    let rb_ok = _tx_guard.rollback().await.is_ok();
                    (Err(erro), rb_ok)
                }
            }
        };
        if _tx_limpa {
            _tx_guarda.desarmar_se_limpa();
        }
        _tx_res
    }};
    ($pool:expr, $ctx:expr, async |$conn:ident| $corpo:expr $(,)?) => {{
        let _tx_ctx: &'static str = $ctx;
        let mut _tx_guarda = adquirir_guarda_conexao_preparada($pool, _tx_ctx).await?;
        let (_tx_res, _tx_limpa): (Result<_, ErroC5>, bool) = {
            let mut _tx_guard = {
                const MAX_TENTATIVAS: usize = 32;
                let mut tentativa = 0usize;
                loop {
                    if tentativa > 0
                        && sqlx::Connection::is_in_transaction(_tx_guarda.conexao_ref())
                    {
                        return Err(ErroC5::indisponivel(
                            "banco.ocupado",
                            format!(
                                "{_tx_ctx}: conexão SQLite permaneceu em transação durante retry."
                            ),
                        ));
                    }
                    match sqlx::Connection::begin_with(
                        _tx_guarda.conexao_mut(),
                        "BEGIN IMMEDIATE",
                    )
                    .await
                    {
                        Ok(tx) => break tx,
                        Err(e) if erro_sqlite_ocupado(&e) && tentativa + 1 < MAX_TENTATIVAS => {
                            tentativa += 1;
                            tokio::task::yield_now().await;
                        }
                        Err(e) if erro_sqlite_ocupado(&e) => {
                            return Err(ErroC5::indisponivel(
                                "banco.ocupado",
                                format!(
                                    "{_tx_ctx}: banco SQLite ocupado após tentativas de BEGIN IMMEDIATE."
                                ),
                            ));
                        }
                        Err(e) => return Err(mapear_erro_sqlx(_tx_ctx, e)),
                    }
                }
            };
            let _res: Result<_, ErroC5> = async {
                let $conn: &mut SqliteConnection = &mut *_tx_guard;
                $corpo
            }
            .await;
            match _res {
                Ok(valor) => match _tx_guard.commit().await {
                    Ok(()) => (Ok(valor), true),
                    Err(e) => (Err(mapear_erro_sqlx(_tx_ctx, e)), false),
                },
                Err(erro) => {
                    let rb_ok = _tx_guard.rollback().await.is_ok();
                    (Err(erro), rb_ok)
                }
            }
        };
        if _tx_limpa {
            _tx_guarda.desarmar_se_limpa();
        }
        _tx_res
    }};
}

fn u64_para_i64(valor: u64, campo: &str) -> Result<i64, ErroC5> {
    i64::try_from(valor).map_err(|_| {
        ErroC5::invalido(
            "banco.inteiro_fora_faixa",
            format!("Campo '{campo}' excede o limite de inteiro 64-bit assinado."),
        )
    })
}

fn i64_para_u64(valor: i64, campo: &str) -> Result<u64, ErroC5> {
    u64::try_from(valor).map_err(|_| {
        ErroC5::interno(
            "banco.inteiro_negativo",
            format!("Campo '{campo}' persistido com valor negativo inesperado."),
        )
    })
}

fn i64_para_usize(valor: i64, campo: &str) -> Result<usize, ErroC5> {
    usize::try_from(valor).map_err(|_| {
        ErroC5::interno(
            "banco.inteiro_invalido",
            format!("Campo '{campo}' fora da faixa usize."),
        )
    })
}

fn i64_para_u16(valor: i64, campo: &str) -> Result<u16, ErroC5> {
    u16::try_from(valor).map_err(|_| {
        ErroC5::interno(
            "banco.inteiro_invalido",
            format!("Campo '{campo}' fora da faixa u16."),
        )
    })
}

fn i64_para_u32(valor: i64, campo: &str) -> Result<u32, ErroC5> {
    u32::try_from(valor).map_err(|_| {
        ErroC5::interno(
            "banco.inteiro_invalido",
            format!("Campo '{campo}' fora da faixa u32."),
        )
    })
}

fn i64_para_i32(valor: i64, campo: &str) -> Result<i32, ErroC5> {
    i32::try_from(valor).map_err(|_| {
        ErroC5::interno(
            "banco.inteiro_invalido",
            format!("Campo '{campo}' fora da faixa i32."),
        )
    })
}

fn validar_identificador_simples(
    valor: &str,
    campo: &str,
    max_len: usize,
) -> Result<String, ErroC5> {
    let limpo = valor.trim();
    if limpo.is_empty() || limpo.len() > max_len || contem_controle_ou_m73(limpo) {
        return Err(ErroC5::invalido(
            "entrada.campo_invalido",
            format!("Campo '{campo}' vazio, longo demais ou com caracteres de controle."),
        ));
    }
    Ok(limpo.to_owned())
}

fn json_contem_campo_sensivel(valor: &Value) -> bool {
    match valor {
        Value::Object(mapa) => {
            for (chave, sub) in mapa {
                let low = chave.to_ascii_lowercase();
                if CAMPOS_SENSIVEIS_PROIBIDOS_LOG.contains(&low.as_str()) {
                    return true;
                }
                if json_contem_campo_sensivel(sub) {
                    return true;
                }
            }
            false
        }
        Value::Array(itens) => itens.iter().any(json_contem_campo_sensivel),
        _ => false,
    }
}

// =========================================================================
// Aplicação idempotente (2x) dos esquemas SQLite (`nucleo.db` e `eventos.db`)
// =========================================================================

macro_rules! impl_from_row_sqlite {
    ($tipo:ident { $($campo:ident),+ $(,)? }) => {
        impl<'r> FromRow<'r, SqliteRow> for $tipo {
            fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
                Ok(Self {
                    $(
                        $campo: row.try_get(stringify!($campo))?,
                    )+
                })
            }
        }
    };
}

#[derive(Debug)]
struct LinhaColunaPragma {
    name: String,
}
impl_from_row_sqlite!(LinhaColunaPragma { name });

async fn garantir_coluna_ultimo_patch_uploads(conn: &mut SqliteConnection) -> Result<(), ErroC5> {
    let colunas: Vec<LinhaColunaPragma> = sqlx::query_as("PRAGMA table_info(uploads_sessoes)")
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlx("table_info(uploads_sessoes)", e))?;
    let possui = colunas.iter().any(|c| c.name == "ultimo_patch_em");
    if !possui {
        sqlx::raw_sql("ALTER TABLE uploads_sessoes ADD COLUMN ultimo_patch_em INTEGER;")
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("alter uploads_sessoes ultimo_patch_em", e))?;
    }
    sqlx::raw_sql(
        "CREATE INDEX IF NOT EXISTS idx_uploads_estado_patch ON uploads_sessoes(estado, ultimo_patch_em);",
    )
    .execute(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlx("index uploads_sessoes ultimo_patch_em", e))?;
    Ok(())
}

async fn garantir_coluna_politica_acesso_areas(conn: &mut SqliteConnection) -> Result<(), ErroC5> {
    let colunas: Vec<LinhaColunaPragma> = sqlx::query_as("PRAGMA table_info(areas)")
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlx("table_info(areas)", e))?;
    let possui = colunas.iter().any(|c| c.name == "politica_acesso");
    if !possui {
        sqlx::raw_sql(
            "ALTER TABLE areas ADD COLUMN politica_acesso TEXT NOT NULL DEFAULT 'lista' \
             CHECK (politica_acesso IN ('lista', 'todos_membros', 'somente_admins'));",
        )
        .execute(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlx("alter areas politica_acesso", e))?;
    }
    Ok(())
}

async fn garantir_colunas_terminal_clientes(conn: &mut SqliteConnection) -> Result<(), ErroC5> {
    let colunas: Vec<LinhaColunaPragma> = sqlx::query_as("PRAGMA table_info(terminal_sessoes)")
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlx("table_info(terminal_sessoes)", e))?;
    if !colunas.iter().any(|c| c.name == "clientes_conectados") {
        sqlx::raw_sql(
            "ALTER TABLE terminal_sessoes ADD COLUMN clientes_conectados INTEGER NOT NULL DEFAULT 0 \
             CHECK (clientes_conectados >= 0);",
        )
        .execute(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlx("alter terminal_sessoes clientes_conectados", e))?;
    }
    if !colunas.iter().any(|c| c.name == "sem_cliente_desde") {
        sqlx::raw_sql("ALTER TABLE terminal_sessoes ADD COLUMN sem_cliente_desde INTEGER;")
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("alter terminal_sessoes sem_cliente_desde", e))?;
    }
    Ok(())
}

#[derive(Debug)]
struct LinhaHabilidadeQuarentenaMigracao {
    inspecao_id: String,
    pessoa: String,
    modo: String,
    origem: String,
    origem_ref: String,
    itens_selecionados_json: String,
    escopo_alvo: String,
    area_id: Option<String>,
    pasta_rel: Option<String>,
    resumo_sha256: String,
    tem_scripts: i64,
    relatorio_json: String,
    caminho_temp: String,
    criado_em: i64,
    expira_em: i64,
    consumido_em: Option<i64>,
}
impl_from_row_sqlite!(LinhaHabilidadeQuarentenaMigracao {
    inspecao_id,
    pessoa,
    modo,
    origem,
    origem_ref,
    itens_selecionados_json,
    escopo_alvo,
    area_id,
    pasta_rel,
    resumo_sha256,
    tem_scripts,
    relatorio_json,
    caminho_temp,
    criado_em,
    expira_em,
    consumido_em,
});

#[derive(Debug)]
struct LinhaExistenteHabilidade {
    id: String,
    slug: String,
    versao: String,
    tem_scripts: i64,
    manifesto_sha256: String,
    arquivos_sha256_json: String,
}
impl_from_row_sqlite!(LinhaExistenteHabilidade {
    id,
    slug,
    versao,
    tem_scripts,
    manifesto_sha256,
    arquivos_sha256_json,
});

#[derive(Serialize)]
struct ManifestoLegadoPreV13<'a> {
    slug: &'a str,
    origem: OrigemInstalacaoHabilidade,
    origem_ref: &'a str,
    versao: &'a str,
    terceiro: bool,
    sha256_arquivos: &'a BTreeMap<String, String>,
    resumo_sha256: &'a str,
    instalada_em: i64,
}

fn manifesto_anterior_concilia_com_existente(
    manifesto_anterior: &ManifestoHabilidadeLocal,
    exist: &LinhaExistenteHabilidade,
) -> Result<bool, ErroC5> {
    let arquivos_db: BTreeMap<String, String> = serde_json::from_str(&exist.arquivos_sha256_json)
        .map_err(|_| {
        ErroC5::interno(
            "habilidade.estado_banco_corrompido",
            "arquivos_sha256_json inválido em habilidades_instaladas.",
        )
    })?;
    // Exige sempre coincidência exata do slug e do mapa autoritativo de arquivos em `nucleo.db`
    // para impedir qualquer falsificação de preservação HAB-08.
    if manifesto_anterior.slug != exist.slug || manifesto_anterior.sha256_arquivos != arquivos_db {
        return Ok(false);
    }

    // 1. Caminho canônico v1.3: SHA-256 do `.nucleo-habilidade.json` v1.3 == `manifesto_sha256`.
    let sha_v13 = calcular_manifesto_sha256(manifesto_anterior)?;
    if igualdade_tempo_constante(sha_v13.as_bytes(), exist.manifesto_sha256.as_bytes()) {
        return Ok(true);
    }

    // 2. Compatibilidade com linhas migradas de bancos pré-v1.3 (`main @ 6cc0f0b`):
    //    antes da v1.3, `manifesto_sha256` armazenava `resumo_sha256` (ou o hash do JSON legado
    //    de 8 campos). Só aceita quando versão, mapa de arquivos e resumo coincidem 100% com o
    //    registro autoritativo persistido no banco.
    if manifesto_anterior.versao != exist.versao {
        return Ok(false);
    }
    let resumo_db = calcular_resumo_sha256(&arquivos_db);
    if !igualdade_tempo_constante(
        resumo_db.as_bytes(),
        manifesto_anterior.resumo_sha256.as_bytes(),
    ) {
        return Ok(false);
    }
    if igualdade_tempo_constante(resumo_db.as_bytes(), exist.manifesto_sha256.as_bytes()) {
        return Ok(true);
    }
    let legado = ManifestoLegadoPreV13 {
        slug: &manifesto_anterior.slug,
        origem: manifesto_anterior.origem,
        origem_ref: &manifesto_anterior.origem_ref,
        versao: &manifesto_anterior.versao,
        terceiro: manifesto_anterior.terceiro,
        sha256_arquivos: &manifesto_anterior.sha256_arquivos,
        resumo_sha256: &manifesto_anterior.resumo_sha256,
        instalada_em: manifesto_anterior.instalada_em,
    };
    let bytes_legado = serde_json::to_vec_pretty(&legado).map_err(|_| {
        ErroC5::interno(
            "habilidade.serializacao_manifesto",
            "Falha ao serializar manifesto legado para conciliação.",
        )
    })?;
    let sha_legado = sha256_hex(&bytes_legado);
    Ok(igualdade_tempo_constante(
        sha_legado.as_bytes(),
        exist.manifesto_sha256.as_bytes(),
    ))
}

fn normalizar_url_https_sem_arroba_ddl(s: &str) -> Option<String> {
    let t = s.trim();
    if t.len() <= 8 || t.contains('@') {
        return None;
    }
    let pref = t.get(..8)?;
    let resto = t.get(8..)?;
    if pref.eq_ignore_ascii_case("https://") && !resto.is_empty() {
        Some(format!("https://{resto}"))
    } else {
        None
    }
}

async fn garantir_coluna_tem_scripts_habilidades(
    conn: &mut SqliteConnection,
) -> Result<(), ErroC5> {
    // 1. Verifica se `habilidades_instaladas` já possui todas as colunas e todos os CHECKs da
    //    §8.1 v1.3 + Nota B1. Em bancos pré-v1.3, executa rebuild transacional completo com
    //    backfill auditável e recriação de índices (evitando perda dos CHECKs de tabela).
    let colunas_hab: Vec<LinhaColunaPragma> =
        sqlx::query_as("PRAGMA table_info(habilidades_instaladas)")
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("table_info(habilidades_instaladas)", e))?;
    let tem_hab = |nome: &str| colunas_hab.iter().any(|c| c.name == nome);
    let ddl_hab: Option<String> = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'habilidades_instaladas'",
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlx("sqlite_master habilidades_instaladas", e))?;

    let todas_colunas_hab = [
        "tem_scripts",
        "licenca_spdx",
        "licenca_aceite_por",
        "licenca_aceite_em",
        "autor_origem",
        "origem_url",
        "commit_sha",
        "caminho_no_pacote",
    ]
    .iter()
    .all(|c| tem_hab(c));
    let ddl_hab_conforme = ddl_hab.as_deref().is_some_and(|sql| {
        sql.contains("trim(commit_sha) != ''")
            && sql.contains("trim(licenca_spdx) != ''")
            && sql.contains("NOT LIKE '%AGPL%'")
            && sql.contains("NOT LIKE '%GPL%'")
            && sql.contains("NOT LIKE '%GNU GENERAL PUBLIC%'")
            && sql.contains("NOT LIKE '%GNU AFFERO%'")
            && sql.contains("origem NOT IN ('arquivo', 'repositorio') OR terceiro = 1")
            && sql.contains("licenca_aceite_por IS NOT NULL AND licenca_aceite_em IS NOT NULL")
            && sql.contains("origem != 'repositorio' OR (origem_ref LIKE 'https://%'")
            && sql.contains("camada = 'fabrica' AND origem = 'fabrica' AND terceiro = 0")
    });

    if !todas_colunas_hab || !ddl_hab_conforme {
        let col_hab = |nome: &str, padrao: &str| {
            if tem_hab(nome) {
                nome.to_owned()
            } else {
                format!("{padrao} AS {nome}")
            }
        };
        let select_legado = format!(
            "SELECT id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, versao, \
                    terceiro, {}, {}, {}, {}, {}, {}, {}, ligada, {}, manifesto_sha256, \
                    arquivos_sha256_json, instalada_por, instalada_em, atualizada_em \
               FROM habilidades_instaladas",
            col_hab("licenca_spdx", "''"),
            col_hab("licenca_aceite_por", "NULL"),
            col_hab("licenca_aceite_em", "NULL"),
            col_hab("autor_origem", "''"),
            col_hab("origem_url", "''"),
            col_hab("commit_sha", "''"),
            col_hab("caminho_no_pacote", "''"),
            col_hab("tem_scripts", "0"),
        );
        let linhas_legadas: Vec<LinhaHabilidadeInstalada> = sqlx::query_as(&select_legado)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("ler habilidades_instaladas legado", e))?;

        sqlx::raw_sql(
            "DROP TABLE IF EXISTS habilidades_instaladas__v13_novo;
             CREATE TABLE habilidades_instaladas__v13_novo (
                 id                      TEXT PRIMARY KEY,
                 slug                    TEXT NOT NULL,
                 camada                  TEXT NOT NULL CHECK (camada IN ('fabrica', 'area', 'pasta', 'pessoal')),
                 area_id                 TEXT REFERENCES areas(id) ON DELETE CASCADE,
                 pasta_rel               TEXT,
                 pessoa                  TEXT,
                 origem                  TEXT NOT NULL CHECK (origem IN ('fabrica', 'local', 'pasta', 'arquivo', 'repositorio')),
                 origem_ref              TEXT NOT NULL DEFAULT '',
                 versao                  TEXT NOT NULL DEFAULT '1.0.0',
                 terceiro                INTEGER NOT NULL DEFAULT 0 CHECK (terceiro IN (0, 1)),
                 licenca_spdx            TEXT NOT NULL DEFAULT ''
                                         CHECK (
                                             trim(licenca_spdx) = licenca_spdx AND
                                             instr(licenca_spdx, char(9)) = 0 AND
                                             instr(licenca_spdx, char(10)) = 0 AND
                                             instr(licenca_spdx, char(13)) = 0 AND
                                             upper(licenca_spdx) NOT LIKE '%AGPL%' AND
                                             replace(upper(licenca_spdx), 'LGPL', 'L_PL') NOT LIKE '%GPL%' AND
                                             upper(licenca_spdx) NOT LIKE '%GNU GENERAL PUBLIC%' AND
                                             upper(licenca_spdx) NOT LIKE '%GNU AFFERO%'
                                         ),
                 licenca_aceite_por      TEXT,
                 licenca_aceite_em       INTEGER,
                 autor_origem            TEXT NOT NULL DEFAULT '',
                 origem_url              TEXT NOT NULL DEFAULT ''
                                         CHECK (origem_url = '' OR (origem_url LIKE 'https://%' AND length(origem_url) > 8 AND instr(origem_url, '@') = 0)),
                 commit_sha              TEXT NOT NULL DEFAULT '',
                 caminho_no_pacote       TEXT NOT NULL DEFAULT '',
                 ligada                  INTEGER NOT NULL DEFAULT 1 CHECK (ligada IN (0, 1)),
                 tem_scripts             INTEGER NOT NULL DEFAULT 0 CHECK (tem_scripts IN (0, 1)),
                 manifesto_sha256        TEXT NOT NULL,
                 arquivos_sha256_json    TEXT NOT NULL DEFAULT '{}',
                 instalada_por           TEXT NOT NULL,
                 instalada_em            INTEGER NOT NULL,
                 atualizada_em           INTEGER NOT NULL,
                 CHECK (
                     (camada = 'fabrica' AND origem = 'fabrica' AND terceiro = 0 AND area_id IS NULL AND pasta_rel IS NULL AND pessoa IS NULL) OR
                     (camada = 'area'    AND origem != 'fabrica' AND area_id IS NOT NULL AND pasta_rel IS NULL AND pessoa IS NULL) OR
                     (camada = 'pasta'   AND origem != 'fabrica' AND area_id IS NOT NULL AND pasta_rel IS NOT NULL AND pasta_rel != '' AND pessoa IS NULL) OR
                     (camada = 'pessoal' AND origem != 'fabrica' AND area_id IS NULL AND pasta_rel IS NULL AND pessoa IS NOT NULL)
                 ),
                 CHECK (origem NOT IN ('arquivo', 'repositorio') OR terceiro = 1),
                 CHECK (terceiro = 0 OR trim(licenca_spdx) != ''),
                 CHECK (terceiro = 0 OR trim(commit_sha) != ''),
                 CHECK (origem != 'repositorio' OR (origem_ref LIKE 'https://%' AND length(origem_ref) > 8 AND instr(origem_ref, '@') = 0 AND origem_url LIKE 'https://%')),
                 CHECK (
                     (licenca_aceite_por IS NULL AND licenca_aceite_em IS NULL) OR
                     (terceiro = 1 AND licenca_aceite_por IS NOT NULL AND trim(licenca_aceite_por) != '' AND licenca_aceite_em IS NOT NULL AND licenca_aceite_em > 0)
                 ),
                 CHECK (
                     terceiro = 0 OR
                     licenca_spdx IN ('MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', '0BSD', 'CC0-1.0') OR
                     (licenca_aceite_por IS NOT NULL AND licenca_aceite_em IS NOT NULL)
                 )
             );",
        )
        .execute(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlx("criar habilidades_instaladas__v13_novo", e))?;

        for row in linhas_legadas {
            let terceiro_norm: i64 = if row.camada == "fabrica" {
                0
            } else if matches!(row.origem.as_str(), "arquivo" | "repositorio") {
                1
            } else {
                i64::from(row.terceiro != 0)
            };

            let (origem_ref_norm, origem_url_norm) = if row.origem == "repositorio" {
                let Some(ref_norm) = normalizar_url_https_sem_arroba_ddl(&row.origem_ref) else {
                    return Err(ErroC5::conflito(
                        "esquema.migracao_habilidade_invalida",
                        format!(
                            "Migração v1.3 recusada: habilidade '{}' (repositorio) possui origem_ref inválida.",
                            row.id
                        ),
                    ));
                };
                let url_norm = normalizar_url_https_sem_arroba_ddl(&row.origem_url)
                    .unwrap_or_else(|| ref_norm.clone());
                (ref_norm, url_norm)
            } else {
                let url_norm =
                    normalizar_url_https_sem_arroba_ddl(&row.origem_url).unwrap_or_default();
                (row.origem_ref.clone(), url_norm)
            };

            let (licenca_norm, aceite_por_norm, aceite_em_norm) = if terceiro_norm == 1 {
                let crua = if row.licenca_spdx.trim().is_empty() {
                    LICENCA_SPDX_NOASSERTION
                } else {
                    row.licenca_spdx.as_str()
                };
                let cls = classificar_licenca_spdx(crua);
                match cls.classificacao {
                    ClassificacaoLicencaSpdx::Vedada => {
                        return Err(ErroC5::conflito(
                            "esquema.migracao_licenca_vedada",
                            format!(
                                "Migração v1.3 recusada: habilidade legada '{}' possui licença copyleft forte vedada ('{}').",
                                row.id, cls.licenca_spdx
                            ),
                        ));
                    }
                    ClassificacaoLicencaSpdx::Aprovada => {
                        let par_ok = row
                            .licenca_aceite_por
                            .as_deref()
                            .is_some_and(|p| !p.trim().is_empty())
                            && row.licenca_aceite_em.is_some_and(|t| t > 0);
                        if par_ok {
                            (
                                cls.licenca_spdx,
                                row.licenca_aceite_por.clone(),
                                row.licenca_aceite_em,
                            )
                        } else {
                            (cls.licenca_spdx, None, None)
                        }
                    }
                    ClassificacaoLicencaSpdx::RequerAceite => {
                        let par_ok = row
                            .licenca_aceite_por
                            .as_deref()
                            .is_some_and(|p| !p.trim().is_empty())
                            && row.licenca_aceite_em.is_some_and(|t| t > 0);
                        if par_ok {
                            (
                                cls.licenca_spdx,
                                row.licenca_aceite_por.clone(),
                                row.licenca_aceite_em,
                            )
                        } else {
                            (
                                cls.licenca_spdx,
                                Some("migracao_legada_v1_3".to_owned()),
                                Some(row.instalada_em.max(1)),
                            )
                        }
                    }
                }
            } else {
                let lic_segura = if row.licenca_spdx.trim().is_empty() {
                    String::new()
                } else {
                    let cls = classificar_licenca_spdx(&row.licenca_spdx);
                    if cls.classificacao == ClassificacaoLicencaSpdx::Vedada {
                        String::new()
                    } else {
                        cls.licenca_spdx
                    }
                };
                (lic_segura, None, None)
            };

            let commit_sha_norm = if terceiro_norm == 1 && row.commit_sha.trim().is_empty() {
                if !row.manifesto_sha256.trim().is_empty() {
                    row.manifesto_sha256.trim().to_owned()
                } else {
                    sha256_hex(
                        format!(
                            "migracao_legada:{}:{}:{}",
                            row.id, row.slug, row.arquivos_sha256_json
                        )
                        .as_bytes(),
                    )
                }
            } else {
                row.commit_sha.trim().to_owned()
            };

            let manifesto_sha_norm = if row.manifesto_sha256.trim().is_empty() {
                serde_json::from_str::<BTreeMap<String, String>>(&row.arquivos_sha256_json)
                    .ok()
                    .map(|m| calcular_resumo_sha256(&m))
                    .unwrap_or_else(|| commit_sha_norm.clone())
            } else {
                row.manifesto_sha256.trim().to_owned()
            };

            sqlx::query(
                "INSERT INTO habilidades_instaladas__v13_novo \
                 (id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, versao, \
                  terceiro, licenca_spdx, licenca_aceite_por, licenca_aceite_em, autor_origem, \
                  origem_url, commit_sha, caminho_no_pacote, ligada, tem_scripts, \
                  manifesto_sha256, arquivos_sha256_json, instalada_por, instalada_em, atualizada_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, \
                         ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)",
            )
            .bind(&row.id)
            .bind(&row.slug)
            .bind(&row.camada)
            .bind(&row.area_id)
            .bind(&row.pasta_rel)
            .bind(&row.pessoa)
            .bind(&row.origem)
            .bind(&origem_ref_norm)
            .bind(&row.versao)
            .bind(terceiro_norm)
            .bind(&licenca_norm)
            .bind(&aceite_por_norm)
            .bind(aceite_em_norm)
            .bind(&row.autor_origem)
            .bind(&origem_url_norm)
            .bind(&commit_sha_norm)
            .bind(&row.caminho_no_pacote)
            .bind(i64::from(row.ligada != 0))
            .bind(i64::from(row.tem_scripts != 0))
            .bind(&manifesto_sha_norm)
            .bind(&row.arquivos_sha256_json)
            .bind(&row.instalada_por)
            .bind(row.instalada_em)
            .bind(row.atualizada_em)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("migrar linha habilidades_instaladas", e))?;
        }

        sqlx::raw_sql(
            "DROP TABLE habilidades_instaladas;
             ALTER TABLE habilidades_instaladas__v13_novo RENAME TO habilidades_instaladas;
             CREATE UNIQUE INDEX IF NOT EXISTS idx_hab_unico_escopo
                 ON habilidades_instaladas(slug, camada, COALESCE(area_id, ''), COALESCE(pasta_rel, ''), COALESCE(pessoa, ''));
             CREATE INDEX IF NOT EXISTS idx_hab_camada_area
                 ON habilidades_instaladas(camada, area_id);",
        )
        .execute(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlx("finalizar rebuild habilidades_instaladas", e))?;
    }

    // 2. Verifica e reconstrói `habilidades_quarentena` se o DDL em `sqlite_master` for pré-v1.3.
    let cols_q: Vec<LinhaColunaPragma> =
        sqlx::query_as("PRAGMA table_info(habilidades_quarentena)")
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("table_info(habilidades_quarentena)", e))?;
    let tem_q = |nome: &str| cols_q.iter().any(|c| c.name == nome);
    let ddl_q: Option<String> = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'habilidades_quarentena'",
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlx("sqlite_master habilidades_quarentena", e))?;

    let ddl_q_conforme = tem_q("modo")
        && tem_q("itens_selecionados_json")
        && ddl_q.as_deref().is_some_and(|sql| {
            sql.contains("modo IN ('unica', 'pacote')")
                && sql.contains("json_array_length(itens_selecionados_json) > 0")
                && sql.contains("origem != 'repositorio' OR (origem_ref LIKE 'https://%'")
        });

    if !ddl_q_conforme {
        let col_q = |nome: &str, padrao: &str| {
            if tem_q(nome) {
                nome.to_owned()
            } else {
                format!("{padrao} AS {nome}")
            }
        };
        let select_q_legado = format!(
            "SELECT inspecao_id, pessoa, {}, origem, origem_ref, {}, escopo_alvo, area_id, \
                    pasta_rel, resumo_sha256, tem_scripts, relatorio_json, caminho_temp, \
                    criado_em, expira_em, consumido_em \
               FROM habilidades_quarentena",
            col_q("modo", "'unica'"),
            col_q("itens_selecionados_json", "'[]'"),
        );
        let linhas_q: Vec<LinhaHabilidadeQuarentenaMigracao> = sqlx::query_as(&select_q_legado)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("ler habilidades_quarentena legado", e))?;

        sqlx::raw_sql(
            "DROP TABLE IF EXISTS habilidades_quarentena__v13_novo;
             CREATE TABLE habilidades_quarentena__v13_novo (
                 inspecao_id             TEXT PRIMARY KEY,
                 pessoa                  TEXT NOT NULL,
                 modo                    TEXT NOT NULL DEFAULT 'unica' CHECK (modo IN ('unica', 'pacote')),
                 origem                  TEXT NOT NULL CHECK (origem IN ('pasta', 'arquivo', 'repositorio')),
                 origem_ref              TEXT NOT NULL,
                 itens_selecionados_json TEXT NOT NULL DEFAULT '[]',
                 escopo_alvo             TEXT NOT NULL CHECK (escopo_alvo IN ('pessoal', 'equipe', 'pasta')),
                 area_id                 TEXT REFERENCES areas(id) ON DELETE CASCADE,
                 pasta_rel               TEXT,
                 resumo_sha256           TEXT NOT NULL,
                 tem_scripts             INTEGER NOT NULL DEFAULT 0 CHECK (tem_scripts IN (0, 1)),
                 relatorio_json          TEXT NOT NULL,
                 caminho_temp            TEXT NOT NULL,
                 criado_em               INTEGER NOT NULL,
                 expira_em               INTEGER NOT NULL,
                 consumido_em            INTEGER,
                 CHECK (
                     (escopo_alvo = 'pessoal' AND area_id IS NULL AND pasta_rel IS NULL) OR
                     (escopo_alvo = 'equipe'  AND area_id IS NOT NULL AND pasta_rel IS NULL) OR
                     (escopo_alvo = 'pasta'   AND area_id IS NOT NULL AND pasta_rel IS NOT NULL AND pasta_rel != '')
                 ),
                 CHECK (origem != 'repositorio' OR (origem_ref LIKE 'https://%' AND length(origem_ref) > 8 AND instr(origem_ref, '@') = 0)),
                 CHECK (
                     (modo = 'unica' AND itens_selecionados_json = '[]') OR
                     (modo = 'pacote' AND origem IN ('arquivo', 'repositorio') AND json_valid(itens_selecionados_json) AND json_type(itens_selecionados_json) = 'array' AND json_array_length(itens_selecionados_json) > 0)
                 ),
                 CHECK (expira_em > criado_em)
             );",
        )
        .execute(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlx("criar habilidades_quarentena__v13_novo", e))?;

        for row in linhas_q {
            if row.expira_em <= row.criado_em {
                continue;
            }
            let origem_ref_norm = if row.origem == "repositorio" {
                let Some(norm) = normalizar_url_https_sem_arroba_ddl(&row.origem_ref) else {
                    continue;
                };
                norm
            } else {
                row.origem_ref.clone()
            };
            let (modo_norm, itens_norm) = if row.modo == "pacote"
                && matches!(row.origem.as_str(), "arquivo" | "repositorio")
                && serde_json::from_str::<Vec<String>>(&row.itens_selecionados_json)
                    .ok()
                    .is_some_and(|v| !v.is_empty())
            {
                ("pacote".to_owned(), row.itens_selecionados_json.clone())
            } else {
                ("unica".to_owned(), "[]".to_owned())
            };

            // Sessões de quarentena têm TTL efêmero (30 min): descarta linhas pré-v1.3 cujo
            // `relatorio_json` não desserializa no envelope v1.3 para evitar 500 futuro.
            let relatorio_compativel = if modo_norm == "pacote" {
                serde_json::from_str::<EnvelopeRelatorioPacoteQuarentena>(&row.relatorio_json)
                    .is_ok()
            } else {
                serde_json::from_str::<EnvelopeRelatorioQuarentena>(&row.relatorio_json).is_ok()
            };
            if !relatorio_compativel {
                continue;
            }

            sqlx::query(
                "INSERT INTO habilidades_quarentena__v13_novo \
                 (inspecao_id, pessoa, modo, origem, origem_ref, itens_selecionados_json, \
                  escopo_alvo, area_id, pasta_rel, resumo_sha256, tem_scripts, relatorio_json, \
                  caminho_temp, criado_em, expira_em, consumido_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            )
            .bind(&row.inspecao_id)
            .bind(&row.pessoa)
            .bind(&modo_norm)
            .bind(&row.origem)
            .bind(&origem_ref_norm)
            .bind(&itens_norm)
            .bind(&row.escopo_alvo)
            .bind(&row.area_id)
            .bind(&row.pasta_rel)
            .bind(&row.resumo_sha256)
            .bind(i64::from(row.tem_scripts != 0))
            .bind(&row.relatorio_json)
            .bind(&row.caminho_temp)
            .bind(row.criado_em)
            .bind(row.expira_em)
            .bind(row.consumido_em)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("migrar linha habilidades_quarentena", e))?;
        }

        sqlx::raw_sql(
            "DROP TABLE habilidades_quarentena;
             ALTER TABLE habilidades_quarentena__v13_novo RENAME TO habilidades_quarentena;
             CREATE INDEX IF NOT EXISTS idx_hab_quar_exp ON habilidades_quarentena(expira_em);",
        )
        .execute(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlx("finalizar rebuild habilidades_quarentena", e))?;
    }

    Ok(())
}

async fn garantir_colunas_rodada_sync(conn: &mut SqliteConnection) -> Result<(), ErroC5> {
    let colunas: Vec<LinhaColunaPragma> = sqlx::query_as("PRAGMA table_info(versoes_sync_config)")
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlx("table_info(versoes_sync_config)", e))?;
    if !colunas.iter().any(|c| c.name == "rodada_token") {
        sqlx::raw_sql("ALTER TABLE versoes_sync_config ADD COLUMN rodada_token TEXT;")
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("alter versoes_sync_config rodada_token", e))?;
    }
    if !colunas.iter().any(|c| c.name == "rodada_iniciada_em") {
        sqlx::raw_sql("ALTER TABLE versoes_sync_config ADD COLUMN rodada_iniciada_em INTEGER;")
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("alter versoes_sync_config rodada_iniciada_em", e))?;
    }
    Ok(())
}

async fn garantir_ditado_config_inicial(conn: &mut SqliteConnection) -> Result<(), ErroC5> {
    sqlx::query(
        "INSERT INTO ditado_config (id, modo, idioma_padrao, ociosidade_min, etag, atualizado_em) \
         VALUES (1, 'auto', 'pt-BR', 10, '\"ditado-inicial\"', 0) \
         ON CONFLICT(id) DO NOTHING",
    )
    .execute(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlx("seed ditado_config", e))?;
    Ok(())
}

/// Verifica em `sqlite_master` se todas as 5 tabelas pré-requisito da Seção 8.1
/// (`auth_contas`, `areas`, `areas_membros`, `idempotencia_http`, `uploads_sessoes`) já existem no banco.
pub async fn verificar_prerequisitos_nucleo_c5(pool: &SqlitePool) -> Result<(), ErroC5> {
    let mut faltando = Vec::new();
    for &tabela in &TABELAS_PREREQUISITO_NUCLEO_C5 {
        let encontrada: Option<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1")
                .bind(tabela)
                .fetch_optional(pool)
                .await
                .map_err(|e| mapear_erro_sqlx("verificar_prerequisitos_nucleo_c5", e))?;
        if encontrada.is_none() {
            faltando.push(tabela);
        }
    }
    if !faltando.is_empty() {
        return Err(ErroC5::conflito(
            "esquema.prerequisito_ausente",
            format!(
                "Migração do Caderno 5 abortada: faltam tabelas pré-requisito em nucleo.db ({}).",
                faltando.join(", ")
            ),
        )
        .com_detalhes(json!({ "tabelas_faltando": faltando })));
    }
    Ok(())
}

/// Recusa o DDL embutido em banco oficial (`PRAGMA user_version != 0` ou tabela sentinela do
/// caminho oficial presente, ver `nucleo_fundacao::esquema::motivo_banco_oficial`): o esquema oficial vem só
/// das migrações versionadas da fundação (`nucleo_fundacao::esquema`). O DDL embutido serve
/// apenas ao caminho de teste isolado (banco vazio).
async fn recusar_ddl_embutido_em_banco_oficial(
    pool: &SqlitePool,
    contexto: &str,
) -> Result<(), ErroC5> {
    let motivo = nucleo_fundacao::esquema::motivo_banco_oficial(pool)
        .await
        .map_err(|e| ErroC5::conflito("esquema.versao_ilegivel", e.to_string()))?;
    if let Some(motivo) = motivo {
        return Err(ErroC5::conflito(
            "esquema.oficial_sem_ddl_embutido",
            format!(
                "{contexto}: banco do esquema oficial ({motivo}); DDL embutido só vale para teste isolado."
            ),
        ));
    }
    Ok(())
}

/// Aplica de forma idempotente (`2x`) o esquema completo do `CADERNO-5` §8.1 em `nucleo.db`
/// (incluindo o bloco mínimo idempotente dos pré-requisitos, compatível com `049-banco-unico.sql`),
/// com `PRAGMA foreign_keys = ON`.
pub async fn aplicar_esquema_nucleo_c5(pool: &SqlitePool) -> Result<(), ErroC5> {
    recusar_ddl_embutido_em_banco_oficial(pool, "aplicar_esquema_nucleo_c5").await?;
    tx_imediata!(pool, "aplicar_esquema_nucleo_c5", async |conn| {
        sqlx::raw_sql(DDL_NUCLEO_C5)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("aplicar_esquema_nucleo_c5", e))?;
        garantir_coluna_politica_acesso_areas(conn).await?;
        garantir_coluna_ultimo_patch_uploads(conn).await?;
        garantir_colunas_terminal_clientes(conn).await?;
        garantir_coluna_tem_scripts_habilidades(conn).await?;
        garantir_colunas_rodada_sync(conn).await?;
        garantir_ditado_config_inicial(conn).await?;
        Ok(())
    })
}

/// Aplica o esquema do `CADERNO-5` §8.1 exigindo estritamente que as 5 tabelas pré-requisito
/// (`auth_contas`, `areas`, `areas_membros`, `idempotencia_http`, `uploads_sessoes`) já tenham sido criadas por
/// migração anterior (`TC5-15`): aborta sem gravar nada se faltar qualquer uma delas.
pub async fn aplicar_esquema_nucleo_c5_estrito(pool: &SqlitePool) -> Result<(), ErroC5> {
    recusar_ddl_embutido_em_banco_oficial(pool, "aplicar_esquema_nucleo_c5_estrito").await?;
    verificar_prerequisitos_nucleo_c5(pool).await?;
    tx_imediata!(pool, "aplicar_esquema_nucleo_c5_estrito", async |conn| {
        sqlx::raw_sql(DDL_TABELAS_C5_NUCLEO)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("aplicar_esquema_nucleo_c5_estrito", e))?;
        garantir_coluna_politica_acesso_areas(conn).await?;
        garantir_coluna_ultimo_patch_uploads(conn).await?;
        garantir_colunas_terminal_clientes(conn).await?;
        garantir_coluna_tem_scripts_habilidades(conn).await?;
        garantir_colunas_rodada_sync(conn).await?;
        garantir_ditado_config_inicial(conn).await?;
        Ok(())
    })
}

/// Aplica de forma idempotente (`2x`) o esquema do `CADERNO-5` §8.2 em `eventos.db`
/// com `PRAGMA foreign_keys = ON`.
pub async fn aplicar_esquema_eventos_c5(pool: &SqlitePool) -> Result<(), ErroC5> {
    recusar_ddl_embutido_em_banco_oficial(pool, "aplicar_esquema_eventos_c5").await?;
    tx_imediata!(pool, "aplicar_esquema_eventos_c5", async |conn| {
        sqlx::raw_sql(DDL_EVENTOS_C5)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("aplicar_esquema_eventos_c5", e))?;
        Ok(())
    })
}

// =========================================================================
// Tipos públicos do repositório (Cofres, Chaves, Auditoria, Projeções SQLite)
// =========================================================================

/// Escopo da tabela `instrucoes_geradas_estado` (`C5-30`, §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoInstrucoes {
    Global,
    Pessoa,
    Area,
}

impl EscopoInstrucoes {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Pessoa => "pessoa",
            Self::Area => "area",
        }
    }

    fn parsear(valor: &str) -> Result<Self, ErroC5> {
        match valor {
            "global" => Ok(Self::Global),
            "pessoa" => Ok(Self::Pessoa),
            "area" => Ok(Self::Area),
            _ => Err(ErroC5::interno(
                "instrucoes.escopo_corrompido",
                "Escopo de instruções persistido inválido.",
            )),
        }
    }
}

/// Registro persistido em `instrucoes_geradas_estado` (`C5-30.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoInstrucoesPersistido {
    pub escopo: EscopoInstrucoes,
    pub alvo_id: String,
    pub hash_sha256: String,
    pub versao_gerador: u32,
    pub gerado_em: i64,
}

/// Estado persistido de prévia HTML isolada (`arquivos_estado_previa`, `C5-15.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoPreviaPersistido {
    pub pessoa: String,
    pub area_id: String,
    pub pasta_hash: String,
    pub dados_blob: Vec<u8>,
    pub atualizado_em: i64,
    pub expira_em: i64,
}

/// Registro persistido em `versoes_marcas_turno` (`C5-20.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarcaTurnoPersistida {
    pub area_id: String,
    pub sessao_id: String,
    pub turno_id: String,
    pub pessoa: String,
    pub marcas: Vec<MarcaArquivoTurno>,
    pub criado_em: i64,
}

/// Registro persistido em `versoes_sync_config` (`C5-24`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncConfigPersistida {
    pub area_id: String,
    pub config: ConfigSyncArea,
    pub estado: EstadoSync,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultimo_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultimo_sync_em: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultimo_erro_motivo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultimo_erro_avisado_em: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rodada_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rodada_iniciada_em: Option<i64>,
    pub etag: String,
    pub atualizado_em: i64,
}

/// Estado persistido de `terminal_sessoes` (`C5-25..29`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoTerminalPersistido {
    Ativa,
    Encerrada,
}

/// Metadados persistidos de sessão PTY (`terminal_sessoes` — nunca contém teclas ou saída).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessaoTerminalPersistida {
    pub sessao_term_id: String,
    pub pessoa: String,
    pub area_id: String,
    pub no_id: String,
    pub pasta_rel: String,
    pub cols: u16,
    pub rows: u16,
    pub estado: EstadoTerminalPersistido,
    pub criado_em: i64,
    pub ultima_atividade_em: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encerrado_em: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codigo_saida: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub motivo_encerramento: Option<String>,
    pub clientes_conectados: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sem_cliente_desde: Option<i64>,
}

impl SessaoTerminalPersistida {
    pub fn como_auditoria(&self) -> RegistroAuditoriaTerminal {
        let duracao_ms = self.encerrado_em.map(|fim| {
            fim.saturating_sub(self.criado_em)
                .max(0)
                .saturating_mul(1_000)
        });
        RegistroAuditoriaTerminal {
            sessao_term_id: self.sessao_term_id.clone(),
            pessoa: self.pessoa.clone(),
            area_id: self.area_id.clone(),
            no_id: self.no_id.clone(),
            pasta_rel: self.pasta_rel.clone(),
            criado_em: self.criado_em,
            encerrado_em: self.encerrado_em,
            duracao_ms,
            codigo_saida: self.codigo_saida,
            motivo: self.motivo_encerramento.clone(),
        }
    }
}

/// Parâmetros agrupados para abertura atômica de sessão PTY no repositório (`C5-25..29`).
#[derive(Debug, Clone)]
pub struct PedidoAbrirTerminalRepo {
    pub area_id: String,
    pub no_id: String,
    pub raiz_area: String,
    pub pasta_rel_bruta: Option<String>,
    pub cols: u16,
    pub rows: u16,
}

/// Parâmetros agrupados para início atômico de upload resumível no repositório (`C5-11`).
#[derive(Debug, Clone)]
pub struct OpcoesReservaUploadRepo {
    pub capacidade_total_bytes: u64,
    pub usado_atual_bytes: u64,
    pub dois_paralelos_habilitados: bool,
    pub teto_drive_custom: Option<u64>,
    pub nome_arquivo: Option<String>,
    pub arquivo_local_id: Option<String>,
    /// Teto de ocupação do volume da instalação (Leo); `None` = o da especificação (85%).
    pub teto_ocupacao_volume_pct: Option<u64>,
}

/// Registro persistido em `habilidades_instaladas` (`C5-31..34.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HabilidadeInstaladaPersistida {
    pub id: String,
    pub slug: String,
    pub camada: CamadaHabilidade,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pasta_rel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pessoa: Option<String>,
    pub origem: OrigemHabilidade,
    pub origem_ref: String,
    pub versao: String,
    pub terceiro: bool,
    pub licenca_spdx: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub licenca_aceite_por: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub licenca_aceite_em: Option<i64>,
    pub autor_origem: String,
    pub origem_url: String,
    pub commit_sha: String,
    pub caminho_no_pacote: String,
    pub ligada: bool,
    pub tem_scripts: bool,
    pub manifesto_sha256: String,
    pub arquivos_sha256: BTreeMap<String, String>,
    pub instalada_por: String,
    pub instalada_em: i64,
    pub atualizada_em: i64,
}

impl HabilidadeInstaladaPersistida {
    pub fn como_item_catalogo(&self) -> ItemCatalogoHabilidade {
        ItemCatalogoHabilidade {
            id: self.id.clone(),
            slug: self.slug.clone(),
            nome: self.slug.clone(),
            descricao: self.origem_ref.clone(),
            camada: self.camada,
            origem: self.origem,
            area_id: self.area_id.clone(),
            pasta_rel: self.pasta_rel.clone(),
            pessoa: self.pessoa.clone(),
            terceiro: self.terceiro,
            ligada: self.ligada,
        }
    }

    pub fn como_registro_autoritativo(&self) -> RegistroAutoritativoHabilidade {
        RegistroAutoritativoHabilidade {
            id: self.id.clone(),
            slug: self.slug.clone(),
            camada: self.camada,
            area_id: self.area_id.clone(),
            pasta_rel: self.pasta_rel.clone(),
            pessoa: self.pessoa.clone(),
            origem: self.origem,
            terceiro: self.terceiro,
            licenca_spdx: self.licenca_spdx.clone(),
            licenca_aceite_por: self.licenca_aceite_por.clone(),
            licenca_aceite_em: self.licenca_aceite_em,
            autor_origem: self.autor_origem.clone(),
            origem_url: self.origem_url.clone(),
            commit_sha: self.commit_sha.clone(),
            caminho_no_pacote: self.caminho_no_pacote.clone(),
            manifesto_sha256: self.manifesto_sha256.clone(),
            arquivos_sha256: self.arquivos_sha256.clone(),
        }
    }
}

/// Resultado completo da desinstalação limpa (`C5-34.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoDesinstalacaoHabilidade {
    pub habilidade_removida: HabilidadeInstaladaPersistida,
    pub plano: PlanoDesinstalacaoHabilidade,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disco: Option<ResultadoDesinstalacaoDisco>,
}

/// Provedor suportado em `cofres_externos` (`C5-39.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvedorCofre {
    LocalHkdf,
    ProtonPass,
    #[serde(rename = "onepassword")]
    OnePassword,
    #[serde(rename = "lastpass")]
    LastPass,
    #[serde(rename = "bitwarden")]
    Bitwarden,
}

impl ProvedorCofre {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalHkdf => "local_hkdf",
            Self::ProtonPass => "proton_pass",
            Self::OnePassword => "onepassword",
            Self::LastPass => "lastpass",
            Self::Bitwarden => "bitwarden",
        }
    }

    fn parsear(s: &str) -> Result<Self, ErroC5> {
        match s {
            "local_hkdf" => Ok(Self::LocalHkdf),
            "proton_pass" => Ok(Self::ProtonPass),
            "onepassword" => Ok(Self::OnePassword),
            "lastpass" => Ok(Self::LastPass),
            "bitwarden" => Ok(Self::Bitwarden),
            _ => Err(ErroC5::interno(
                "cofre.provedor_corrompido",
                "Provedor de cofre persistido inválido.",
            )),
        }
    }
}

/// Escopo de `cofres_externos` (`C5-40.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoCofreC5 {
    Pessoal,
    Restrito,
    Time,
}

impl EscopoCofreC5 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pessoal => "pessoal",
            Self::Restrito => "restrito",
            Self::Time => "time",
        }
    }

    fn parsear(s: &str) -> Result<Self, ErroC5> {
        match s {
            "pessoal" => Ok(Self::Pessoal),
            "restrito" => Ok(Self::Restrito),
            "time" => Ok(Self::Time),
            _ => Err(ErroC5::interno(
                "cofre.escopo_corrompido",
                "Escopo de cofre persistido inválido.",
            )),
        }
    }
}

/// Estado de saúde de um cofre (`cofres_externos.estado`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoCofreC5 {
    Ativo,
    Erro,
    NaoTestado,
}

impl EstadoCofreC5 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ativo => "ativo",
            Self::Erro => "erro",
            Self::NaoTestado => "nao_testado",
        }
    }

    fn parsear(s: &str) -> Result<Self, ErroC5> {
        match s {
            "ativo" => Ok(Self::Ativo),
            "erro" => Ok(Self::Erro),
            "nao_testado" => Ok(Self::NaoTestado),
            _ => Err(ErroC5::interno(
                "cofre.estado_corrompido",
                "Estado de cofre persistido inválido.",
            )),
        }
    }
}

/// Escopo de `chaves_cofre` (`C5-41`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoChaveC5 {
    Pessoal,
    Restrito,
    Time,
    App,
}

impl EscopoChaveC5 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pessoal => "pessoal",
            Self::Restrito => "restrito",
            Self::Time => "time",
            Self::App => "app",
        }
    }

    fn parsear(s: &str) -> Result<Self, ErroC5> {
        match s {
            "pessoal" => Ok(Self::Pessoal),
            "restrito" => Ok(Self::Restrito),
            "time" => Ok(Self::Time),
            "app" => Ok(Self::App),
            _ => Err(ErroC5::interno(
                "chave.escopo_corrompido",
                "Escopo de chave persistido inválido.",
            )),
        }
    }
}

/// Tipo de valor em `chaves_cofre` (`C5-41`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoValorChave {
    SecretoLocal,
    ReferenciaExterna,
}

impl TipoValorChave {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SecretoLocal => "secreto_local",
            Self::ReferenciaExterna => "referencia_externa",
        }
    }

    fn parsear(s: &str) -> Result<Self, ErroC5> {
        match s {
            "secreto_local" => Ok(Self::SecretoLocal),
            "referencia_externa" => Ok(Self::ReferenciaExterna),
            _ => Err(ErroC5::interno(
                "chave.tipo_valor_corrompido",
                "Tipo de valor de chave persistido inválido.",
            )),
        }
    }
}

/// Estado de um pedido seguro `chaves_pedidos` (`C5-41`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoPedidoChave {
    Pendente,
    Guardada,
    Recusada,
    Expirada,
}

impl EstadoPedidoChave {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pendente => "pendente",
            Self::Guardada => "guardada",
            Self::Recusada => "recusada",
            Self::Expirada => "expirada",
        }
    }

    fn parsear(s: &str) -> Result<Self, ErroC5> {
        match s {
            "pendente" => Ok(Self::Pendente),
            "guardada" => Ok(Self::Guardada),
            "recusada" => Ok(Self::Recusada),
            "expirada" => Ok(Self::Expirada),
            _ => Err(ErroC5::interno(
                "chave.estado_pedido_corrompido",
                "Estado de pedido de chave persistido inválido.",
            )),
        }
    }
}

/// Pedido para cadastro de cofre (`POST /api/v1/conexoes/cofres`, `C5-40`).
/// Implementa `Debug` manual redatando `credencial` para nunca vazar segredos em logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoCriarCofre {
    pub nome: String,
    pub provedor: ProvedorCofre,
    pub escopo: EscopoCofreC5,
    #[serde(default = "prioridade_cofre_padrao")]
    pub prioridade: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credencial: Option<String>,
    #[serde(default)]
    pub cofres_visiveis: Vec<String>,
    #[serde(default)]
    pub lista_acesso: Vec<String>,
}

impl std::fmt::Debug for PedidoCriarCofre {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PedidoCriarCofre")
            .field("nome", &self.nome)
            .field("provedor", &self.provedor)
            .field("escopo", &self.escopo)
            .field("prioridade", &self.prioridade)
            .field(
                "credencial",
                &self.credencial.as_ref().map(|_| "[REDACTED]"),
            )
            .field("cofres_visiveis", &self.cofres_visiveis)
            .field("lista_acesso", &self.lista_acesso)
            .finish()
    }
}

const fn prioridade_cofre_padrao() -> i64 {
    100
}

/// Projeção segura de cofre para `GET /api/v1/conexoes/cofres` (`C5-40.3`):
/// **nunca** contém `credencial_enc` nem credencial em claro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CofreMetadados {
    pub id: String,
    pub nome: String,
    pub provedor: ProvedorCofre,
    pub escopo: EscopoCofreC5,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dono_pessoa: Option<String>,
    pub prioridade: i64,
    pub estado: EstadoCofreC5,
    pub cofres_visiveis: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultimo_teste_em: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultimo_erro_sanitizado: Option<String>,
    /// Exposta exclusivamente para `administrador` (`C5-40.3`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lista_acesso: Option<Vec<String>>,
    pub etag: String,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

/// Pedido para cadastro/gravação de chave (`POST /api/v1/conexoes/chaves`, `C5-41`).
/// Implementa `Debug` manual redatando `valor` para nunca vazar segredos em logs.
#[derive(Clone, PartialEq, Eq)]
pub struct PedidoSalvarChave {
    pub nome: String,
    pub escopo: EscopoChaveC5,
    pub dono_ou_app_id: Option<String>,
    pub cofre_id: String,
    pub valor: String,
    pub servico: String,
    pub finalidade: String,
    pub expira_em: Option<i64>,
}

impl std::fmt::Debug for PedidoSalvarChave {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PedidoSalvarChave")
            .field("nome", &self.nome)
            .field("escopo", &self.escopo)
            .field("dono_ou_app_id", &self.dono_ou_app_id)
            .field("cofre_id", &self.cofre_id)
            .field("valor", &"[REDACTED]")
            .field("servico", &self.servico)
            .field("finalidade", &self.finalidade)
            .field("expira_em", &self.expira_em)
            .finish()
    }
}

/// Projeção segura de chave para `GET /api/v1/conexoes/chaves` (`C5-41.3`):
/// **nunca** contém `valor_enc` nem segredo em claro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChaveMetadados {
    pub id: String,
    pub nome: String,
    pub escopo: EscopoChaveC5,
    pub dono_ou_app_id: String,
    pub cofre_id: String,
    pub tipo_valor: TipoValorChave,
    pub tipo: TipoItemCofre,
    pub uso: UsoItemCofre,
    pub alvos: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub campos: Vec<CampoSalvoMeta>,
    pub sufixo_mascarado: String,
    pub servico: String,
    pub finalidade: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expira_em: Option<i64>,
    pub criado_por: String,
    pub criado_em: i64,
    pub rotacionado_em: i64,
    pub etag: String,
}

/// Resultado da resolução ordenada `orq-chave` (`C5-42.2`).
#[derive(Clone, PartialEq, Eq)]
pub struct ChaveResolvida {
    pub id: String,
    pub nome: String,
    pub escopo: EscopoChaveC5,
    pub cofre_id: String,
    pub tipo_valor: TipoValorChave,
    pub valor_aberto: String,
}

impl std::fmt::Debug for ChaveResolvida {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChaveResolvida")
            .field("id", &self.id)
            .field("nome", &self.nome)
            .field("escopo", &self.escopo)
            .field("cofre_id", &self.cofre_id)
            .field("tipo_valor", &self.tipo_valor)
            .field("valor_aberto", &"[SEGREDO_REDIGIDO]")
            .finish()
    }
}

/// Pedido de abertura do cartão seguro `pedir_chave` (`C5-41.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoCriarChaveSolicitacao {
    pub pessoa_alvo: String,
    pub sessao_id: String,
    pub agente: String,
    pub nome: String,
    pub servico: String,
    pub pra: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub onde: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_slug: Option<String>,
}

/// Projeção segura de `chaves_pedidos` (`GET /api/v1/conexoes/chaves/pedidos`, `C5-41.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoChaveMetadados {
    pub id: String,
    pub pessoa_alvo: String,
    pub sessao_id: String,
    pub agente: String,
    pub nome: String,
    pub servico: String,
    pub pra: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub onde: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_slug: Option<String>,
    #[serde(default)]
    pub tipo: TipoItemCofre,
    #[serde(default)]
    pub uso: UsoItemCofre,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alvos: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub campos: Vec<CampoDeclaradoChave>,
    pub estado: EstadoPedidoChave,
    pub criado_em: i64,
    pub expira_em: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolvido_em: Option<i64>,
}

/// Retenção da trilha `auditoria_c5` (`S-38`): `365` dias, em segundos.
pub const RETENCAO_AUDITORIA_C5_S: i64 = 31_536_000;
/// Teto de linhas apagadas por chamada de [`RepositorioC5::purgar_auditoria_c5_antiga`].
pub const LOTE_MAX_PURGA_AUDITORIA_C5: u32 = 5_000;
/// Categoria de `auditoria_c5` da criação, edição e remoção de prompt pronto (`C5-34.4`).
pub const CATEGORIA_AUDITORIA_PROMPT: &str = "prompt";
/// Categoria de `auditoria_c5` reservada à aplicação do catálogo embarcado (`C5-34.4`,
/// `POST /api/v1/catalogo/aplicar`, que entra com as rotas da I-2).
pub const CATEGORIA_AUDITORIA_CATALOGO: &str = "catalogo";

/// Entrada sanitizada de auditoria append-only em `eventos.db` (`auditoria_c5`, §8.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaAuditoriaC5 {
    pub categoria: String,
    pub acao: String,
    pub pessoa: String,
    pub area_id: String,
    pub alvo: String,
    pub motivo: String,
    pub resultado: String,
    pub detalhes: Value,
    pub criado_em: i64,
}

/// Registro persistido em `auditoria_c5` (`eventos.db`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistroAuditoriaC5Persistido {
    pub id: i64,
    pub categoria: String,
    pub acao: String,
    pub pessoa: String,
    pub area_id: String,
    pub alvo: String,
    pub motivo: String,
    pub resultado: String,
    pub detalhes_json: String,
    pub criado_em: i64,
}
impl_from_row_sqlite!(RegistroAuditoriaC5Persistido {
    id,
    categoria,
    acao,
    pessoa,
    area_id,
    alvo,
    motivo,
    resultado,
    detalhes_json,
    criado_em,
});

/// Novo evento persistido em `eventos_consumo` (`eventos.db`, §8.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NovoEventoConsumoC5 {
    pub sessao_id: String,
    pub no_id: String,
    pub area_id: String,
    pub pessoa: String,
    pub nome: String,
    pub hora: String,
    pub envelope: Value,
    pub criado_em: i64,
}

/// Registro persistido em `eventos_outbox` (`nucleo.db`, `CM-2.4` / `049-banco-unico.sql`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventoOutboxC5Persistido {
    pub seq_global: i64,
    pub evento_id: Option<i64>,
    pub sessao_id: String,
    pub no_id: String,
    pub area_id: String,
    pub pessoa: String,
    pub nome: String,
    pub hora: String,
    pub envelope_json: String,
    pub criado_em: i64,
    pub copiado_em: Option<i64>,
}
impl_from_row_sqlite!(EventoOutboxC5Persistido {
    seq_global,
    evento_id,
    sessao_id,
    no_id,
    area_id,
    pessoa,
    nome,
    hora,
    envelope_json,
    criado_em,
    copiado_em,
});

/// Registro persistido em `eventos_consumo` (`eventos.db`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventoConsumoC5Persistido {
    pub seq_global: i64,
    pub evento_id: Option<i64>,
    pub sessao_id: String,
    pub no_id: String,
    pub area_id: String,
    pub pessoa: String,
    pub nome: String,
    pub hora: String,
    pub envelope_json: String,
    pub tamanho_bytes: i64,
    pub criado_em: i64,
}
impl_from_row_sqlite!(EventoConsumoC5Persistido {
    seq_global,
    evento_id,
    sessao_id,
    no_id,
    area_id,
    pessoa,
    nome,
    hora,
    envelope_json,
    tamanho_bytes,
    criado_em,
});

/// Registro de deduplicação `idempotencia_http` (`CM-31`, §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistroIdempotenciaHttp {
    pub pessoa: String,
    pub metodo: String,
    pub rota: String,
    pub idempotency_key: String,
    pub corpo_sha256: String,
    pub status_http: i64,
    pub resposta_json: String,
    pub criado_em: i64,
}
impl_from_row_sqlite!(RegistroIdempotenciaHttp {
    pessoa,
    metodo,
    rota,
    idempotency_key,
    corpo_sha256,
    status_http,
    resposta_json,
    criado_em,
});

/// Resultado de registro/consulta de `idempotencia_http` (`CM-31`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoIdempotenciaHttp {
    GravadoNovo(RegistroIdempotenciaHttp),
    ReplayExistente(RegistroIdempotenciaHttp),
}

// =========================================================================
// Validadores puros de Cofres & Chaves (`C5-40`, `C5-41`)
// =========================================================================

/// Valida nome de chave contra `^[A-Z0-9_]{2,64}$` (`C5-41.1`, `EP10-11`: sem prefixo reservado).
pub fn validar_nome_chave(nome: &str) -> Result<String, ErroC5> {
    let bytes = nome.as_bytes();
    if bytes.len() < 2 || bytes.len() > 64 {
        return Err(ErroC5::invalido(
            "chave.nome_invalido",
            "Nome de chave deve ter entre 2 e 64 caracteres ([A-Z0-9_]).",
        ));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(ErroC5::invalido(
            "chave.nome_invalido",
            "Nome de chave deve casar com ^[A-Z0-9_]{2,64}$.",
        ));
    }
    Ok(nome.to_owned())
}

/// Valida valor de segredo em linha única (`1..=8.192` bytes, sem `\r`, `\n` ou `\0`, `C5-41.2`).
pub fn validar_valor_segredo(valor: &str) -> Result<(), ErroC5> {
    if valor.is_empty()
        || valor.len() > MAX_BYTES_VALOR_SEGREDO
        || valor.contains('\r')
        || valor.contains('\n')
        || valor.contains('\0')
    {
        return Err(ErroC5::invalido(
            "chave.valor_invalido",
            "Valor do segredo deve ser linha única entre 1 e 8.192 bytes.",
        ));
    }
    Ok(())
}

/// Calcula o sufixo mascarado canônico (`C5-41.2`):
/// `••••<4 últimos chars>` somente quando `len >= 12` caracteres; senão `••••••••`.
pub fn calcular_sufixo_mascarado(valor: &str) -> String {
    let chars: Vec<char> = valor.chars().collect();
    if chars.len() >= 12 {
        let sufixo: String = chars[chars.len() - 4..].iter().collect();
        format!("••••{sufixo}")
    } else {
        "••••••••".to_owned()
    }
}

fn escopo_hkdf_cofre(
    escopo: EscopoCofreC5,
    dono_pessoa: Option<&str>,
    cofre_id: &str,
) -> EscopoCofre {
    match escopo {
        EscopoCofreC5::Pessoal => EscopoCofre::Pessoa(dono_pessoa.unwrap_or("").to_owned()),
        EscopoCofreC5::Time => EscopoCofre::Time(cofre_id.to_owned()),
        EscopoCofreC5::Restrito => EscopoCofre::Personalizado {
            escopo: "cofre_restrito".to_owned(),
            id: cofre_id.to_owned(),
        },
    }
}

fn escopo_hkdf_chave(escopo: EscopoChaveC5, dono_ou_app_id: &str) -> EscopoCofre {
    match escopo {
        EscopoChaveC5::Pessoal => EscopoCofre::Pessoa(dono_ou_app_id.to_owned()),
        EscopoChaveC5::Time => EscopoCofre::Time("_".to_owned()),
        EscopoChaveC5::Restrito => EscopoCofre::Personalizado {
            escopo: "restrito".to_owned(),
            id: dono_ou_app_id.to_owned(),
        },
        EscopoChaveC5::App => EscopoCofre::Personalizado {
            escopo: "app".to_owned(),
            id: dono_ou_app_id.to_owned(),
        },
    }
}

fn validar_autorizacao_mutacao_cofre_ou_chave(
    ctx: &ContextoAutorizacaoC5,
    eh_pessoal: bool,
    titular_esperado: Option<&str>,
    pessoa_atual: &str,
    reauth_titular_ok: bool,
) -> Result<(), ErroC5> {
    if eh_pessoal {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let Some(titular) = titular_esperado else {
            return Err(ErroC5::proibido(
                "cofre.titular_invalido",
                "Operação em escopo pessoal exige titular definido.",
            ));
        };
        if !igualdade_tempo_constante(titular.as_bytes(), pessoa_atual.as_bytes()) {
            return Err(ErroC5::proibido(
                "cofre.acesso_negado",
                "Apenas o próprio titular pode alterar seu cofre ou chave pessoal.",
            ));
        }
        if !reauth_titular_ok {
            return Err(ErroC5::proibido(
                "acesso.requer_reautenticacao_titular",
                "Ação em cofre/chave pessoal exige reautenticação do titular em tela segura (C5-04.1.5).",
            ));
        }
        Ok(())
    } else {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Nivel3Administrativa, false, false)
    }
}

// =========================================================================
// B1: trocar o valor e mover uma chave existente (`PUT /conexoes/chaves/{id}`, `C5:537`)
// =========================================================================

/// O `id` da chave, o `etag_base` que a pessoa viu (CAS) e a hora da operação.
#[derive(Debug, Clone, Copy)]
pub struct CasChave<'a> {
    pub chave_id: &'a str,
    pub etag_base: &'a str,
    pub agora_s: i64,
}

/// Pedido de mover uma chave para outro cofre (`PUT /conexoes/chaves/{id}` com `cofre_id`).
#[derive(Debug, Clone, Copy)]
pub struct PedidoMoverChave<'a> {
    pub cas: CasChave<'a>,
    pub cofre_destino_id: &'a str,
    /// A pessoa aceitou, na prova, que o destino deixa a chave legível por quem não a lia na
    /// origem. Sem isso, mover que amplia o acesso dá `409 chave.mover_amplia_acesso`.
    pub ampliar_acesso: bool,
}

/// O que um mover vai fazer (conferido sem gravar e sem segredo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlanoMoverChave {
    pub chave_id: String,
    pub cofre_origem_id: String,
    pub cofre_destino_id: String,
    pub escopo_origem: EscopoChaveC5,
    pub escopo_destino: EscopoChaveC5,
    /// `dono_ou_app_id` depois de mover (`restrito ⇒ id do cofre`, `time ⇒ "_"`).
    pub dono_destino: String,
    /// O destino deixa a chave legível por quem não a lia na origem.
    pub amplia_acesso: bool,
}

/// Código do `409` quando uma conta de agente usa a chave (`EP10-11`, o mesmo de
/// `crates/conectores::c5_cofres::ERRO_CHAVE_REFERENCIADA_CONTA_AGENTE`).
pub const ERRO_CHAVE_REFERENCIADA_CONTA_AGENTE: &str = "chave.referenciada_por_conta_agente";
/// Código do `409` quando um servidor SSH (`servidores_ssh.chave_cofre_id`) usa a chave.
pub const ERRO_CHAVE_REFERENCIADA_SERVIDOR_SSH: &str = "chave.referenciada_por_servidor_ssh";

#[derive(Debug, Clone)]
struct CofreBasico {
    id: String,
    escopo: EscopoCofreC5,
    dono_pessoa: Option<String>,
    provedor: ProvedorCofre,
}

async fn ler_chave_meta_na_conexao(
    conn: &mut SqliteConnection,
    chave_id: &str,
) -> Result<ChaveMetadados, ErroC5> {
    let linha: Option<LinhaChaveMetadados> = sqlx::query_as(
        "SELECT id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, tipo, uso, alvos_json, \
                area_id, campos_meta_json, sufixo_mascarado, servico, finalidade, expira_em, \
                criado_por, criado_em, rotacionado_em, etag \
           FROM chaves_cofre \
          WHERE id = ?1",
    )
    .bind(chave_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlx("ler chave b1", e))?;
    let Some(row) = linha else {
        return Err(ErroC5::nao_encontrado(
            "chave.nao_encontrada",
            "Chave não encontrada.",
        ));
    };
    row.tentar_converter()
}

async fn ler_cofre_basico_na_conexao(
    conn: &mut SqliteConnection,
    cofre_id: &str,
) -> Result<Option<CofreBasico>, ErroC5> {
    let linha: Option<(String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT id, escopo, dono_pessoa, provedor FROM cofres_externos WHERE id = ?1",
    )
    .bind(cofre_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlx("ler cofre b1", e))?;
    let Some((id, escopo, dono_pessoa, provedor)) = linha else {
        return Ok(None);
    };
    Ok(Some(CofreBasico {
        id,
        escopo: EscopoCofreC5::parsear(&escopo)?,
        dono_pessoa,
        provedor: ProvedorCofre::parsear(&provedor)?,
    }))
}

/// O cofre da chave (a FK garante que existe; se faltar, é banco inconsistente).
async fn cofre_da_chave_na_conexao(
    conn: &mut SqliteConnection,
    meta: &ChaveMetadados,
) -> Result<CofreBasico, ErroC5> {
    ler_cofre_basico_na_conexao(conn, &meta.cofre_id)
        .await?
        .ok_or_else(|| {
            ErroC5::interno(
                "chave.cofre_ausente",
                "Cofre da chave ausente no banco (integridade).",
            )
        })
}

fn erro_cofre_externo_sem_executor() -> ErroC5 {
    ErroC5::nao_implementado(
        "cofre.externo_nao_ligado",
        "Chave de cofre externo é trocada ou movida no provedor; esta rota só mexe no cofre local.",
    )
}

fn conferir_etag_chave(meta: &ChaveMetadados, etag_base: &str) -> Result<(), ErroC5> {
    if igualdade_tempo_constante(etag_base.trim().as_bytes(), meta.etag.as_bytes()) {
        return Ok(());
    }
    Err(
        ErroC5::conflito("chave.conflito_versao", "A chave mudou desde que foi lida.")
            .com_detalhes(json!({ "etag_atual": meta.etag })),
    )
}

/// `409` se alguma conta de agente usa a chave (`EP10-11`): `{ conta_id, apelido }` só quando o
/// ator é administrador ou dono da conta; senão só a quantidade.
async fn recusar_se_conta_agente_usa(
    conn: &mut SqliteConnection,
    chave_id: &str,
    pessoa_ok: &str,
    eh_admin: bool,
) -> Result<(), ErroC5> {
    let contas: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT conta_id, apelido, dono_pessoa FROM agentes_contas \
          WHERE chave_cofre_id = ?1 ORDER BY conta_id ASC LIMIT 200",
    )
    .bind(chave_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlx("ler contas de agente da chave", e))?;
    if contas.is_empty() {
        return Ok(());
    }
    let visivel = contas.iter().find(|(_, _, dono)| {
        eh_admin
            || dono
                .as_deref()
                .is_some_and(|d| igualdade_tempo_constante(d.as_bytes(), pessoa_ok.as_bytes()))
    });
    let detalhes = match visivel {
        Some((conta_id, apelido, _)) => json!({ "conta_id": conta_id, "apelido": apelido }),
        None => json!({ "dependentes_qtd": contas.len() }),
    };
    Err(ErroC5::conflito(
        ERRO_CHAVE_REFERENCIADA_CONTA_AGENTE,
        "Chave usada por uma conta de agente: troque ou mova pela própria conta.",
    )
    .com_detalhes(detalhes))
}

/// Trocar o valor: cofre local, `etag_base` igual e nenhum dependente que quebraria com valor novo
/// (conta de agente: a troca é pela conta, que confere a chave nova no provedor; servidor SSH: a
/// chave pública cadastrada no servidor deixaria de casar).
async fn conferir_troca_na_conexao(
    conn: &mut SqliteConnection,
    meta: &ChaveMetadados,
    etag_base: &str,
    pessoa_ok: &str,
    eh_admin: bool,
) -> Result<(), ErroC5> {
    let cofre = cofre_da_chave_na_conexao(conn, meta).await?;
    if cofre.provedor != ProvedorCofre::LocalHkdf || meta.tipo_valor != TipoValorChave::SecretoLocal
    {
        return Err(erro_cofre_externo_sem_executor());
    }
    conferir_etag_chave(meta, etag_base)?;
    recusar_se_conta_agente_usa(conn, &meta.id, pessoa_ok, eh_admin).await?;
    let servidores: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM servidores_ssh WHERE chave_cofre_id = ?1")
            .bind(&meta.id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("contar servidores ssh da chave", e))?;
    if servidores > 0 {
        return Err(ErroC5::conflito(
            ERRO_CHAVE_REFERENCIADA_SERVIDOR_SSH,
            "Chave usada por um servidor SSH: o valor novo não casaria com a chave pública cadastrada.",
        )
        .com_detalhes(json!({ "servidores_qtd": servidores })));
    }
    Ok(())
}

/// Escopo e dono da chave no cofre de destino (o mesmo casamento de `trg_chaves_coerencia_*`):
/// chave `app` só vai para cofre `time` local e segue `app`; as demais tomam o escopo do cofre.
fn escopo_no_destino(
    meta: &ChaveMetadados,
    destino: &CofreBasico,
) -> Result<(EscopoChaveC5, String), ErroC5> {
    let incompativel = || {
        ErroC5::improprio(
            "chave.cofre_incompativel",
            "O cofre de destino não aceita chave deste escopo.",
        )
    };
    if meta.escopo == EscopoChaveC5::App {
        return if destino.escopo == EscopoCofreC5::Time {
            Ok((EscopoChaveC5::App, meta.dono_ou_app_id.clone()))
        } else {
            Err(incompativel())
        };
    }
    match destino.escopo {
        EscopoCofreC5::Pessoal => {
            let dono = destino.dono_pessoa.clone().ok_or_else(incompativel)?;
            Ok((EscopoChaveC5::Pessoal, dono))
        }
        EscopoCofreC5::Restrito => Ok((EscopoChaveC5::Restrito, destino.id.clone())),
        EscopoCofreC5::Time => Ok((EscopoChaveC5::Time, "_".to_owned())),
    }
}

/// O destino deixa a chave legível por alguém que não a lia na origem? Quem lê: `pessoal` só o
/// titular; `restrito` os administradores e a lista do cofre; `time` todo o time; `app`, o app e os
/// administradores (não muda entre cofres do time).
async fn mover_amplia_acesso(
    conn: &mut SqliteConnection,
    meta: &ChaveMetadados,
    origem: &CofreBasico,
    destino: &CofreBasico,
    escopo_destino: EscopoChaveC5,
) -> Result<bool, ErroC5> {
    match (meta.escopo, escopo_destino) {
        (_, EscopoChaveC5::Pessoal)
        | (EscopoChaveC5::App, EscopoChaveC5::App)
        | (EscopoChaveC5::Time, _) => Ok(false),
        (_, EscopoChaveC5::Time) | (EscopoChaveC5::Pessoal, _) => Ok(true),
        (EscopoChaveC5::Restrito, EscopoChaveC5::Restrito) => {
            let a_mais: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM cofres_acessos d \
                  WHERE d.cofre_id = ?1 \
                    AND NOT EXISTS (SELECT 1 FROM cofres_acessos o \
                                     WHERE o.cofre_id = ?2 AND o.pessoa = d.pessoa)",
            )
            .bind(&destino.id)
            .bind(&origem.id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("comparar acessos dos cofres", e))?;
            Ok(a_mais > 0)
        }
        // `restrito`/`app` → `app`/`restrito` não passam por `escopo_no_destino`.
        _ => Ok(true),
    }
}

/// Confere o mover sem gravar: destino existe e é visível (cofre pessoal só o do próprio ator,
/// restrito só com acesso ou administrador; senão o mesmo `404` do inexistente), é outro cofre,
/// os dois são locais, o destino aceita o escopo, `etag_base` igual, ampliação de acesso só
/// aceita de propósito e nenhuma conta de agente usa a chave.
async fn planejar_mover_na_conexao(
    conn: &mut SqliteConnection,
    meta: &ChaveMetadados,
    pedido: &PedidoMoverChave<'_>,
    pessoa_ok: &str,
    eh_admin: bool,
) -> Result<PlanoMoverChave, ErroC5> {
    let origem = cofre_da_chave_na_conexao(conn, meta).await?;
    let destino_404 = || ErroC5::nao_encontrado("cofre.nao_encontrado", "Cofre não encontrado.");
    let destino = ler_cofre_basico_na_conexao(conn, pedido.cofre_destino_id)
        .await?
        .ok_or_else(destino_404)?;
    let visivel = match destino.escopo {
        EscopoCofreC5::Pessoal => destino
            .dono_pessoa
            .as_deref()
            .is_some_and(|d| igualdade_tempo_constante(d.as_bytes(), pessoa_ok.as_bytes())),
        EscopoCofreC5::Time => true,
        EscopoCofreC5::Restrito => {
            eh_admin || {
                let tem: Option<i64> = sqlx::query_scalar(
                    "SELECT 1 FROM cofres_acessos WHERE cofre_id = ?1 AND pessoa = ?2",
                )
                .bind(&destino.id)
                .bind(pessoa_ok)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler acesso ao cofre destino", e))?;
                tem.is_some()
            }
        }
    };
    if !visivel {
        return Err(destino_404());
    }
    if origem.id == destino.id {
        return Err(ErroC5::improprio(
            "chave.mover_mesmo_cofre",
            "A chave já está neste cofre.",
        ));
    }
    if origem.provedor != ProvedorCofre::LocalHkdf
        || destino.provedor != ProvedorCofre::LocalHkdf
        || meta.tipo_valor != TipoValorChave::SecretoLocal
    {
        return Err(erro_cofre_externo_sem_executor());
    }
    let (escopo_destino, dono_destino) = escopo_no_destino(meta, &destino)?;
    conferir_etag_chave(meta, pedido.cas.etag_base)?;
    let amplia = mover_amplia_acesso(conn, meta, &origem, &destino, escopo_destino).await?;
    if amplia && !pedido.ampliar_acesso {
        return Err(ErroC5::conflito(
            "chave.mover_amplia_acesso",
            "No cofre de destino a chave fica legível por quem não a lia; confirme com ampliar_acesso.",
        )
        .com_detalhes(json!({
            "escopo_origem": meta.escopo.as_str(),
            "escopo_destino": escopo_destino.as_str(),
        })));
    }
    recusar_se_conta_agente_usa(conn, &meta.id, pessoa_ok, eh_admin).await?;
    Ok(PlanoMoverChave {
        chave_id: meta.id.clone(),
        cofre_origem_id: origem.id,
        cofre_destino_id: destino.id,
        escopo_origem: meta.escopo,
        escopo_destino,
        dono_destino,
        amplia_acesso: amplia,
    })
}

/// Prova do mover: os dois lados `pessoal` (do próprio titular) pedem a reautenticação do
/// titular; qualquer lado `time`/`restrito`/`app` pede o Nível 3, e o lado `pessoal`, se houver,
/// tem de ser do próprio ator.
fn autorizar_mover(
    ctx: &ContextoAutorizacaoC5,
    meta: &ChaveMetadados,
    escopo_destino: EscopoChaveC5,
    pessoa_ok: &str,
    reauth_titular_ok: bool,
) -> Result<(), ErroC5> {
    let origem_pessoal = meta.escopo == EscopoChaveC5::Pessoal;
    if origem_pessoal && escopo_destino == EscopoChaveC5::Pessoal {
        return validar_autorizacao_mutacao_cofre_ou_chave(
            ctx,
            true,
            Some(meta.dono_ou_app_id.as_str()),
            pessoa_ok,
            reauth_titular_ok,
        );
    }
    validar_autorizacao_c5(ctx, TipoOperacaoC5::Nivel3Administrativa, false, false)?;
    if origem_pessoal
        && !igualdade_tempo_constante(meta.dono_ou_app_id.as_bytes(), pessoa_ok.as_bytes())
    {
        return Err(ErroC5::proibido(
            "cofre.acesso_negado",
            "Apenas o próprio titular pode alterar sua chave pessoal.",
        ));
    }
    Ok(())
}

// =========================================================================
// Helpers internos transacionais (outbox CM-2.4 e autorização real de área)
// =========================================================================

async fn enfileirar_evento_outbox_na_tx(
    conn: &mut SqliteConnection,
    evento: &NovoEventoConsumoC5,
) -> Result<i64, ErroC5> {
    if matches!(
        evento.nome.as_str(),
        "tela.abrir_arquivo" | "tela.abrir_pasta"
    ) {
        return Err(ErroC5::invalido(
            "evento.efemero_proibido",
            "Eventos efêmeros tela.abrir_arquivo e tela.abrir_pasta não entram em eventos_outbox/eventos_consumo (C5-17.3).",
        ));
    }
    if json_contem_campo_sensivel(&evento.envelope) {
        return Err(ErroC5::invalido(
            "evento.campo_sensivel_proibido",
            "Evento em eventos_outbox proíbe campos de segredo, conteúdo bruto ou teclas.",
        ));
    }
    let envelope_json = serde_json::to_string(&evento.envelope).map_err(|_| {
        ErroC5::interno(
            "evento.serializacao_envelope",
            "Falha ao serializar envelope de evento.",
        )
    })?;
    let seq: i64 = sqlx::query_scalar(
        "INSERT INTO eventos_outbox \
         (sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, criado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
         RETURNING seq_global",
    )
    .bind(&evento.sessao_id)
    .bind(&evento.no_id)
    .bind(&evento.area_id)
    .bind(&evento.pessoa)
    .bind(&evento.nome)
    .bind(&evento.hora)
    .bind(&envelope_json)
    .bind(evento.criado_em)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlx("enfileirar eventos_outbox", e))?;
    Ok(seq)
}

#[derive(Debug)]
struct LinhaAreaAcesso {
    arquivada: i64,
    politica_acesso: String,
}
impl_from_row_sqlite!(LinhaAreaAcesso {
    arquivada,
    politica_acesso,
});

fn parsear_papel_area(s: &str) -> Result<PapelArea, ErroC5> {
    match s {
        "administrador" => Ok(PapelArea::Administrador),
        "operador" => Ok(PapelArea::Operador),
        "somente_leitura" => Ok(PapelArea::SomenteLeitura),
        _ => Err(ErroC5::proibido(
            "area.papel_invalido",
            "Papel de área persistido inválido.",
        )),
    }
}

/// Valida acesso real à área dentro da transação contra `areas` + `areas_membros` +
/// `politica_acesso` (`lista | todos_membros | somente_admins`) + `arquivada`:
/// - Ignora qualquer registro residual em `areas_membros` quando `politica_acesso = 'somente_admins'`
///   para não-administradores;
/// - Recusa `arquivada = 1` em mutações (`exige_escrita = true`);
/// - Nunca vaza existência de área para não-administradores (`403`).
async fn verificar_acesso_area_na_tx(
    conn: &mut SqliteConnection,
    ctx: &ContextoAutorizacaoC5,
    pessoa: &str,
    area_id: &str,
    exige_escrita: bool,
) -> Result<PapelArea, ErroC5> {
    let eh_admin = ctx.papel_conta.eh_administrador();
    let area: Option<LinhaAreaAcesso> =
        sqlx::query_as("SELECT arquivada, politica_acesso FROM areas WHERE id = ?1")
            .bind(area_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("verificar_acesso_area", e))?;

    let Some(row_area) = area else {
        if eh_admin {
            return Err(ErroC5::nao_encontrado(
                "area.nao_encontrada",
                "Área não encontrada.",
            ));
        }
        return Err(ErroC5::proibido(
            "area.acesso_negado",
            "Sem permissão para acessar esta área.",
        ));
    };

    if exige_escrita && row_area.arquivada != 0 {
        return Err(ErroC5::proibido(
            "area.arquivada",
            "Área arquivada não aceita mutações.",
        ));
    }

    if eh_admin {
        return Ok(PapelArea::Administrador);
    }

    match row_area.politica_acesso.as_str() {
        "somente_admins" => Err(ErroC5::proibido(
            "area.somente_admins",
            "Área restrita a administradores.",
        )),
        "lista" => {
            let papel_opt: Option<String> = sqlx::query_scalar(
                "SELECT papel_area FROM areas_membros WHERE area_id = ?1 AND pessoa = ?2",
            )
            .bind(area_id)
            .bind(pessoa)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("verificar membro area", e))?;
            let Some(papel_str) = papel_opt else {
                return Err(ErroC5::proibido(
                    "area.acesso_negado",
                    "Pessoa não pertence à lista de membros desta área.",
                ));
            };
            let papel = parsear_papel_area(&papel_str)?;
            if exige_escrita && papel == PapelArea::SomenteLeitura {
                return Err(ErroC5::proibido(
                    "area.somente_leitura",
                    "Papel somente_leitura não pode executar mutações nesta área.",
                ));
            }
            Ok(papel)
        }
        "todos_membros" => {
            let papel_opt: Option<String> = sqlx::query_scalar(
                "SELECT papel_area FROM areas_membros WHERE area_id = ?1 AND pessoa = ?2",
            )
            .bind(area_id)
            .bind(pessoa)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("verificar papel area todos_membros", e))?;
            let papel = match papel_opt {
                Some(ref s) => parsear_papel_area(s)?,
                None => ctx.papel_area.unwrap_or(PapelArea::Operador),
            };
            if exige_escrita && papel == PapelArea::SomenteLeitura {
                return Err(ErroC5::proibido(
                    "area.somente_leitura",
                    "Papel somente_leitura não pode executar mutações nesta área.",
                ));
            }
            Ok(papel)
        }
        _ => Err(ErroC5::proibido(
            "area.politica_invalida",
            "Política de acesso da área inválida (fail-closed).",
        )),
    }
}

async fn area_tem_historico_protegido_na_tx(
    conn: &mut SqliteConnection,
    area_id: &str,
) -> Result<bool, ErroC5> {
    let existe: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM areas_membros WHERE area_id = ?1 AND papel_area != 'administrador' LIMIT 1",
    )
    .bind(area_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlx("area_tem_historico_protegido", e))?;
    Ok(existe.is_some())
}

// =========================================================================
// Structs internos `FromRow` via `try_get` (leitura estritamente tipada)
// =========================================================================

#[derive(Debug)]
struct LinhaAgregadoCotaUpload {
    qtd: i64,
    total_bytes: i64,
}
impl_from_row_sqlite!(LinhaAgregadoCotaUpload { qtd, total_bytes });

/// Marca em `uploads_sessoes.arquivo_local_id` de upload `arquivo_area` já publicado.
const MARCA_COLOCACAO_FEITA: &str = "colocacao:feita";

/// Colocação de upload `arquivo_area` guardada em `uploads_sessoes.arquivo_local_id` (Z12b
/// item 6, sem migração): `Pendente` com a decisão do CAS de conclusão até o arquivo estar na
/// área; `Feita` depois de [`RepositorioC5::publicar_upload_colocado`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "estado", content = "acao")]
pub enum ColocacaoUploadPersistida {
    Pendente(AcaoConclusaoUpload),
    Feita,
}

impl ColocacaoUploadPersistida {
    /// Texto gravado na coluna (`colocacao:<acao>` ou `colocacao:feita`).
    pub fn marca(self) -> &'static str {
        match self {
            Self::Pendente(AcaoConclusaoUpload::GravarNovo) => "colocacao:gravar_novo",
            Self::Pendente(AcaoConclusaoUpload::SubstituirExistente) => "colocacao:substituir",
            Self::Pendente(AcaoConclusaoUpload::ManterAmbosComSufixo) => "colocacao:manter_ambos",
            Self::Pendente(AcaoConclusaoUpload::PularExistente) => "colocacao:pular",
            Self::Feita => MARCA_COLOCACAO_FEITA,
        }
    }

    /// Lê a marca da coluna; outro conteúdo (id de mídia do cliente nativo, `NULL`) é `None`.
    pub fn da_marca(marca: &str) -> Option<Self> {
        Some(match marca {
            "colocacao:gravar_novo" => Self::Pendente(AcaoConclusaoUpload::GravarNovo),
            "colocacao:substituir" => Self::Pendente(AcaoConclusaoUpload::SubstituirExistente),
            "colocacao:manter_ambos" => Self::Pendente(AcaoConclusaoUpload::ManterAmbosComSufixo),
            "colocacao:pular" => Self::Pendente(AcaoConclusaoUpload::PularExistente),
            MARCA_COLOCACAO_FEITA => Self::Feita,
            _ => return None,
        })
    }
}

/// Lê e converte a sessão de upload `upload_id` (`None` se não existe).
async fn ler_sessao_upload_conn(
    conn: &mut SqliteConnection,
    upload_id: &str,
) -> Result<Option<SessaoUpload>, ErroC5> {
    let linha: Option<LinhaUploadSessao> = sqlx::query_as(
        "SELECT upload_id, pessoa, aparelho_id, destino, area_id, caminho_rel, mime, \
                tamanho_bytes, offset_bytes, sha256_cliente, politica_conflito, estado, \
                criado_em, expira_em, ultimo_patch_em \
           FROM uploads_sessoes \
          WHERE upload_id = ?1",
    )
    .bind(upload_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlx("ler upload", e))?;
    linha.map(|l| l.tentar_converter()).transpose()
}

#[derive(Debug)]
struct LinhaUploadSessao {
    upload_id: String,
    pessoa: String,
    aparelho_id: Option<String>,
    destino: String,
    area_id: Option<String>,
    caminho_rel: Option<String>,
    mime: String,
    tamanho_bytes: i64,
    offset_bytes: i64,
    sha256_cliente: Option<String>,
    politica_conflito: String,
    estado: String,
    criado_em: i64,
    expira_em: i64,
    ultimo_patch_em: Option<i64>,
}
impl_from_row_sqlite!(LinhaUploadSessao {
    upload_id,
    pessoa,
    aparelho_id,
    destino,
    area_id,
    caminho_rel,
    mime,
    tamanho_bytes,
    offset_bytes,
    sha256_cliente,
    politica_conflito,
    estado,
    criado_em,
    expira_em,
    ultimo_patch_em,
});

impl LinhaUploadSessao {
    fn tentar_converter(self) -> Result<SessaoUpload, ErroC5> {
        let destino = match self.destino.as_str() {
            "ditado" => DestinoUpload::Ditado,
            "anexo" => DestinoUpload::Anexo,
            "drive" => DestinoUpload::Drive,
            "arquivo_area" => DestinoUpload::ArquivoArea,
            _ => {
                return Err(ErroC5::interno(
                    "upload.destino_corrompido",
                    "Destino de upload persistido inválido.",
                ));
            }
        };
        let politica_conflito = match self.politica_conflito.as_str() {
            "falhar" => PoliticaConflitoUpload::Falhar,
            "substituir" => PoliticaConflitoUpload::Substituir,
            "manter_ambos" => PoliticaConflitoUpload::ManterAmbos,
            "pular" => PoliticaConflitoUpload::Pular,
            _ => {
                return Err(ErroC5::interno(
                    "upload.politica_corrompida",
                    "Política de conflito persistida inválida.",
                ));
            }
        };
        let estado = match self.estado.as_str() {
            "aberta" => EstadoSessaoUpload::Aberta,
            "concluida" => EstadoSessaoUpload::Concluida,
            "cancelada" => EstadoSessaoUpload::Cancelada,
            "expirada" => EstadoSessaoUpload::Expirada,
            _ => {
                return Err(ErroC5::interno(
                    "upload.estado_corrompido",
                    "Estado de sessão de upload persistido inválido.",
                ));
            }
        };
        let tamanho_bytes = i64_para_u64(self.tamanho_bytes, "tamanho_bytes")?;
        let offset_bytes = i64_para_u64(self.offset_bytes, "offset_bytes")?;
        let ultimo_patch_em_s = self.ultimo_patch_em.unwrap_or(self.criado_em);

        Ok(SessaoUpload {
            upload_id: self.upload_id,
            pessoa: self.pessoa,
            aparelho_id: self.aparelho_id,
            destino,
            area_id: self.area_id,
            caminho_rel: self.caminho_rel,
            mime: self.mime,
            tamanho_bytes,
            offset_bytes,
            politica_conflito,
            sha256_esperado: self.sha256_cliente,
            estado,
            criado_em_s: self.criado_em,
            ultimo_patch_em_s,
            expira_em_s: self.expira_em,
        })
    }
}

#[derive(Debug)]
struct LinhaEstadoPrevia {
    pessoa: String,
    area_id: String,
    pasta_hash: String,
    dados_blob: Vec<u8>,
    atualizado_em: i64,
    expira_em: i64,
}
impl_from_row_sqlite!(LinhaEstadoPrevia {
    pessoa,
    area_id,
    pasta_hash,
    dados_blob,
    atualizado_em,
    expira_em,
});

#[derive(Debug)]
struct LinhaMarcaTurno {
    area_id: String,
    sessao_id: String,
    turno_id: String,
    pessoa: String,
    retrato_sujo_json: String,
    criado_em: i64,
}
impl_from_row_sqlite!(LinhaMarcaTurno {
    area_id,
    sessao_id,
    turno_id,
    pessoa,
    retrato_sujo_json,
    criado_em,
});

#[derive(Debug)]
struct LinhaSyncConfig {
    area_id: String,
    habilitado: i64,
    pausado: i64,
    remoto_url: String,
    ramo: String,
    intervalo_min: i64,
    modo_integracao: String,
    cofre_ref: Option<String>,
    estado: String,
    ultimo_commit: Option<String>,
    ultimo_sync_em: Option<i64>,
    ultimo_erro_motivo: Option<String>,
    ultimo_erro_avisado_em: Option<i64>,
    rodada_token: Option<String>,
    rodada_iniciada_em: Option<i64>,
    etag: String,
    atualizado_em: i64,
}
impl_from_row_sqlite!(LinhaSyncConfig {
    area_id,
    habilitado,
    pausado,
    remoto_url,
    ramo,
    intervalo_min,
    modo_integracao,
    cofre_ref,
    estado,
    ultimo_commit,
    ultimo_sync_em,
    ultimo_erro_motivo,
    ultimo_erro_avisado_em,
    rodada_token,
    rodada_iniciada_em,
    etag,
    atualizado_em,
});

impl LinhaSyncConfig {
    fn tentar_converter(self) -> Result<SyncConfigPersistida, ErroC5> {
        let modo_integracao = match self.modo_integracao.as_str() {
            "ff_only" => ModoIntegracaoSync::FfOnly,
            "rebase" => ModoIntegracaoSync::Rebase,
            _ => {
                return Err(ErroC5::interno(
                    "versoes.sync_modo_corrompido",
                    "Modo de integração persistido inválido.",
                ));
            }
        };
        let estado = match self.estado.as_str() {
            "inativo" => EstadoSync::Inativo,
            "ok" => EstadoSync::Ok,
            "rodando" => EstadoSync::Rodando,
            "pausado" => EstadoSync::Pausado,
            "pausado_erro" => EstadoSync::PausadoErro,
            "travado" => EstadoSync::Travado,
            _ => {
                return Err(ErroC5::interno(
                    "versoes.sync_estado_corrompido",
                    "Estado de sincronização persistido inválido.",
                ));
            }
        };
        Ok(SyncConfigPersistida {
            area_id: self.area_id,
            config: ConfigSyncArea {
                habilitado: self.habilitado != 0,
                pausado: self.pausado != 0,
                remoto_url: self.remoto_url,
                ramo: self.ramo,
                intervalo_min: i64_para_u32(self.intervalo_min, "intervalo_min")?,
                modo_integracao,
                cofre_ref: self.cofre_ref,
            },
            estado,
            ultimo_commit: self.ultimo_commit,
            ultimo_sync_em: self.ultimo_sync_em,
            ultimo_erro_motivo: self.ultimo_erro_motivo,
            ultimo_erro_avisado_em: self.ultimo_erro_avisado_em,
            rodada_token: self.rodada_token,
            rodada_iniciada_em: self.rodada_iniciada_em,
            etag: self.etag,
            atualizado_em: self.atualizado_em,
        })
    }
}

#[derive(Debug)]
struct LinhaTerminalSessao {
    sessao_term_id: String,
    pessoa: String,
    area_id: String,
    no_id: String,
    pasta_rel: String,
    cols: i64,
    rows: i64,
    estado: String,
    criado_em: i64,
    ultima_atividade_em: i64,
    encerrado_em: Option<i64>,
    codigo_saida: Option<i64>,
    motivo_encerramento: Option<String>,
    clientes_conectados: i64,
    sem_cliente_desde: Option<i64>,
}
impl_from_row_sqlite!(LinhaTerminalSessao {
    sessao_term_id,
    pessoa,
    area_id,
    no_id,
    pasta_rel,
    cols,
    rows,
    estado,
    criado_em,
    ultima_atividade_em,
    encerrado_em,
    codigo_saida,
    motivo_encerramento,
    clientes_conectados,
    sem_cliente_desde,
});

impl LinhaTerminalSessao {
    fn tentar_converter(self) -> Result<SessaoTerminalPersistida, ErroC5> {
        let estado = match self.estado.as_str() {
            "ativa" => EstadoTerminalPersistido::Ativa,
            "encerrada" => EstadoTerminalPersistido::Encerrada,
            _ => {
                return Err(ErroC5::interno(
                    "terminal.estado_corrompido",
                    "Estado de sessão de terminal persistido inválido.",
                ));
            }
        };
        let codigo_saida = match self.codigo_saida {
            Some(c) => Some(i64_para_i32(c, "codigo_saida")?),
            None => None,
        };
        let clientes_conectados = i64_para_u32(self.clientes_conectados, "clientes_conectados")?;
        Ok(SessaoTerminalPersistida {
            sessao_term_id: self.sessao_term_id,
            pessoa: self.pessoa,
            area_id: self.area_id,
            no_id: self.no_id,
            pasta_rel: self.pasta_rel,
            cols: i64_para_u16(self.cols, "cols")?,
            rows: i64_para_u16(self.rows, "rows")?,
            estado,
            criado_em: self.criado_em,
            ultima_atividade_em: self.ultima_atividade_em,
            encerrado_em: self.encerrado_em,
            codigo_saida,
            motivo_encerramento: self.motivo_encerramento,
            clientes_conectados,
            sem_cliente_desde: self.sem_cliente_desde,
        })
    }
}

#[derive(Debug)]
struct LinhaInstrucoesEstado {
    escopo: String,
    alvo_id: String,
    hash_sha256: String,
    versao_gerador: i64,
    gerado_em: i64,
}
impl_from_row_sqlite!(LinhaInstrucoesEstado {
    escopo,
    alvo_id,
    hash_sha256,
    versao_gerador,
    gerado_em,
});

#[derive(Debug)]
struct LinhaHabilidadeInstalada {
    id: String,
    slug: String,
    camada: String,
    area_id: Option<String>,
    pasta_rel: Option<String>,
    pessoa: Option<String>,
    origem: String,
    origem_ref: String,
    versao: String,
    terceiro: i64,
    licenca_spdx: String,
    licenca_aceite_por: Option<String>,
    licenca_aceite_em: Option<i64>,
    autor_origem: String,
    origem_url: String,
    commit_sha: String,
    caminho_no_pacote: String,
    ligada: i64,
    tem_scripts: i64,
    manifesto_sha256: String,
    arquivos_sha256_json: String,
    instalada_por: String,
    instalada_em: i64,
    atualizada_em: i64,
}
impl_from_row_sqlite!(LinhaHabilidadeInstalada {
    id,
    slug,
    camada,
    area_id,
    pasta_rel,
    pessoa,
    origem,
    origem_ref,
    versao,
    terceiro,
    licenca_spdx,
    licenca_aceite_por,
    licenca_aceite_em,
    autor_origem,
    origem_url,
    commit_sha,
    caminho_no_pacote,
    ligada,
    tem_scripts,
    manifesto_sha256,
    arquivos_sha256_json,
    instalada_por,
    instalada_em,
    atualizada_em,
});

impl LinhaHabilidadeInstalada {
    fn tentar_converter(self) -> Result<HabilidadeInstaladaPersistida, ErroC5> {
        let camada = match self.camada.as_str() {
            "fabrica" => CamadaHabilidade::Fabrica,
            "area" => CamadaHabilidade::Area,
            "pasta" => CamadaHabilidade::Pasta,
            "pessoal" => CamadaHabilidade::Pessoal,
            _ => {
                return Err(ErroC5::interno(
                    "habilidade.camada_corrompida",
                    "Camada de habilidade persistida inválida.",
                ));
            }
        };
        let origem = match self.origem.as_str() {
            "fabrica" => OrigemHabilidade::Fabrica,
            "local" => OrigemHabilidade::Local,
            "pasta" => OrigemHabilidade::Pasta,
            "arquivo" => OrigemHabilidade::Arquivo,
            "repositorio" => OrigemHabilidade::Repositorio,
            _ => {
                return Err(ErroC5::interno(
                    "habilidade.origem_corrompida",
                    "Origem de habilidade persistida inválida.",
                ));
            }
        };
        let arquivos_sha256: BTreeMap<String, String> =
            serde_json::from_str(&self.arquivos_sha256_json).map_err(|_| {
                ErroC5::interno(
                    "habilidade.manifesto_corrompido",
                    "Mapa arquivos_sha256_json persistido inválido.",
                )
            })?;
        Ok(HabilidadeInstaladaPersistida {
            id: self.id,
            slug: self.slug,
            camada,
            area_id: self.area_id,
            pasta_rel: self.pasta_rel,
            pessoa: self.pessoa,
            origem,
            origem_ref: self.origem_ref,
            versao: self.versao,
            terceiro: self.terceiro != 0,
            licenca_spdx: self.licenca_spdx,
            licenca_aceite_por: self.licenca_aceite_por,
            licenca_aceite_em: self.licenca_aceite_em,
            autor_origem: self.autor_origem,
            origem_url: self.origem_url,
            commit_sha: self.commit_sha,
            caminho_no_pacote: self.caminho_no_pacote,
            ligada: self.ligada != 0,
            tem_scripts: self.tem_scripts != 0,
            manifesto_sha256: self.manifesto_sha256,
            arquivos_sha256,
            instalada_por: self.instalada_por,
            instalada_em: self.instalada_em,
            atualizada_em: self.atualizada_em,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EnvelopeRelatorioQuarentena {
    relatorio: RelatorioInspecaoHabilidade,
    arquivos_sha256: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EnvelopeRelatorioPacoteQuarentena {
    total_arquivos_pacote: usize,
    total_bytes_pacote: u64,
    itens: Vec<ItemInspecaoPacoteHabilidade>,
}

#[derive(Debug)]
struct LinhaHabilidadeQuarentena {
    inspecao_id: String,
    pessoa: String,
    modo: String,
    origem: String,
    origem_ref: String,
    itens_selecionados_json: String,
    escopo_alvo: String,
    area_id: Option<String>,
    pasta_rel: Option<String>,
    resumo_sha256: String,
    tem_scripts: i64,
    relatorio_json: String,
    criado_em: i64,
    expira_em: i64,
    consumido_em: Option<i64>,
}
impl_from_row_sqlite!(LinhaHabilidadeQuarentena {
    inspecao_id,
    pessoa,
    modo,
    origem,
    origem_ref,
    itens_selecionados_json,
    escopo_alvo,
    area_id,
    pasta_rel,
    resumo_sha256,
    tem_scripts,
    relatorio_json,
    criado_em,
    expira_em,
    consumido_em,
});

impl LinhaHabilidadeQuarentena {
    fn parsear_comum(
        &self,
    ) -> Result<
        (
            ModoQuarentenaHabilidade,
            OrigemInstalacaoHabilidade,
            EscopoAlvoHabilidade,
        ),
        ErroC5,
    > {
        let modo = match self.modo.as_str() {
            "unica" => ModoQuarentenaHabilidade::Unica,
            "pacote" => ModoQuarentenaHabilidade::Pacote,
            _ => {
                return Err(ErroC5::interno(
                    "habilidade.quarentena_corrompida",
                    "Modo de quarentena persistido inválido.",
                ));
            }
        };
        let origem = match self.origem.as_str() {
            "pasta" => OrigemInstalacaoHabilidade::Pasta,
            "arquivo" => OrigemInstalacaoHabilidade::Arquivo,
            "repositorio" => OrigemInstalacaoHabilidade::Repositorio,
            _ => {
                return Err(ErroC5::interno(
                    "habilidade.quarentena_corrompida",
                    "Origem de quarentena persistida inválida.",
                ));
            }
        };
        let escopo_alvo = match self.escopo_alvo.as_str() {
            "pessoal" => EscopoAlvoHabilidade::Pessoal,
            "equipe" => EscopoAlvoHabilidade::Equipe,
            "pasta" => EscopoAlvoHabilidade::Pasta,
            _ => {
                return Err(ErroC5::interno(
                    "habilidade.quarentena_corrompida",
                    "Escopo alvo de quarentena persistido inválido.",
                ));
            }
        };
        Ok((modo, origem, escopo_alvo))
    }

    fn tentar_converter(self) -> Result<QuarentenaHabilidade, ErroC5> {
        let (modo, origem, escopo_alvo) = self.parsear_comum()?;
        if modo != ModoQuarentenaHabilidade::Unica {
            return Err(ErroC5::invalido(
                "habilidade.modo_quarentena_invalido",
                "Sessão de quarentena pertence ao modo 'pacote'; utilize a instalação de pacote.",
            ));
        }
        let env: EnvelopeRelatorioQuarentena =
            serde_json::from_str(&self.relatorio_json).map_err(|_| {
                ErroC5::interno(
                    "habilidade.quarentena_corrompida",
                    "relatorio_json de quarentena inválido.",
                )
            })?;
        Ok(QuarentenaHabilidade {
            inspecao_id: self.inspecao_id,
            pessoa: self.pessoa,
            modo,
            origem,
            origem_ref: self.origem_ref,
            escopo_alvo,
            area_id: self.area_id,
            pasta_rel: self.pasta_rel,
            slug: env.relatorio.slug.clone(),
            versao: env.relatorio.versao.clone(),
            descricao: env.relatorio.descricao.clone(),
            terceiro: env.relatorio.terceiro,
            licenca_spdx: env.relatorio.licenca_spdx.clone(),
            autor_origem: env.relatorio.autor_origem.clone(),
            origem_url: env.relatorio.origem_url.clone(),
            commit_sha: env.relatorio.commit_sha.clone(),
            resumo_sha256: self.resumo_sha256,
            arquivos_sha256: env.arquivos_sha256,
            tem_scripts: self.tem_scripts != 0,
            relatorio: env.relatorio,
            criado_em: self.criado_em,
            expira_em: self.expira_em,
            consumido_em: self.consumido_em,
        })
    }

    fn tentar_converter_pacote(self) -> Result<QuarentenaPacoteHabilidades, ErroC5> {
        let (modo, origem, escopo_alvo) = self.parsear_comum()?;
        if modo != ModoQuarentenaHabilidade::Pacote {
            return Err(ErroC5::invalido(
                "habilidade.modo_quarentena_invalido",
                "Sessão de quarentena pertence ao modo 'unica'; utilize a instalação única.",
            ));
        }
        let itens_selecionados: Vec<String> = serde_json::from_str(&self.itens_selecionados_json)
            .map_err(|_| {
            ErroC5::interno(
                "habilidade.quarentena_corrompida",
                "itens_selecionados_json de quarentena inválido.",
            )
        })?;
        let env: EnvelopeRelatorioPacoteQuarentena = serde_json::from_str(&self.relatorio_json)
            .map_err(|_| {
                ErroC5::interno(
                    "habilidade.quarentena_corrompida",
                    "relatorio_json de quarentena de pacote inválido.",
                )
            })?;
        Ok(QuarentenaPacoteHabilidades {
            inspecao_id: self.inspecao_id,
            pessoa: self.pessoa,
            modo,
            origem,
            origem_ref: self.origem_ref,
            itens_selecionados,
            escopo_alvo,
            area_id: self.area_id,
            pasta_rel: self.pasta_rel,
            resumo_sha256: self.resumo_sha256,
            tem_scripts: self.tem_scripts != 0,
            total_arquivos_pacote: env.total_arquivos_pacote,
            total_bytes_pacote: env.total_bytes_pacote,
            itens: env.itens,
            criado_em: self.criado_em,
            expira_em: self.expira_em,
            consumido_em: self.consumido_em,
        })
    }
}

#[derive(Debug)]
struct LinhaDitadoConfig {
    modo: String,
    idioma_padrao: String,
    provedor_externo: Option<String>,
    chave_ref: Option<String>,
    ociosidade_min: i64,
    etag: String,
}
impl_from_row_sqlite!(LinhaDitadoConfig {
    modo,
    idioma_padrao,
    provedor_externo,
    chave_ref,
    ociosidade_min,
    etag,
});

#[derive(Debug)]
struct LinhaDitadoGlossario {
    id: String,
    escopo: String,
    escopo_id: String,
    termo_canonico: String,
    termo_normalizado: String,
    variacoes_json: String,
}
impl_from_row_sqlite!(LinhaDitadoGlossario {
    id,
    escopo,
    escopo_id,
    termo_canonico,
    termo_normalizado,
    variacoes_json,
});

impl LinhaDitadoGlossario {
    fn tentar_converter(self) -> Result<TermoGlossario, ErroC5> {
        let escopo = match self.escopo.as_str() {
            "global" => EscopoGlossario::Global,
            "area" => EscopoGlossario::Area,
            "pessoa" => EscopoGlossario::Pessoa,
            _ => {
                return Err(ErroC5::interno(
                    "ditado.glossario_corrompido",
                    "Escopo de glossário persistido inválido.",
                ));
            }
        };
        let variacoes: Vec<String> = serde_json::from_str(&self.variacoes_json).map_err(|_| {
            ErroC5::interno(
                "ditado.glossario_corrompido",
                "variacoes_json do glossário inválido.",
            )
        })?;
        Ok(TermoGlossario {
            id: self.id,
            escopo,
            escopo_id: self.escopo_id,
            termo_canonico: self.termo_canonico,
            termo_normalizado: self.termo_normalizado,
            variacoes,
        })
    }
}

#[derive(Debug)]
struct LinhaCofreExterno {
    id: String,
    nome: String,
    provedor: String,
    escopo: String,
    dono_pessoa: Option<String>,
    prioridade: i64,
    estado: String,
    cofres_visiveis_json: String,
    ultimo_teste_em: Option<i64>,
    ultimo_erro_sanitizado: Option<String>,
    etag: String,
    criado_em: i64,
    atualizado_em: i64,
}
impl_from_row_sqlite!(LinhaCofreExterno {
    id,
    nome,
    provedor,
    escopo,
    dono_pessoa,
    prioridade,
    estado,
    cofres_visiveis_json,
    ultimo_teste_em,
    ultimo_erro_sanitizado,
    etag,
    criado_em,
    atualizado_em,
});

impl LinhaCofreExterno {
    fn tentar_converter(self, lista_acesso: Option<Vec<String>>) -> Result<CofreMetadados, ErroC5> {
        let cofres_visiveis: Vec<String> = serde_json::from_str(&self.cofres_visiveis_json)
            .map_err(|_| {
                ErroC5::interno(
                    "cofre.visiveis_corrompido",
                    "cofres_visiveis_json persistido inválido.",
                )
            })?;
        Ok(CofreMetadados {
            id: self.id,
            nome: self.nome,
            provedor: ProvedorCofre::parsear(&self.provedor)?,
            escopo: EscopoCofreC5::parsear(&self.escopo)?,
            dono_pessoa: self.dono_pessoa,
            prioridade: self.prioridade,
            estado: EstadoCofreC5::parsear(&self.estado)?,
            cofres_visiveis,
            ultimo_teste_em: self.ultimo_teste_em,
            ultimo_erro_sanitizado: self.ultimo_erro_sanitizado,
            lista_acesso,
            etag: self.etag,
            criado_em: self.criado_em,
            atualizado_em: self.atualizado_em,
        })
    }
}

#[derive(Debug)]
struct LinhaChaveMetadados {
    id: String,
    nome: String,
    escopo: String,
    dono_ou_app_id: String,
    cofre_id: String,
    tipo_valor: String,
    tipo: String,
    uso: String,
    alvos_json: String,
    area_id: Option<String>,
    campos_meta_json: String,
    sufixo_mascarado: String,
    servico: String,
    finalidade: String,
    expira_em: Option<i64>,
    criado_por: String,
    criado_em: i64,
    rotacionado_em: i64,
    etag: String,
}
impl_from_row_sqlite!(LinhaChaveMetadados {
    id,
    nome,
    escopo,
    dono_ou_app_id,
    cofre_id,
    tipo_valor,
    tipo,
    uso,
    alvos_json,
    area_id,
    campos_meta_json,
    sufixo_mascarado,
    servico,
    finalidade,
    expira_em,
    criado_por,
    criado_em,
    rotacionado_em,
    etag,
});

impl LinhaChaveMetadados {
    fn tentar_converter(self) -> Result<ChaveMetadados, ErroC5> {
        Ok(ChaveMetadados {
            id: self.id,
            nome: self.nome,
            escopo: EscopoChaveC5::parsear(&self.escopo)?,
            dono_ou_app_id: self.dono_ou_app_id,
            cofre_id: self.cofre_id,
            tipo_valor: TipoValorChave::parsear(&self.tipo_valor)?,
            tipo: TipoItemCofre::parsear(&self.tipo)?,
            uso: UsoItemCofre::parsear(&self.uso)?,
            alvos: serde_json::from_str::<Vec<String>>(&self.alvos_json).unwrap_or_default(),
            area_id: self.area_id,
            campos: campos_meta_de(&self.campos_meta_json),
            sufixo_mascarado: self.sufixo_mascarado,
            servico: self.servico,
            finalidade: self.finalidade,
            expira_em: self.expira_em,
            criado_por: self.criado_por,
            criado_em: self.criado_em,
            rotacionado_em: self.rotacionado_em,
            etag: self.etag,
        })
    }
}

#[derive(Debug)]
struct LinhaChaveResolucao {
    id: String,
    nome: String,
    escopo: String,
    dono_ou_app_id: String,
    cofre_id: String,
    tipo_valor: String,
    valor_enc: String,
}
impl_from_row_sqlite!(LinhaChaveResolucao {
    id,
    nome,
    escopo,
    dono_ou_app_id,
    cofre_id,
    tipo_valor,
    valor_enc,
});

#[derive(Debug)]
struct LinhaPedidoChave {
    id: String,
    pessoa_alvo: String,
    sessao_id: String,
    agente: String,
    nome: String,
    servico: String,
    pra: String,
    onde: Option<String>,
    app_slug: Option<String>,
    tipo: String,
    uso: String,
    alvos_json: String,
    campos_json: String,
    estado: String,
    criado_em: i64,
    expira_em: i64,
    resolvido_em: Option<i64>,
}
impl_from_row_sqlite!(LinhaPedidoChave {
    id,
    pessoa_alvo,
    sessao_id,
    agente,
    nome,
    servico,
    pra,
    onde,
    app_slug,
    tipo,
    uso,
    alvos_json,
    campos_json,
    estado,
    criado_em,
    expira_em,
    resolvido_em,
});

impl LinhaPedidoChave {
    fn tentar_converter(self) -> Result<PedidoChaveMetadados, ErroC5> {
        Ok(PedidoChaveMetadados {
            id: self.id,
            pessoa_alvo: self.pessoa_alvo,
            sessao_id: self.sessao_id,
            agente: self.agente,
            nome: self.nome,
            servico: self.servico,
            pra: self.pra,
            onde: self.onde,
            app_slug: self.app_slug,
            tipo: TipoItemCofre::parsear(&self.tipo).unwrap_or(TipoItemCofre::Api),
            uso: UsoItemCofre::parsear(&self.uso).unwrap_or(UsoItemCofre::Intermediado),
            alvos: serde_json::from_str::<Vec<String>>(&self.alvos_json).unwrap_or_default(),
            campos: serde_json::from_str::<Vec<CampoDeclaradoChave>>(&self.campos_json)
                .unwrap_or_default(),
            estado: EstadoPedidoChave::parsear(&self.estado)?,
            criado_em: self.criado_em,
            expira_em: self.expira_em,
            resolvido_em: self.resolvido_em,
        })
    }
}

fn destino_upload_str(d: DestinoUpload) -> &'static str {
    match d {
        DestinoUpload::Ditado => "ditado",
        DestinoUpload::Anexo => "anexo",
        DestinoUpload::Drive => "drive",
        DestinoUpload::ArquivoArea => "arquivo_area",
    }
}

fn politica_conflito_str(p: PoliticaConflitoUpload) -> &'static str {
    match p {
        PoliticaConflitoUpload::Falhar => "falhar",
        PoliticaConflitoUpload::Substituir => "substituir",
        PoliticaConflitoUpload::ManterAmbos => "manter_ambos",
        PoliticaConflitoUpload::Pular => "pular",
    }
}

fn modo_integracao_str(m: ModoIntegracaoSync) -> &'static str {
    match m {
        ModoIntegracaoSync::FfOnly => "ff_only",
        ModoIntegracaoSync::Rebase => "rebase",
    }
}

fn estado_sync_str(e: EstadoSync) -> &'static str {
    match e {
        EstadoSync::Inativo => "inativo",
        EstadoSync::Ok => "ok",
        EstadoSync::Rodando => "rodando",
        EstadoSync::Pausado => "pausado",
        EstadoSync::PausadoErro => "pausado_erro",
        EstadoSync::Travado => "travado",
    }
}

fn camada_habilidade_str(c: CamadaHabilidade) -> &'static str {
    match c {
        CamadaHabilidade::Fabrica => "fabrica",
        CamadaHabilidade::Area => "area",
        CamadaHabilidade::Pasta => "pasta",
        CamadaHabilidade::Pessoal => "pessoal",
    }
}

fn origem_habilidade_str(o: OrigemHabilidade) -> &'static str {
    match o {
        OrigemHabilidade::Fabrica => "fabrica",
        OrigemHabilidade::Local => "local",
        OrigemHabilidade::Pasta => "pasta",
        OrigemHabilidade::Arquivo => "arquivo",
        OrigemHabilidade::Repositorio => "repositorio",
    }
}

fn origem_instalacao_str(o: OrigemInstalacaoHabilidade) -> &'static str {
    match o {
        OrigemInstalacaoHabilidade::Pasta => "pasta",
        OrigemInstalacaoHabilidade::Arquivo => "arquivo",
        OrigemInstalacaoHabilidade::Repositorio => "repositorio",
    }
}

fn escopo_alvo_habilidade_str(e: EscopoAlvoHabilidade) -> &'static str {
    match e {
        EscopoAlvoHabilidade::Pessoal => "pessoal",
        EscopoAlvoHabilidade::Equipe => "equipe",
        EscopoAlvoHabilidade::Pasta => "pasta",
    }
}

fn modo_ditado_str(m: ModoDitado) -> &'static str {
    match m {
        ModoDitado::Auto => "auto",
        ModoDitado::Local => "local",
        ModoDitado::Externo => "externo",
    }
}

fn parsear_modo_ditado(s: &str) -> Result<ModoDitado, ErroC5> {
    match s {
        "auto" => Ok(ModoDitado::Auto),
        "local" => Ok(ModoDitado::Local),
        "externo" => Ok(ModoDitado::Externo),
        _ => Err(ErroC5::interno(
            "ditado.modo_corrompido",
            "Modo de ditado persistido inválido.",
        )),
    }
}

fn escopo_glossario_str(e: EscopoGlossario) -> &'static str {
    match e {
        EscopoGlossario::Pessoa => "pessoa",
        EscopoGlossario::Area => "area",
        EscopoGlossario::Global => "global",
    }
}

fn papel_area_str(p: PapelArea) -> &'static str {
    match p {
        PapelArea::Administrador => "administrador",
        PapelArea::Operador => "operador",
        PapelArea::SomenteLeitura => "somente_leitura",
    }
}

// =========================================================================
// Repositório unificado do Caderno 5 (`nucleo.db` + `eventos.db`)
// =========================================================================

#[derive(Debug, Clone)]
pub(super) struct EntradaCacheItensProton {
    pub(super) impressao_cred: [u8; 32],
    pub(super) expira_em: std::time::Instant,
    pub(super) itens: Vec<ItemProtonResumo>,
}

/// Camada de persistência SQLite (`sqlx`) do `CADERNO-5` §8 sobre o split
/// `nucleo.db` (estado transacional) + `eventos.db` (eventos de consumo e auditoria append-only).
#[derive(Debug, Clone)]
pub struct RepositorioC5 {
    pool_nucleo: SqlitePool,
    pool_eventos: SqlitePool,
    resolvedor_externo: Arc<dyn ResolvedorCofreExterno>,
    pub(super) cache_itens_proton: Arc<
        tokio::sync::Mutex<std::collections::HashMap<String, EntradaCacheItensProton>>,
    >,
    pub(super) singleflight_proton: Arc<
        tokio::sync::Mutex<std::collections::HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    >,
}

impl RepositorioC5 {
    /// Construtor de produção: confere que `nucleo.db` e `eventos.db` estão exatamente na versão do
    /// esquema oficial da fundação (`VERSAO_ESQUEMA_NUCLEO` / `VERSAO_ESQUEMA_EVENTOS`) e falha
    /// fechado se não estiverem. Não roda DDL: todos os objetos do caderno vêm da migração oficial.
    pub async fn abrir_sobre_esquema_oficial(
        nucleo: SqlitePool,
        eventos: SqlitePool,
    ) -> Result<Self, ErroC5> {
        nucleo_fundacao::esquema::conferir_esquema_oficial(&nucleo, Some(&eventos))
            .await
            .map_err(|e| ErroC5::conflito("esquema.versao_inesperada", e.to_string()))?;
        Ok(Self::novo(nucleo, eventos))
    }

    pub fn novo(pool_nucleo: SqlitePool, pool_eventos: SqlitePool) -> Self {
        Self {
            pool_nucleo,
            pool_eventos,
            resolvedor_externo: Arc::new(ExecutorProtonPassCli::padrao()),
            cache_itens_proton: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
            singleflight_proton: Arc::new(tokio::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
        }
    }

    /// Injeta um resolvedor de cofre externo customizado (usado em testes sem CLI/rede).
    pub fn com_resolvedor_externo(mut self, resolvedor: Arc<dyn ResolvedorCofreExterno>) -> Self {
        self.resolvedor_externo = resolvedor;
        self
    }

    pub fn resolvedor_externo(&self) -> Arc<dyn ResolvedorCofreExterno> {
        Arc::clone(&self.resolvedor_externo)
    }

    pub fn pool_nucleo(&self) -> &SqlitePool {
        &self.pool_nucleo
    }

    pub fn pool_eventos(&self) -> &SqlitePool {
        &self.pool_eventos
    }

    /// Aplica de forma idempotente (`2x`) os esquemas canônicos `nucleo.db` e `eventos.db`.
    pub async fn inicializar_esquemas(&self) -> Result<(), ErroC5> {
        aplicar_esquema_nucleo_c5(&self.pool_nucleo).await?;
        aplicar_esquema_eventos_c5(&self.pool_eventos).await?;
        Ok(())
    }

    // ---------------------------------------------------------------------
    // 0. Áreas mínimas, membros, proteção ARQ-34 e idempotencia_http
    // ---------------------------------------------------------------------

    /// Garante a existência de uma área na tabela pré-requisito `areas` (idempotente).
    pub async fn garantir_area_minima(
        &self,
        id: &str,
        nome: &str,
        raiz_rel: &str,
        arquivada: bool,
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        validar_id_area(id)?;
        let nome_ok = validar_identificador_simples(nome, "area.nome", 80)?;
        let raiz_ok = validar_identificador_simples(raiz_rel, "area.raiz_rel", 256)?;
        let arq_int = i64::from(arquivada);

        tx_imediata!(&self.pool_nucleo, "garantir_area_minima", async |conn| {
            sqlx::query(
                "INSERT INTO areas (id, nome, raiz_rel, arquivada, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5) \
                 ON CONFLICT(id) DO UPDATE SET nome = excluded.nome, arquivada = excluded.arquivada, atualizado_em = excluded.atualizado_em",
            )
            .bind(id)
            .bind(&nome_ok)
            .bind(&raiz_ok)
            .bind(arq_int)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("garantir_area_minima", e))?;
            Ok(())
        })
    }

    /// Insere ou atualiza vínculo de membro em `areas_membros`.
    pub async fn definir_membro_area(
        &self,
        area_id: &str,
        pessoa: &str,
        papel_area: PapelArea,
        adicionado_por: &str,
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        validar_id_area(area_id)?;
        let pessoa_ok = validar_identificador_simples(pessoa, "pessoa", 128)?;
        let por_ok = validar_identificador_simples(adicionado_por, "adicionado_por", 128)?;

        tx_imediata!(&self.pool_nucleo, "definir_membro_area", async |conn| {
            sqlx::query(
                "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(area_id, pessoa) DO UPDATE SET papel_area = excluded.papel_area",
            )
            .bind(area_id)
            .bind(&pessoa_ok)
            .bind(papel_area_str(papel_area))
            .bind(&por_ok)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("definir_membro_area", e))?;
            Ok(())
        })
    }

    /// Atualiza `politica_acesso` (`lista | todos_membros | somente_admins`) de uma área.
    pub async fn definir_politica_acesso_area(
        &self,
        area_id: &str,
        politica_acesso: &str,
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        validar_id_area(area_id)?;
        if !matches!(
            politica_acesso,
            "lista" | "todos_membros" | "somente_admins"
        ) {
            return Err(ErroC5::invalido(
                "area.politica_invalida",
                "politica_acesso deve ser 'lista', 'todos_membros' ou 'somente_admins'.",
            ));
        }
        tx_imediata!(
            &self.pool_nucleo,
            "definir_politica_acesso_area",
            async |conn| {
                let res = sqlx::query(
                    "UPDATE areas SET politica_acesso = ?1, atualizado_em = ?2 WHERE id = ?3",
                )
                .bind(politica_acesso)
                .bind(agora_s)
                .bind(area_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("definir_politica_acesso_area", e))?;
                if res.rows_affected() != 1 {
                    return Err(ErroC5::nao_encontrado(
                        "area.nao_encontrada",
                        "Área não encontrada.",
                    ));
                }
                Ok(())
            },
        )
    }

    /// Remove membro de `areas_membros` em transação `BEGIN IMMEDIATE` (com PRAGMAs).
    pub async fn remover_membro_area(&self, area_id: &str, pessoa: &str) -> Result<bool, ErroC5> {
        validar_id_area(area_id)?;
        let pessoa_ok = validar_identificador_simples(pessoa, "pessoa", 128)?;
        tx_imediata!(&self.pool_nucleo, "remover_membro_area", async |conn| {
            let res = sqlx::query("DELETE FROM areas_membros WHERE area_id = ?1 AND pessoa = ?2")
                .bind(area_id)
                .bind(&pessoa_ok)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("remover_membro_area", e))?;
            Ok(res.rows_affected() > 0)
        })
    }

    /// Verifica `ARQ-34` (`C5-23.1`): retorna `true` se a área possuir ao menos um membro
    /// com papel diferente de `administrador` em `areas_membros`.
    pub async fn area_tem_historico_protegido(&self, area_id: &str) -> Result<bool, ErroC5> {
        validar_id_area(area_id)?;
        let existe: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM areas_membros WHERE area_id = ?1 AND papel_area != 'administrador' LIMIT 1",
        )
        .bind(area_id)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("area_tem_historico_protegido", e))?;
        Ok(existe.is_some())
    }

    /// Avalia uma operação de histórico Git contra `C5-04`/`C5-46:L898` e `ARQ-34` (`C5-23`)
    /// lendo o estado real de `areas`/`areas_membros` em `nucleo.db` e registrando recusa `403`
    /// na auditoria append-only de `eventos.db`.
    pub async fn verificar_operacao_historico_area(
        &self,
        ctx: &ContextoAutorizacaoC5,
        area_id: &str,
        pessoa_ator: &str,
        operacao: OperacaoHistoricoGit,
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        let auditar_recusa = |erro: &ErroC5, protegido: bool| EntradaAuditoriaC5 {
            categoria: "historico_protegido".to_owned(),
            acao: "operacao_recusada".to_owned(),
            pessoa: pessoa_ator.trim().to_owned(),
            area_id: area_id.to_owned(),
            alvo: operacao.rotulo().to_owned(),
            motivo: erro.codigo.clone(),
            resultado: "bloqueado_403".to_owned(),
            detalhes: json!({
                "regra": "ARQ-34",
                "historico_protegido": protegido,
            }),
            criado_em: agora_s,
        };

        // Passo 1 (antes de qualquer lookup): valida C5-04 (`so_apps`, `servico`, `s22`,
        // `escopo_aparelho`, `area_arquivada` no contexto).
        if let Err(erro) = validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, true, true) {
            if erro.status == 403 {
                let _ = self
                    .registrar_auditoria_c5(&auditar_recusa(&erro, false))
                    .await;
            }
            return Err(erro);
        }

        validar_id_area(area_id)?;
        let pessoa_ok = validar_identificador_simples(pessoa_ator, "pessoa_ator", 128)?;

        let aval: Result<(), (ErroC5, bool)> = tx_imediata!(
            &self.pool_nucleo,
            "verificar_operacao_historico_area",
            async |conn| {
                if let Err(e) =
                    verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, area_id, true).await
                {
                    return Ok(Err((e, false)));
                }
                let protegido = area_tem_historico_protegido_na_tx(conn, area_id).await?;
                if protegido && operacao.eh_destrutiva() {
                    // C5-46:L898 + ARQ-34: exige cumulativamente administrador humano, aparelho
                    // `admin`, `s22`, área não arquivada e confirmação Nível 3 ativa.
                    if let Err(e) = validar_autorizacao_c5(
                        ctx,
                        TipoOperacaoC5::Nivel3Administrativa,
                        true,
                        true,
                    ) {
                        return Ok(Err((e, true)));
                    }
                    let nivel3_real =
                        ctx.nivel3_confirmado && ctx.escopo_aparelho == EscopoAparelho::Admin;
                    if let Err(e) = avaliar_operacao_historico(
                        protegido,
                        ctx.papel_conta,
                        ctx.tipo_ator,
                        nivel3_real,
                        operacao,
                    ) {
                        return Ok(Err((e, true)));
                    }
                }
                Ok(Ok(()))
            },
        )?;

        if let Err((erro, protegido)) = aval {
            if erro.status == 403 {
                let _ = self
                    .registrar_auditoria_c5(&auditar_recusa(&erro, protegido))
                    .await;
            }
            return Err(erro);
        }
        Ok(())
    }

    /// Registra ou faz replay de `idempotencia_http` (`CM-31`) em transação `BEGIN IMMEDIATE`:
    /// reutilizar a mesma chave com `corpo_sha256` divergente devolve `409`.
    #[allow(clippy::too_many_arguments)]
    pub async fn registrar_ou_replay_idempotencia(
        &self,
        pessoa: &str,
        metodo: &str,
        rota: &str,
        idempotency_key: &str,
        corpo_sha256: &str,
        status_http: u16,
        resposta_json: &str,
        agora_s: i64,
    ) -> Result<ResultadoIdempotenciaHttp, ErroC5> {
        let pessoa_ok = validar_identificador_simples(pessoa, "pessoa", 128)?;
        let rota_ok = validar_identificador_simples(rota, "rota", 256)?;
        if !(16..=128).contains(&idempotency_key.len()) || contem_controle_ou_m73(idempotency_key) {
            return Err(ErroC5::invalido(
                "idempotencia.chave_invalida",
                "Idempotency-Key deve ter entre 16 e 128 caracteres sem controles.",
            ));
        }
        if corpo_sha256.len() != 64 || !corpo_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ErroC5::invalido(
                "idempotencia.hash_invalido",
                "corpo_sha256 deve ter 64 caracteres hexadecimais.",
            ));
        }
        let hash_norm = corpo_sha256.to_ascii_lowercase();
        let metodo_up = metodo.trim().to_ascii_uppercase();
        if !matches!(metodo_up.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
            return Err(ErroC5::invalido(
                "idempotencia.metodo_invalido",
                "Método HTTP inválido para idempotência.",
            ));
        }
        if !(100..=599).contains(&status_http) {
            return Err(ErroC5::invalido(
                "idempotencia.status_invalido",
                "status_http fora da faixa 100..=599.",
            ));
        }
        let status_i64 = i64::from(status_http);

        tx_imediata!(
            &self.pool_nucleo,
            "registrar_ou_replay_idempotencia",
            '__tx_c5,
            async |conn| {
                let existente: Option<RegistroIdempotenciaHttp> = sqlx::query_as(
                    "SELECT pessoa, metodo, rota, idempotency_key, corpo_sha256, status_http, resposta_json, criado_em \
                     FROM idempotencia_http \
                     WHERE pessoa = ?1 AND metodo = ?2 AND rota = ?3 AND idempotency_key = ?4",
                )
                .bind(&pessoa_ok)
                .bind(&metodo_up)
                .bind(&rota_ok)
                .bind(idempotency_key)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("buscar idempotencia_http", e))?;

                if let Some(reg) = existente {
                    if !igualdade_tempo_constante(reg.corpo_sha256.as_bytes(), hash_norm.as_bytes())
                    {
                        return Err(ErroC5::conflito(
                            "idempotencia.corpo_divergente",
                            "Idempotency-Key já utilizada com corpo de requisição diferente.",
                        ));
                    }
                    break '__tx_c5 Ok(ResultadoIdempotenciaHttp::ReplayExistente(reg));
                }

                sqlx::query(
                    "INSERT INTO idempotencia_http \
                     (pessoa, metodo, rota, idempotency_key, corpo_sha256, status_http, resposta_json, criado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )
                .bind(&pessoa_ok)
                .bind(&metodo_up)
                .bind(&rota_ok)
                .bind(idempotency_key)
                .bind(&hash_norm)
                .bind(status_i64)
                .bind(resposta_json)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("inserir idempotencia_http", e))?;

                Ok(ResultadoIdempotenciaHttp::GravadoNovo(
                    RegistroIdempotenciaHttp {
                        pessoa: pessoa_ok,
                        metodo: metodo_up,
                        rota: rota_ok,
                        idempotency_key: idempotency_key.to_owned(),
                        corpo_sha256: hash_norm,
                        status_http: status_i64,
                        resposta_json: resposta_json.to_owned(),
                        criado_em: agora_s,
                    },
                ))
            },
        )
    }

    /// Remove registros expirados de `idempotencia_http` (retenção de 7 dias, `CM-31.1`) em
    /// transação `BEGIN IMMEDIATE` (com PRAGMAs).
    pub async fn limpar_idempotencia_expirada(&self, agora_s: i64) -> Result<u64, ErroC5> {
        let corte = agora_s.saturating_sub(RETENCAO_IDEMPOTENCIA_HTTP_S);
        tx_imediata!(
            &self.pool_nucleo,
            "limpar_idempotencia_expirada",
            async |conn| {
                let res = sqlx::query("DELETE FROM idempotencia_http WHERE criado_em <= ?1")
                    .bind(corte)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("limpar_idempotencia_expirada", e))?;
                Ok(res.rows_affected())
            },
        )
    }

    // ---------------------------------------------------------------------
    // 1. Upload resumível atômico com cotas e CAS (`uploads_sessoes`, C5-11)
    // ---------------------------------------------------------------------

    async fn expirar_uploads_na_tx(
        conn: &mut SqliteConnection,
        agora_s: i64,
    ) -> Result<u64, ErroC5> {
        let corte_abs = agora_s.saturating_sub(TTL_ABSOLUTO_UPLOAD_S);
        let corte_ocioso = agora_s.saturating_sub(TTL_OCIOSIDADE_UPLOAD_S);
        let res = sqlx::query(
            "UPDATE uploads_sessoes \
                SET estado = 'expirada' \
              WHERE estado = 'aberta' \
                AND (expira_em <= ?1 \
                     OR criado_em <= ?2 \
                     OR COALESCE(ultimo_patch_em, criado_em) <= ?3)",
        )
        .bind(agora_s)
        .bind(corte_abs)
        .bind(corte_ocioso)
        .execute(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlx("expirar_uploads_na_tx", e))?;
        Ok(res.rows_affected())
    }

    async fn iniciar_upload_tx(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pedido: &PedidoInicioUpload,
        opcoes: &OpcoesReservaUploadRepo,
        agora_s: i64,
        aditivas: &RegrasCaminhoAditivas,
    ) -> Result<SessaoUpload, ErroC5> {
        tx_imediata!(&self.pool_nucleo, "iniciar_upload", async |conn| {
            let _ = Self::expirar_uploads_na_tx(conn, agora_s).await?;

            let agg_global: LinhaAgregadoCotaUpload = sqlx::query_as(
                "SELECT COUNT(*) AS qtd, COALESCE(SUM(tamanho_bytes), 0) AS total_bytes \
                   FROM uploads_sessoes \
                  WHERE estado = 'aberta'",
            )
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("cota global uploads", e))?;

            let agg_pessoa: LinhaAgregadoCotaUpload = sqlx::query_as(
                "SELECT COUNT(*) AS qtd, COALESCE(SUM(tamanho_bytes), 0) AS total_bytes \
                   FROM uploads_sessoes \
                  WHERE pessoa = ?1 AND estado = 'aberta'",
            )
            .bind(&pedido.pessoa)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("cota pessoa uploads", e))?;

            let volume = EstadoVolumeUpload {
                capacidade_total_bytes: opcoes.capacidade_total_bytes,
                usado_atual_bytes: opcoes.usado_atual_bytes,
                reservado_global_bytes: i64_para_u64(agg_global.total_bytes, "total_bytes_global")?,
                sessoes_globais_ativas: i64_para_usize(agg_global.qtd, "qtd_global")?,
            };
            let cota_pessoa = EstadoCotaPessoaUpload {
                sessoes_ativas: i64_para_usize(agg_pessoa.qtd, "qtd_pessoa")?,
                reservado_bytes: i64_para_u64(agg_pessoa.total_bytes, "total_bytes_pessoa")?,
                dois_paralelos_habilitados: opcoes.dois_paralelos_habilitados,
            };

            let sessao = iniciar_sessao_upload_com_teto(
                ctx,
                pedido,
                &volume,
                &cota_pessoa,
                opcoes.teto_drive_custom,
                agora_s,
                aditivas,
                opcoes
                    .teto_ocupacao_volume_pct
                    .unwrap_or(TETO_OCUPACAO_VOLUME_PCT),
            )?;

            let tamanho_i64 = u64_para_i64(sessao.tamanho_bytes, "tamanho_bytes")?;
            let offset_i64 = u64_para_i64(sessao.offset_bytes, "offset_bytes")?;

            sqlx::query(
                "INSERT INTO uploads_sessoes \
                 (upload_id, pessoa, aparelho_id, destino, area_id, caminho_rel, nome, mime, \
                  tamanho_bytes, offset_bytes, sha256_cliente, politica_conflito, arquivo_local_id, \
                  estado, criado_em, expira_em, ultimo_patch_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'aberta', ?14, ?15, ?16)",
            )
            .bind(&sessao.upload_id)
            .bind(&sessao.pessoa)
            .bind(&sessao.aparelho_id)
            .bind(destino_upload_str(sessao.destino))
            .bind(&sessao.area_id)
            .bind(&sessao.caminho_rel)
            .bind(&opcoes.nome_arquivo)
            .bind(&sessao.mime)
            .bind(tamanho_i64)
            .bind(offset_i64)
            .bind(&sessao.sha256_esperado)
            .bind(politica_conflito_str(sessao.politica_conflito))
            .bind(&opcoes.arquivo_local_id)
            .bind(sessao.criado_em_s)
            .bind(sessao.expira_em_s)
            .bind(sessao.ultimo_patch_em_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("inserir uploads_sessoes", e))?;

            Ok(sessao)
        })
    }

    /// Reserva atomicamente uma sessão de upload em `BEGIN IMMEDIATE` (zero TOCTOU):
    /// - Expira sessões vencidas (fail-closed `30 min` / `24 h` / recuo de relógio);
    /// - Enforça teto global (`64` sessões, `10%` livres, `< 85%` ocupação → `507`/`429`, sempre
    ///   prevalecendo sobre a cota individual) e cota por pessoa (`8` sessões, `2 GiB` ou `4 GiB`
    ///   com 2 paralelos → `429`);
    /// - Registra auditoria em `eventos.db` se o caminho bater em `C5-07.3` (trancado) ou `C5-07.4`.
    pub async fn iniciar_upload(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pedido: &PedidoInicioUpload,
        opcoes: &OpcoesReservaUploadRepo,
        agora_s: i64,
        aditivas: &RegrasCaminhoAditivas,
    ) -> Result<SessaoUpload, ErroC5> {
        let resultado = self
            .iniciar_upload_tx(ctx, pedido, opcoes, agora_s, aditivas)
            .await;

        if let Err(ref erro) = resultado
            && erro.codigo == "arquivo.caminho_trancado"
            && let (Some(area), Some(cam)) =
                (pedido.area_id.as_deref(), pedido.caminho_rel.as_deref())
        {
            let _ = self
                .registrar_auditoria_caminho_trancado(
                    &pedido.pessoa,
                    area,
                    cam,
                    "upload_bloqueado_c5_07_3",
                    agora_s,
                )
                .await;
        }

        resultado
    }

    /// Consulta sessão de upload validando titular + `aparelho_id` (`404` sem oráculo) e expiração
    /// fail-closed (`HEAD /api/v1/uploads/{id}`).
    pub async fn consultar_upload_titular(
        &self,
        upload_id: &str,
        pessoa: &str,
        aparelho_id: Option<&str>,
        agora_s: i64,
    ) -> Result<SessaoUpload, ErroC5> {
        tx_imediata_desfecho!(
            &self.pool_nucleo,
            "consultar_upload_titular",
            '__tx_c5,
            async |conn| {
                let linha: Option<LinhaUploadSessao> = match sqlx::query_as(
                    "SELECT upload_id, pessoa, aparelho_id, destino, area_id, caminho_rel, mime, \
                            tamanho_bytes, offset_bytes, sha256_cliente, politica_conflito, estado, \
                            criado_em, expira_em, ultimo_patch_em \
                       FROM uploads_sessoes \
                      WHERE upload_id = ?1",
                )
                .bind(upload_id)
                .fetch_optional(&mut *conn)
                .await
                {
                    Ok(v) => v,
                    Err(e) => break '__tx_c5 DesfechoTx::Reverter(mapear_erro_sqlx("ler upload", e)),
                };

                let Some(row) = linha else {
                    break '__tx_c5 DesfechoTx::Reverter(ErroC5::nao_encontrado(
                        "upload.nao_encontrado",
                        "Sessão de upload não encontrada.",
                    ));
                };
                let sessao = match row.tentar_converter() {
                    Ok(s) => s,
                    Err(e) => break '__tx_c5 DesfechoTx::Reverter(e),
                };
                if let Err(e) = conferir_titular_upload(&sessao, pessoa, aparelho_id) {
                    break '__tx_c5 DesfechoTx::Reverter(e);
                }
                if sessao.estado == EstadoSessaoUpload::Aberta
                    && sessao_upload_expirada(&sessao, agora_s)
                {
                    let _ = sqlx::query(
                        "UPDATE uploads_sessoes SET estado = 'expirada' \
                          WHERE upload_id = ?1 AND estado = 'aberta'",
                    )
                    .bind(upload_id)
                    .execute(&mut *conn)
                    .await;
                    break '__tx_c5 DesfechoTx::ConfirmarComErro(ErroC5::nao_encontrado(
                        "upload.nao_encontrado",
                        "Sessão de upload expirada ou encerrada.",
                    ));
                }
                if sessao.estado != EstadoSessaoUpload::Aberta {
                    break '__tx_c5 DesfechoTx::Reverter(ErroC5::nao_encontrado(
                        "upload.nao_encontrado",
                        "Sessão de upload expirada ou encerrada.",
                    ));
                }
                DesfechoTx::Confirmar(sessao)
            },
        )
    }

    /// Aplica fatia `PATCH /api/v1/uploads/{id}` com CAS real de `offset_bytes == offset_esperado`
    /// em `BEGIN IMMEDIATE` (teto fatia `<= 8 MiB`, titular + `aparelho_id` → `404` sem oráculo).
    #[allow(clippy::too_many_arguments)]
    pub async fn aplicar_fatia_upload_cas(
        &self,
        upload_id: &str,
        pessoa: &str,
        aparelho_id: Option<&str>,
        content_type: &str,
        offset_esperado: u64,
        tamanho_fatia: u64,
        agora_s: i64,
    ) -> Result<SessaoUpload, ErroC5> {
        tx_imediata_desfecho!(
            &self.pool_nucleo,
            "aplicar_fatia_upload_cas",
            '__tx_c5,
            async |conn| {
                let linha: Option<LinhaUploadSessao> = match sqlx::query_as(
                    "SELECT upload_id, pessoa, aparelho_id, destino, area_id, caminho_rel, mime, \
                            tamanho_bytes, offset_bytes, sha256_cliente, politica_conflito, estado, \
                            criado_em, expira_em, ultimo_patch_em \
                       FROM uploads_sessoes \
                      WHERE upload_id = ?1",
                )
                .bind(upload_id)
                .fetch_optional(&mut *conn)
                .await
                {
                    Ok(v) => v,
                    Err(e) => break '__tx_c5 DesfechoTx::Reverter(mapear_erro_sqlx("ler upload patch", e)),
                };

                let Some(row) = linha else {
                    break '__tx_c5 DesfechoTx::Reverter(ErroC5::nao_encontrado(
                        "upload.nao_encontrado",
                        "Sessão de upload não encontrada.",
                    ));
                };
                let mut sessao = match row.tentar_converter() {
                    Ok(s) => s,
                    Err(e) => break '__tx_c5 DesfechoTx::Reverter(e),
                };
                let era_aberta = sessao.estado == EstadoSessaoUpload::Aberta;
                let offset_antes = sessao.offset_bytes;

                let novo_offset = match aplicar_fatia_upload(
                    &mut sessao,
                    pessoa,
                    aparelho_id,
                    content_type,
                    offset_esperado,
                    tamanho_fatia,
                    agora_s,
                ) {
                    Ok(n) => n,
                    Err(e) => {
                        if era_aberta && sessao.estado == EstadoSessaoUpload::Expirada {
                            let _ = sqlx::query(
                                "UPDATE uploads_sessoes SET estado = 'expirada' \
                                  WHERE upload_id = ?1 AND estado = 'aberta'",
                            )
                            .bind(upload_id)
                            .execute(&mut *conn)
                            .await;
                            break '__tx_c5 DesfechoTx::ConfirmarComErro(e);
                        }
                        break '__tx_c5 DesfechoTx::Reverter(e);
                    }
                };

                let novo_i64 = match u64_para_i64(novo_offset, "novo_offset") {
                    Ok(v) => v,
                    Err(e) => break '__tx_c5 DesfechoTx::Reverter(e),
                };
                let esp_i64 = match u64_para_i64(offset_antes, "offset_esperado") {
                    Ok(v) => v,
                    Err(e) => break '__tx_c5 DesfechoTx::Reverter(e),
                };

                let upd = match sqlx::query(
                    "UPDATE uploads_sessoes \
                        SET offset_bytes = ?1, ultimo_patch_em = ?2 \
                      WHERE upload_id = ?3 AND estado = 'aberta' AND offset_bytes = ?4",
                )
                .bind(novo_i64)
                .bind(agora_s)
                .bind(upload_id)
                .bind(esp_i64)
                .execute(&mut *conn)
                .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        break '__tx_c5 DesfechoTx::Reverter(mapear_erro_sqlx(
                            "patch upload cas",
                            e,
                        ));
                    }
                };

                if upd.rows_affected() != 1 {
                    break '__tx_c5 DesfechoTx::Reverter(
                        ErroC5::conflito(
                            "upload.offset_divergente",
                            "Upload-Offset não coincide com o deslocamento atual no servidor.",
                        )
                        .com_detalhes(json!({ "offset_atual": offset_antes })),
                    );
                }

                DesfechoTx::Confirmar(sessao)
            },
        )
    }

    /// Conclui atomicamente uma sessão de upload em `BEGIN IMMEDIATE` com CAS único
    /// (`estado = 'aberta' -> 'concluida'` e `offset_bytes == tamanho_bytes`).
    #[allow(clippy::too_many_arguments)]
    pub async fn concluir_upload_cas(
        &self,
        upload_id: &str,
        pessoa: &str,
        aparelho_id: Option<&str>,
        sha256_calculado: &str,
        destino_ja_existe: bool,
        agora_s: i64,
        extensoes_pesadas_extras: &[String],
    ) -> Result<ResultadoConclusaoUpload, ErroC5> {
        self.concluir_upload_cas_com(
            upload_id,
            pessoa,
            aparelho_id,
            sha256_calculado,
            destino_ja_existe,
            agora_s,
            extensoes_pesadas_extras,
            true,
        )
        .await
    }

    /// Como [`Self::concluir_upload_cas`], mas **sem** pôr `arquivo.alterado` no outbox (Z12b
    /// item 6): o arquivo ainda não está na área quando o CAS confirma. Para destino
    /// `arquivo_area`, grava na mesma transação a decisão de colocação (`res.acao`) em
    /// `uploads_sessoes.arquivo_local_id` (`colocacao:<acao>`; a coluna só é usada pelos uploads
    /// do cliente nativo, com id de mídia, e fica `NULL` nos de área), para a repetição do
    /// `/concluir` ler com [`Self::ler_colocacao_upload`]. Depois de pôr o arquivo, quem chama
    /// publica o evento com [`Self::publicar_upload_colocado`]. Outros destinos: igual à antiga,
    /// sem evento (ela também não põe evento para eles).
    #[allow(clippy::too_many_arguments)]
    pub async fn concluir_upload_cas_sem_evento(
        &self,
        upload_id: &str,
        pessoa: &str,
        aparelho_id: Option<&str>,
        sha256_calculado: &str,
        destino_ja_existe: bool,
        agora_s: i64,
        extensoes_pesadas_extras: &[String],
    ) -> Result<ResultadoConclusaoUpload, ErroC5> {
        self.concluir_upload_cas_com(
            upload_id,
            pessoa,
            aparelho_id,
            sha256_calculado,
            destino_ja_existe,
            agora_s,
            extensoes_pesadas_extras,
            false,
        )
        .await
    }

    /// Lê a colocação guardada por [`Self::concluir_upload_cas_sem_evento`] para um upload
    /// `arquivo_area` já `concluida` do titular (`404` para outro titular ou sessão inexistente).
    /// `None`: sessão de outro destino, ainda não concluída ou concluída pela variante antiga.
    pub async fn ler_colocacao_upload(
        &self,
        upload_id: &str,
        pessoa: &str,
        aparelho_id: Option<&str>,
    ) -> Result<Option<ColocacaoUploadPersistida>, ErroC5> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlx("ler colocacao upload", e))?;
        let Some(sessao) = ler_sessao_upload_conn(&mut conn, upload_id).await? else {
            return Err(ErroC5::nao_encontrado(
                "upload.nao_encontrado",
                "Sessão de upload não encontrada.",
            ));
        };
        conferir_titular_upload(&sessao, pessoa, aparelho_id)?;
        if sessao.destino != DestinoUpload::ArquivoArea
            || sessao.estado != EstadoSessaoUpload::Concluida
        {
            return Ok(None);
        }
        let marca: Option<String> =
            sqlx::query_scalar("SELECT arquivo_local_id FROM uploads_sessoes WHERE upload_id = ?1")
                .bind(upload_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler colocacao upload", e))?;
        Ok(marca
            .as_deref()
            .and_then(ColocacaoUploadPersistida::da_marca))
    }

    /// Publica `arquivo.alterado` de um upload `arquivo_area` já `concluida` depois que o arquivo
    /// foi posto na área (Z12b item 6), numa transação `BEGIN IMMEDIATE`: marca
    /// `arquivo_local_id = 'colocacao:feita'` por CAS e, só se a marca mudou, enfileira o evento
    /// (mesmo envelope da variante antiga, com `caminho_final` quando a colocação renomeou, por
    /// exemplo em `manter_ambos`). Devolve `true` se publicou; `false` se já estava publicado
    /// (repetição). Sessão de outro titular ou inexistente: `404`; não concluída ou de outro
    /// destino: `409 upload.estado_invalido`. `caminho_final` passa pelas travas de `C5-05.2`.
    pub async fn publicar_upload_colocado(
        &self,
        upload_id: &str,
        pessoa: &str,
        aparelho_id: Option<&str>,
        caminho_final: Option<&str>,
        agora_s: i64,
    ) -> Result<bool, ErroC5> {
        if let Some(c) = caminho_final {
            crate::c5::versoes::validar_caminho_relativo_c5(c)?;
        }
        tx_imediata!(
            &self.pool_nucleo,
            "publicar_upload_colocado",
            async |conn| {
                let Some(sessao) = ler_sessao_upload_conn(conn, upload_id).await? else {
                    return Err(ErroC5::nao_encontrado(
                        "upload.nao_encontrado",
                        "Sessão de upload não encontrada.",
                    ));
                };
                conferir_titular_upload(&sessao, pessoa, aparelho_id)?;
                let (
                    DestinoUpload::ArquivoArea,
                    EstadoSessaoUpload::Concluida,
                    Some(area_id),
                    Some(caminho),
                ) = (
                    sessao.destino,
                    sessao.estado,
                    sessao.area_id.clone(),
                    sessao.caminho_rel.clone(),
                )
                else {
                    return Err(ErroC5::conflito(
                        "upload.estado_invalido",
                        "Só upload de área já concluído publica arquivo.alterado.",
                    ));
                };
                let upd = sqlx::query(
                    "UPDATE uploads_sessoes SET arquivo_local_id = ?2 \
                  WHERE upload_id = ?1 AND estado = 'concluida' AND destino = 'arquivo_area' \
                    AND (arquivo_local_id IS NULL OR arquivo_local_id != ?2)",
                )
                .bind(upload_id)
                .bind(MARCA_COLOCACAO_FEITA)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("marcar colocacao feita", e))?;
                if upd.rows_affected() != 1 {
                    return Ok(false);
                }
                let caminho = caminho_final.map_or(caminho, str::to_owned);
                enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: area_id.clone(),
                        pessoa: sessao.pessoa.clone(),
                        nome: "arquivo.alterado".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "area": area_id,
                            "caminho": caminho,
                            "acao": "upload",
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;
                Ok(true)
            }
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn concluir_upload_cas_com(
        &self,
        upload_id: &str,
        pessoa: &str,
        aparelho_id: Option<&str>,
        sha256_calculado: &str,
        destino_ja_existe: bool,
        agora_s: i64,
        extensoes_pesadas_extras: &[String],
        publicar_evento: bool,
    ) -> Result<ResultadoConclusaoUpload, ErroC5> {
        let resultado = tx_imediata_desfecho!(
            &self.pool_nucleo,
            "concluir_upload_cas",
            '__tx_c5,
            async |conn| {
                let linha: Option<LinhaUploadSessao> = match sqlx::query_as(
                    "SELECT upload_id, pessoa, aparelho_id, destino, area_id, caminho_rel, mime, \
                            tamanho_bytes, offset_bytes, sha256_cliente, politica_conflito, estado, \
                            criado_em, expira_em, ultimo_patch_em \
                       FROM uploads_sessoes \
                      WHERE upload_id = ?1",
                )
                .bind(upload_id)
                .fetch_optional(&mut *conn)
                .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        break '__tx_c5 DesfechoTx::Reverter(mapear_erro_sqlx("ler upload concluir", e));
                    }
                };

                let Some(row) = linha else {
                    break '__tx_c5 DesfechoTx::Reverter(ErroC5::nao_encontrado(
                        "upload.nao_encontrado",
                        "Sessão de upload não encontrada.",
                    ));
                };
                let mut sessao = match row.tentar_converter() {
                    Ok(s) => s,
                    Err(e) => break '__tx_c5 DesfechoTx::Reverter(e),
                };

                if let Err(e) = conferir_titular_upload(&sessao, pessoa, aparelho_id) {
                    break '__tx_c5 DesfechoTx::Reverter(e);
                }

                match sessao.estado {
                    EstadoSessaoUpload::Concluida | EstadoSessaoUpload::Cancelada => {
                        break '__tx_c5 DesfechoTx::Reverter(ErroC5::conflito(
                            "upload.estado_invalido",
                            "Sessão de upload já foi concluída ou cancelada.",
                        ));
                    }
                    EstadoSessaoUpload::Expirada => {
                        break '__tx_c5 DesfechoTx::Reverter(ErroC5::nao_encontrado(
                            "upload.nao_encontrado",
                            "Sessão de upload expirada ou encerrada.",
                        ));
                    }
                    EstadoSessaoUpload::Aberta => {}
                }

                let res_dom = match concluir_sessao_upload(
                    &mut sessao,
                    pessoa,
                    aparelho_id,
                    sha256_calculado,
                    destino_ja_existe,
                    agora_s,
                    extensoes_pesadas_extras,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        if sessao.estado == EstadoSessaoUpload::Expirada {
                            let _ = sqlx::query(
                                "UPDATE uploads_sessoes SET estado = 'expirada' \
                                  WHERE upload_id = ?1 AND estado = 'aberta'",
                            )
                            .bind(upload_id)
                            .execute(&mut *conn)
                            .await;
                            break '__tx_c5 DesfechoTx::ConfirmarComErro(e);
                        }
                        break '__tx_c5 DesfechoTx::Reverter(e);
                    }
                };

                // Variante sem evento: a decisão de colocação de upload de área vai junto do CAS.
                let marca_colocacao = (!publicar_evento
                    && sessao.destino == DestinoUpload::ArquivoArea)
                    .then(|| ColocacaoUploadPersistida::Pendente(res_dom.acao).marca());
                let upd = match sqlx::query(
                    "UPDATE uploads_sessoes \
                        SET estado = 'concluida', \
                            arquivo_local_id = COALESCE(?2, arquivo_local_id) \
                      WHERE upload_id = ?1 \
                        AND estado = 'aberta' \
                        AND offset_bytes = tamanho_bytes",
                )
                .bind(upload_id)
                .bind(marca_colocacao)
                .execute(&mut *conn)
                .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        break '__tx_c5 DesfechoTx::Reverter(mapear_erro_sqlx(
                            "concluir upload cas",
                            e,
                        ));
                    }
                };

                if upd.rows_affected() != 1 {
                    break '__tx_c5 DesfechoTx::Reverter(ErroC5::conflito(
                        "upload.estado_invalido",
                        "Sessão de upload não está mais aberta ou completa para conclusão.",
                    ));
                }

                if publicar_evento
                    && sessao.destino == DestinoUpload::ArquivoArea
                    && let Some((area_id, caminho)) =
                        sessao.area_id.clone().zip(sessao.caminho_rel.clone())
                    && let Err(e) = enfileirar_evento_outbox_na_tx(
                        conn,
                        &NovoEventoConsumoC5 {
                            sessao_id: String::new(),
                            no_id: String::new(),
                            area_id: area_id.clone(),
                            pessoa: sessao.pessoa.clone(),
                            nome: "arquivo.alterado".to_owned(),
                            hora: String::new(),
                            envelope: json!({
                                "area": area_id,
                                "caminho": caminho,
                                "acao": "upload",
                            }),
                            criado_em: agora_s,
                        },
                    )
                    .await
                {
                    break '__tx_c5 DesfechoTx::Reverter(e);
                }

                DesfechoTx::Confirmar(res_dom)
            },
        )?;

        Ok(resultado)
    }

    /// Cancela atomicamente uma sessão de upload em `BEGIN IMMEDIATE` com CAS exigindo
    /// `estado = 'aberta'` (jamais reverte `'concluida'`; titular/aparelho divergente → `404`).
    pub async fn cancelar_upload_cas(
        &self,
        upload_id: &str,
        pessoa: &str,
        aparelho_id: Option<&str>,
    ) -> Result<(), ErroC5> {
        tx_imediata!(&self.pool_nucleo, "cancelar_upload_cas", async |conn| {
            let linha: Option<LinhaUploadSessao> = sqlx::query_as(
                "SELECT upload_id, pessoa, aparelho_id, destino, area_id, caminho_rel, mime, \
                        tamanho_bytes, offset_bytes, sha256_cliente, politica_conflito, estado, \
                        criado_em, expira_em, ultimo_patch_em \
                   FROM uploads_sessoes \
                  WHERE upload_id = ?1",
            )
            .bind(upload_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("ler upload cancelar", e))?;

            let Some(row) = linha else {
                return Err(ErroC5::nao_encontrado(
                    "upload.nao_encontrado",
                    "Sessão de upload não encontrada.",
                ));
            };
            let mut sessao = row.tentar_converter()?;
            cancelar_sessao_upload(&mut sessao, pessoa, aparelho_id)?;

            let upd = sqlx::query(
                "UPDATE uploads_sessoes SET estado = 'cancelada' \
                  WHERE upload_id = ?1 AND estado = 'aberta'",
            )
            .bind(upload_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("cancelar upload cas", e))?;

            if upd.rows_affected() != 1 {
                return Err(ErroC5::conflito(
                    "upload.estado_invalido",
                    "Apenas sessões de upload abertas podem ser canceladas.",
                ));
            }
            Ok(())
        })
    }

    /// Marca como expiradas todas as sessões de upload abertas que excederam `30 min` sem `PATCH`,
    /// `24 h` absolutos ou sofreram recuo de relógio (fail-closed, `C5-11.5`).
    pub async fn limpar_uploads_expirados(&self, agora_s: i64) -> Result<u64, ErroC5> {
        tx_imediata!(
            &self.pool_nucleo,
            "limpar_uploads_expirados",
            async |conn| Self::expirar_uploads_na_tx(conn, agora_s).await,
        )
    }

    // ---------------------------------------------------------------------
    // 2. Estado efêmero de prévia isolada (`arquivos_estado_previa`, C5-15.2)
    // ---------------------------------------------------------------------

    /// Grava ou substitui estado efêmero de prévia HTML isolada (`<= 1 MiB`) por
    /// `(pessoa, area_id, sha256(pasta_rel))` impondo `C5-04`, `C5-07` e verificação atômica de
    /// área (`arquivada`, `politica_acesso = 'somente_admins'`, `areas_membros`) em `BEGIN IMMEDIATE`.
    #[allow(clippy::too_many_arguments)]
    pub async fn gravar_estado_previa(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa: &str,
        area_id: &str,
        pasta_rel: &str,
        dados: &[u8],
        agora_s: i64,
        ttl_s: i64,
        aditivas: &RegrasCaminhoAditivas,
    ) -> Result<EstadoPreviaPersistido, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, true, true)?;
        let pessoa_ok = validar_identificador_simples(pessoa, "pessoa", 128)?;
        validar_id_area(area_id)?;
        let pasta_norm = normalizar_pasta_previa_isolada(pasta_rel)?;
        if !pasta_norm.is_empty() {
            match classificar_caminho_com_aditivas(&pasta_norm, aditivas)? {
                ClassificacaoCaminho::OcultoGit => {
                    return Err(ErroC5::nao_encontrado(
                        "caminho.oculto_git",
                        "Caminho interno .git não é acessível para estado de prévia (C5-07).",
                    ));
                }
                ClassificacaoCaminho::Trancado => {
                    return Err(ErroC5::proibido(
                        "caminho.trancado",
                        "Caminho trancado (C5-07) não pode gravar estado de prévia.",
                    ));
                }
                ClassificacaoCaminho::ExecucaoAutomatica | ClassificacaoCaminho::Comum => {}
            }
        }
        if dados.len() > PREVIA_ISOLADA_ESTADO_MAX_BYTES {
            return Err(ErroC5::grande_demais(
                "previa.estado_grande_demais",
                "Estado da prévia isolada excede o limite de 1 MiB.",
            ));
        }
        if ttl_s <= 0 || ttl_s > PREVIA_ISOLADA_TTL_MAX_S {
            return Err(ErroC5::invalido(
                "previa.ttl_invalido",
                "TTL do estado da prévia deve estar entre 1 s e 12 h.",
            ));
        }
        let pasta_hash = sha256_hex(pasta_norm.as_bytes());
        let expira_em = agora_s.saturating_add(ttl_s);

        tx_imediata!(&self.pool_nucleo, "gravar_estado_previa", async |conn| {
            let _ = verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, area_id, true).await?;
            sqlx::query(
                "INSERT INTO arquivos_estado_previa \
                     (pessoa, area_id, pasta_hash, dados_blob, atualizado_em, expira_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                     ON CONFLICT(pessoa, area_id, pasta_hash) DO UPDATE SET \
                         dados_blob = excluded.dados_blob, \
                         atualizado_em = excluded.atualizado_em, \
                         expira_em = excluded.expira_em",
            )
            .bind(&pessoa_ok)
            .bind(area_id)
            .bind(&pasta_hash)
            .bind(dados)
            .bind(agora_s)
            .bind(expira_em)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("gravar_estado_previa", e))?;

            Ok(EstadoPreviaPersistido {
                pessoa: pessoa_ok,
                area_id: area_id.to_owned(),
                pasta_hash,
                dados_blob: dados.to_vec(),
                atualizado_em: agora_s,
                expira_em,
            })
        })
    }

    /// Lê estado efêmero de prévia HTML isolada impondo `C5-04`, `C5-07` e checagem de área em
    /// `BEGIN IMMEDIATE`, com `DELETE` condicional por expiração dentro da mesma transação (zero TOCTOU).
    pub async fn ler_estado_previa(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa: &str,
        area_id: &str,
        pasta_rel: &str,
        agora_s: i64,
        aditivas: &RegrasCaminhoAditivas,
    ) -> Result<Option<EstadoPreviaPersistido>, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Leitura, true, true)?;
        let pessoa_ok = validar_identificador_simples(pessoa, "pessoa", 128)?;
        validar_id_area(area_id)?;
        let pasta_norm = normalizar_pasta_previa_isolada(pasta_rel)?;
        if !pasta_norm.is_empty() {
            match classificar_caminho_com_aditivas(&pasta_norm, aditivas)? {
                ClassificacaoCaminho::OcultoGit => {
                    return Err(ErroC5::nao_encontrado(
                        "caminho.oculto_git",
                        "Caminho interno .git não é acessível para estado de prévia (C5-07).",
                    ));
                }
                ClassificacaoCaminho::Trancado => {
                    return Err(ErroC5::proibido(
                        "caminho.trancado",
                        "Caminho trancado (C5-07) não pode ler estado de prévia.",
                    ));
                }
                ClassificacaoCaminho::ExecucaoAutomatica | ClassificacaoCaminho::Comum => {}
            }
        }
        let pasta_hash = sha256_hex(pasta_norm.as_bytes());

        tx_imediata!(&self.pool_nucleo, "ler_estado_previa", async |conn| {
            let _ = verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, area_id, false).await?;
            let linha: Option<LinhaEstadoPrevia> = sqlx::query_as(
                "SELECT pessoa, area_id, pasta_hash, dados_blob, atualizado_em, expira_em \
                   FROM arquivos_estado_previa \
                  WHERE pessoa = ?1 AND area_id = ?2 AND pasta_hash = ?3",
            )
            .bind(&pessoa_ok)
            .bind(area_id)
            .bind(&pasta_hash)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("ler_estado_previa", e))?;

            let Some(row) = linha else {
                return Ok(None);
            };
            if agora_s < row.atualizado_em || agora_s >= row.expira_em {
                sqlx::query(
                    "DELETE FROM arquivos_estado_previa \
                      WHERE pessoa = ?1 AND area_id = ?2 AND pasta_hash = ?3 \
                        AND (expira_em <= ?4 OR atualizado_em > ?4)",
                )
                .bind(&pessoa_ok)
                .bind(area_id)
                .bind(&pasta_hash)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("expirar estado_previa na leitura", e))?;
                return Ok(None);
            }
            Ok(Some(EstadoPreviaPersistido {
                pessoa: row.pessoa,
                area_id: row.area_id,
                pasta_hash: row.pasta_hash,
                dados_blob: row.dados_blob,
                atualizado_em: row.atualizado_em,
                expira_em: row.expira_em,
            }))
        })
    }

    /// Remove estados de prévia isolada expirados (`expira_em <= agora_s`) em
    /// transação `BEGIN IMMEDIATE` (com PRAGMAs), sem expirar entradas recém-gravadas de terceiros.
    pub async fn limpar_estados_previa_expirados(&self, agora_s: i64) -> Result<u64, ErroC5> {
        tx_imediata!(
            &self.pool_nucleo,
            "limpar_estados_previa_expirados",
            async |conn| {
                let res = sqlx::query("DELETE FROM arquivos_estado_previa WHERE expira_em <= ?1")
                    .bind(agora_s)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("limpar_estados_previa_expirados", e))?;
                Ok(res.rows_affected())
            },
        )
    }

    // ---------------------------------------------------------------------
    // 3. Versões automáticas (`versoes_marcas_turno`) e Sync (`versoes_sync_config`)
    // ---------------------------------------------------------------------

    /// Grava marca efêmera de início de turno em `versoes_marcas_turno` (`C5-20.1`).
    pub async fn gravar_marca_turno(
        &self,
        area_id: &str,
        sessao_id: &str,
        turno_id: &str,
        pessoa: &str,
        marcas: &[MarcaArquivoTurno],
        agora_s: i64,
    ) -> Result<MarcaTurnoPersistida, ErroC5> {
        validar_id_area(area_id)?;
        let sessao_ok = validar_identificador_simples(sessao_id, "sessao_id", 128)?;
        let turno_ok = validar_identificador_simples(turno_id, "turno_id", 128)?;
        let pessoa_ok = validar_identificador_simples(pessoa, "pessoa", 128)?;
        for m in marcas {
            let _ = validar_caminho_relativo_c5(&m.caminho)?;
        }
        let json_marcas = serde_json::to_string(marcas).map_err(|_| {
            ErroC5::interno(
                "versoes.serializacao_marca",
                "Falha ao serializar retrato de turno.",
            )
        })?;

        tx_imediata!(&self.pool_nucleo, "gravar_marca_turno", async |conn| {
            sqlx::query(
                "INSERT INTO versoes_marcas_turno \
                 (area_id, sessao_id, turno_id, pessoa, retrato_sujo_json, criado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT(area_id, sessao_id, turno_id) DO UPDATE SET \
                     pessoa = excluded.pessoa, \
                     retrato_sujo_json = excluded.retrato_sujo_json, \
                     criado_em = excluded.criado_em",
            )
            .bind(area_id)
            .bind(&sessao_ok)
            .bind(&turno_ok)
            .bind(&pessoa_ok)
            .bind(&json_marcas)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("gravar_marca_turno", e))?;

            Ok(MarcaTurnoPersistida {
                area_id: area_id.to_owned(),
                sessao_id: sessao_ok,
                turno_id: turno_ok,
                pessoa: pessoa_ok,
                marcas: marcas.to_vec(),
                criado_em: agora_s,
            })
        })
    }

    /// Lê a marca efêmera de início de turno em `versoes_marcas_turno`.
    pub async fn ler_marca_turno(
        &self,
        area_id: &str,
        sessao_id: &str,
        turno_id: &str,
    ) -> Result<Option<MarcaTurnoPersistida>, ErroC5> {
        validar_id_area(area_id)?;
        let linha: Option<LinhaMarcaTurno> = sqlx::query_as(
            "SELECT area_id, sessao_id, turno_id, pessoa, retrato_sujo_json, criado_em \
               FROM versoes_marcas_turno \
              WHERE area_id = ?1 AND sessao_id = ?2 AND turno_id = ?3",
        )
        .bind(area_id)
        .bind(sessao_id)
        .bind(turno_id)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("ler_marca_turno", e))?;

        let Some(row) = linha else {
            return Ok(None);
        };
        let marcas: Vec<MarcaArquivoTurno> =
            serde_json::from_str(&row.retrato_sujo_json).map_err(|_| {
                ErroC5::interno(
                    "versoes.marca_corrompida",
                    "retrato_sujo_json persistido inválido.",
                )
            })?;
        Ok(Some(MarcaTurnoPersistida {
            area_id: row.area_id,
            sessao_id: row.sessao_id,
            turno_id: row.turno_id,
            pessoa: row.pessoa,
            marcas,
            criado_em: row.criado_em,
        }))
    }

    /// Remove uma marca de turno após o commit automático (`C5-20.2`) em transação `BEGIN IMMEDIATE`.
    pub async fn remover_marca_turno(
        &self,
        area_id: &str,
        sessao_id: &str,
        turno_id: &str,
    ) -> Result<bool, ErroC5> {
        validar_id_area(area_id)?;
        tx_imediata!(&self.pool_nucleo, "remover_marca_turno", async |conn| {
            let res = sqlx::query(
                "DELETE FROM versoes_marcas_turno \
                  WHERE area_id = ?1 AND sessao_id = ?2 AND turno_id = ?3",
            )
            .bind(area_id)
            .bind(sessao_id)
            .bind(turno_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("remover_marca_turno", e))?;
            Ok(res.rows_affected() > 0)
        })
    }

    /// Consulta configuração e estado de sincronização GitHub (`orq-envio`) de uma área.
    pub async fn obter_sync_config(
        &self,
        area_id: &str,
    ) -> Result<Option<SyncConfigPersistida>, ErroC5> {
        validar_id_area(area_id)?;
        let linha: Option<LinhaSyncConfig> = sqlx::query_as(
            "SELECT area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
                    cofre_ref, estado, ultimo_commit, ultimo_sync_em, ultimo_erro_motivo, \
                    ultimo_erro_avisado_em, rodada_token, rodada_iniciada_em, etag, atualizado_em \
               FROM versoes_sync_config \
              WHERE area_id = ?1",
        )
        .bind(area_id)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("obter_sync_config", e))?;

        match linha {
            Some(r) => Ok(Some(r.tentar_converter()?)),
            None => Ok(None),
        }
    }

    /// Salva `versoes_sync_config` exigindo Nível 3 administrativo (`C5-24` / §3.2), validação
    /// `validar_config_sync_area` (`https://` + `R12` + sem `@`) e concorrência otimista por
    /// `etag_base`, preservando `estado = 'rodando'`, `rodada_token` e `rodada_iniciada_em` se
    /// houver uma rodada em curso.
    pub async fn salvar_sync_config(
        &self,
        ctx: &ContextoAutorizacaoC5,
        area_id: &str,
        config: &ConfigSyncArea,
        etag_base: Option<&str>,
        agora_s: i64,
    ) -> Result<SyncConfigPersistida, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Nivel3Administrativa, true, true)?;
        validar_id_area(area_id)?;
        let validada = validar_config_sync_area(config)?;
        let novo_etag = format!("\"sync-{}\"", gerar_token_csprng_hex(16)?);
        let estado_novo = if !validada.habilitado {
            EstadoSync::Inativo
        } else if validada.pausado {
            EstadoSync::Pausado
        } else {
            EstadoSync::Ok
        };
        let hab_i64 = i64::from(validada.habilitado);
        let pau_i64 = i64::from(validada.pausado);
        let int_i64 = i64::from(validada.intervalo_min);

        tx_imediata!(&self.pool_nucleo, "salvar_sync_config", async |conn| {
            let _ = verificar_acesso_area_na_tx(conn, ctx, "", area_id, true).await?;
            let atual: Option<LinhaSyncConfig> = sqlx::query_as(
                "SELECT area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
                        cofre_ref, estado, ultimo_commit, ultimo_sync_em, ultimo_erro_motivo, \
                        ultimo_erro_avisado_em, rodada_token, rodada_iniciada_em, etag, atualizado_em \
                   FROM versoes_sync_config \
                  WHERE area_id = ?1",
            )
            .bind(area_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("ler sync_config", e))?;

            if let Some(row_atual) = atual {
                let Some(base) = etag_base.map(str::trim).filter(|s| !s.is_empty()) else {
                    return Err(ErroC5::invalido(
                        "versoes.sync_etag_obrigatorio",
                        "etag_base é obrigatório para atualizar configuração de sync existente.",
                    ));
                };
                if !igualdade_tempo_constante(base.as_bytes(), row_atual.etag.trim().as_bytes()) {
                    return Err(ErroC5::conflito(
                        "versoes.sync_conflito_versao",
                        "Configuração de sync foi alterada concorrentemente.",
                    )
                    .com_detalhes(json!({ "etag_atual": row_atual.etag })));
                }
                // Nunca altera `rodada_token` nem `rodada_iniciada_em`, garantindo que
                // `finalizar_rodada_sync` possa concluir normalmente mesmo após edição da config.
                let upd = sqlx::query(
                    "UPDATE versoes_sync_config \
                        SET habilitado = ?1, pausado = ?2, remoto_url = ?3, ramo = ?4, \
                            intervalo_min = ?5, modo_integracao = ?6, cofre_ref = ?7, \
                            estado = CASE WHEN estado = 'rodando' THEN 'rodando' ELSE ?8 END, \
                            etag = ?9, atualizado_em = ?10 \
                      WHERE area_id = ?11 AND etag = ?12",
                )
                .bind(hab_i64)
                .bind(pau_i64)
                .bind(&validada.remoto_url)
                .bind(&validada.ramo)
                .bind(int_i64)
                .bind(modo_integracao_str(validada.modo_integracao))
                .bind(&validada.cofre_ref)
                .bind(estado_sync_str(estado_novo))
                .bind(&novo_etag)
                .bind(agora_s)
                .bind(area_id)
                .bind(&row_atual.etag)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("atualizar sync_config", e))?;
                if upd.rows_affected() != 1 {
                    return Err(ErroC5::conflito(
                        "versoes.sync_conflito_versao",
                        "Configuração de sync foi alterada concorrentemente.",
                    ));
                }
            } else {
                sqlx::query(
                    "INSERT INTO versoes_sync_config \
                     (area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
                      cofre_ref, estado, rodada_token, rodada_iniciada_em, etag, atualizado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL, ?10, ?11)",
                )
                .bind(area_id)
                .bind(hab_i64)
                .bind(pau_i64)
                .bind(&validada.remoto_url)
                .bind(&validada.ramo)
                .bind(int_i64)
                .bind(modo_integracao_str(validada.modo_integracao))
                .bind(&validada.cofre_ref)
                .bind(estado_sync_str(estado_novo))
                .bind(&novo_etag)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("inserir sync_config", e))?;
            }

            let salvo: LinhaSyncConfig = sqlx::query_as(
                "SELECT area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
                        cofre_ref, estado, ultimo_commit, ultimo_sync_em, ultimo_erro_motivo, \
                        ultimo_erro_avisado_em, rodada_token, rodada_iniciada_em, etag, atualizado_em \
                   FROM versoes_sync_config \
                  WHERE area_id = ?1",
            )
            .bind(area_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("reler sync_config", e))?;

            salvo.tentar_converter()
        })
    }

    /// Inicia rodada `orq-envio` com CAS exclusivo (`estado != 'rodando'` ou rodada órfã acima de
    /// `TIMEOUT_RODADA_SYNC_ORFA_PADRAO_S`), gravando `rodada_token` e `rodada_iniciada_em`
    /// independentes de `etag` e aplicando rate-limit `1/15 s` (`C5-24.1`) em `BEGIN IMMEDIATE`.
    pub async fn iniciar_rodada_sync_cas(
        &self,
        area_id: &str,
        agora_s: i64,
    ) -> Result<SyncConfigPersistida, ErroC5> {
        self.iniciar_rodada_sync_cas_com_timeout(
            area_id,
            agora_s,
            TIMEOUT_RODADA_SYNC_ORFA_PADRAO_S,
        )
        .await
    }

    /// Variante de `iniciar_rodada_sync_cas` com `timeout_orfa_s` explícito para recuperação
    /// automática de rodada presa em `'rodando'` após queda do processo (sem nunca expirar por
    /// skew `> agora_s`).
    pub async fn iniciar_rodada_sync_cas_com_timeout(
        &self,
        area_id: &str,
        agora_s: i64,
        timeout_orfa_s: i64,
    ) -> Result<SyncConfigPersistida, ErroC5> {
        validar_id_area(area_id)?;
        if timeout_orfa_s < 1 {
            return Err(ErroC5::invalido(
                "versoes.sync_timeout_invalido",
                "timeout_orfa_s deve ser um inteiro positivo em segundos.",
            ));
        }
        let novo_etag = format!("\"sync-{}\"", gerar_token_csprng_hex(16)?);
        let novo_rodada_token = format!("syncrun_{}", gerar_token_csprng_hex(16)?);
        let corte_orfa = agora_s.saturating_sub(timeout_orfa_s);

        let atualizado = tx_imediata!(
            &self.pool_nucleo,
            "iniciar_rodada_sync_cas",
            async |conn| {
                let atual: Option<LinhaSyncConfig> = sqlx::query_as(
                    "SELECT area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
                            cofre_ref, estado, ultimo_commit, ultimo_sync_em, ultimo_erro_motivo, \
                            ultimo_erro_avisado_em, rodada_token, rodada_iniciada_em, etag, atualizado_em \
                       FROM versoes_sync_config \
                      WHERE area_id = ?1",
                )
                .bind(area_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler sync iniciar", e))?;

                let Some(row) = atual else {
                    return Err(ErroC5::nao_encontrado(
                        "versoes.sync_nao_configurado",
                        "Sincronização remota não configurada para esta área.",
                    ));
                };
                if row.habilitado == 0 {
                    return Err(ErroC5::conflito(
                        "versoes.sync_inativo",
                        "Sincronização remota está desabilitada nesta área.",
                    ));
                }
                if row.pausado != 0 {
                    return Err(ErroC5::conflito(
                        "versoes.sync_pausado",
                        "Sincronização remota está pausada nesta área.",
                    ));
                }
                let iniciada_ref = row.rodada_iniciada_em.unwrap_or(row.atualizado_em);
                if row.estado == "rodando" && iniciada_ref > corte_orfa {
                    return Err(ErroC5::conflito(
                        "versoes.sync_ja_rodando",
                        "Já existe uma rodada de sincronização em andamento para esta área.",
                    ));
                }
                avaliar_rate_limit_sync(row.ultimo_sync_em, agora_s)?;

                let upd = sqlx::query(
                    "UPDATE versoes_sync_config \
                        SET estado = 'rodando', rodada_token = ?1, rodada_iniciada_em = ?2, \
                            etag = ?3, atualizado_em = ?4 \
                      WHERE area_id = ?5 AND habilitado = 1 AND pausado = 0 \
                        AND (estado != 'rodando' OR COALESCE(rodada_iniciada_em, atualizado_em) <= ?6)",
                )
                .bind(&novo_rodada_token)
                .bind(agora_s)
                .bind(&novo_etag)
                .bind(agora_s)
                .bind(area_id)
                .bind(corte_orfa)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("cas iniciar sync", e))?;

                if upd.rows_affected() != 1 {
                    return Err(ErroC5::conflito(
                        "versoes.sync_ja_rodando",
                        "Não foi possível iniciar a rodada de sincronização concorrentemente.",
                    ));
                }

                let salvo: LinhaSyncConfig = sqlx::query_as(
                    "SELECT area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
                            cofre_ref, estado, ultimo_commit, ultimo_sync_em, ultimo_erro_motivo, \
                            ultimo_erro_avisado_em, rodada_token, rodada_iniciada_em, etag, atualizado_em \
                       FROM versoes_sync_config \
                      WHERE area_id = ?1",
                )
                .bind(area_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("reler sync rodando", e))?;

                let convertido = salvo.tentar_converter()?;
                let _ = enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: area_id.to_owned(),
                        pessoa: String::new(),
                        nome: "versao.sync_estado".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "area": area_id,
                            "estado": "rodando",
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;
                Ok(convertido)
            },
        )?;

        Ok(atualizado)
    }

    /// Renova o heartbeat (`rodada_iniciada_em` e `atualizado_em`) de uma rodada longa de sync
    /// (`> 30 min`, `C5-24`) com CAS estrito por `(area_id, estado = 'rodando', rodada_token)`,
    /// impedindo que outra rodada ou a reconciliação de órfãs tome a execução ainda ativa.
    /// Retorna `409 versoes.sync_conflito_versao` se a rodada não estiver em andamento ou o token
    /// divergir, sem alterar `etag` nem `rodada_token`.
    pub async fn renovar_heartbeat_rodada_sync(
        &self,
        area_id: &str,
        rodada_token: &str,
        agora_s: i64,
    ) -> Result<SyncConfigPersistida, ErroC5> {
        validar_id_area(area_id)?;
        let token_base = rodada_token.trim();
        if token_base.is_empty() {
            return Err(ErroC5::invalido(
                "versoes.sync_rodada_token_obrigatorio",
                "rodada_token é obrigatório para renovar o heartbeat da rodada de sincronização.",
            ));
        }

        tx_imediata!(
            &self.pool_nucleo,
            "renovar_heartbeat_rodada_sync",
            async |conn| {
                let atual: Option<LinhaSyncConfig> = sqlx::query_as(
                    "SELECT area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
                            cofre_ref, estado, ultimo_commit, ultimo_sync_em, ultimo_erro_motivo, \
                            ultimo_erro_avisado_em, rodada_token, rodada_iniciada_em, etag, atualizado_em \
                       FROM versoes_sync_config \
                      WHERE area_id = ?1",
                )
                .bind(area_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler sync heartbeat", e))?;

                let Some(row) = atual else {
                    return Err(ErroC5::nao_encontrado(
                        "versoes.sync_nao_configurado",
                        "Sincronização remota não configurada para esta área.",
                    ));
                };
                let token_atual = row.rodada_token.as_deref().map(str::trim).unwrap_or("");
                if row.estado != "rodando"
                    || token_atual.is_empty()
                    || !igualdade_tempo_constante(token_base.as_bytes(), token_atual.as_bytes())
                {
                    return Err(ErroC5::conflito(
                        "versoes.sync_conflito_versao",
                        "Rodada de sincronização não está em andamento ou o token da rodada divergiu.",
                    )
                    .com_detalhes(json!({
                        "estado_atual": row.estado,
                        "etag_atual": row.etag,
                    })));
                }

                let novo_heartbeat = row
                    .rodada_iniciada_em
                    .map_or(agora_s, |ant| ant.max(agora_s));
                let novo_atualizado = row.atualizado_em.max(agora_s);

                let upd = sqlx::query(
                    "UPDATE versoes_sync_config \
                        SET rodada_iniciada_em = ?1, atualizado_em = ?2 \
                      WHERE area_id = ?3 AND estado = 'rodando' AND rodada_token = ?4",
                )
                .bind(novo_heartbeat)
                .bind(novo_atualizado)
                .bind(area_id)
                .bind(token_atual)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("atualizar heartbeat sync", e))?;

                if upd.rows_affected() != 1 {
                    return Err(ErroC5::conflito(
                        "versoes.sync_conflito_versao",
                        "Rodada de sincronização foi finalizada ou substituída concorrentemente.",
                    ));
                }

                let lido: LinhaSyncConfig = sqlx::query_as(
                    "SELECT area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
                            cofre_ref, estado, ultimo_commit, ultimo_sync_em, ultimo_erro_motivo, \
                            ultimo_erro_avisado_em, rodada_token, rodada_iniciada_em, etag, atualizado_em \
                       FROM versoes_sync_config \
                      WHERE area_id = ?1",
                )
                .bind(area_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("reler sync heartbeat", e))?;

                lido.tentar_converter()
            },
        )
    }

    /// Finaliza uma rodada `orq-envio` com CAS estrito por
    /// `(estado = 'rodando', rodada_token = ?)` (`409` se a rodada não estiver mais em andamento
    /// ou o token divergir), independentemente de edições de config ou pausa que tenham trocado
    /// `etag` durante a execução, limpando `rodada_token`/`rodada_iniciada_em` (e limpando
    /// `ultimo_erro_motivo`/`ultimo_erro_avisado_em` quando `novo_estado == EstadoSync::Ok`) e
    /// aplicando deduplicação de aviso por `(area, motivo)` (`C5-24.2.3`).
    /// Retorna `(estado_atualizado, deve_emitir_aviso_novo)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn finalizar_rodada_sync(
        &self,
        area_id: &str,
        rodada_token: &str,
        novo_estado: EstadoSync,
        ultimo_commit: Option<&str>,
        motivo_erro_sanitizado: Option<&str>,
        agora_s: i64,
    ) -> Result<(SyncConfigPersistida, bool), ErroC5> {
        validar_id_area(area_id)?;
        let token_base = rodada_token.trim();
        if token_base.is_empty() {
            return Err(ErroC5::invalido(
                "versoes.sync_rodada_token_obrigatorio",
                "rodada_token é obrigatório para finalizar uma rodada de sincronização.",
            ));
        }
        if novo_estado == EstadoSync::Rodando {
            return Err(ErroC5::invalido(
                "versoes.sync_estado_final_invalido",
                "Não é permitido finalizar uma rodada mantendo o estado 'rodando'.",
            ));
        }
        let novo_etag = format!("\"sync-{}\"", gerar_token_csprng_hex(16)?);
        let motivo_limpo = if novo_estado == EstadoSync::Ok {
            None
        } else {
            motivo_erro_sanitizado
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        let commit_limpo = ultimo_commit
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let (salvo, emitir_aviso) = tx_imediata!(
            &self.pool_nucleo,
            "finalizar_rodada_sync",
            async |conn| {
                let atual: Option<LinhaSyncConfig> = sqlx::query_as(
                    "SELECT area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
                            cofre_ref, estado, ultimo_commit, ultimo_sync_em, ultimo_erro_motivo, \
                            ultimo_erro_avisado_em, rodada_token, rodada_iniciada_em, etag, atualizado_em \
                       FROM versoes_sync_config \
                      WHERE area_id = ?1",
                )
                .bind(area_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler sync finalizar", e))?;

                let Some(row) = atual else {
                    return Err(ErroC5::nao_encontrado(
                        "versoes.sync_nao_configurado",
                        "Sincronização remota não configurada para esta área.",
                    ));
                };
                let token_atual = row.rodada_token.as_deref().map(str::trim).unwrap_or("");
                if row.estado != "rodando"
                    || token_atual.is_empty()
                    || !igualdade_tempo_constante(token_base.as_bytes(), token_atual.as_bytes())
                {
                    return Err(ErroC5::conflito(
                        "versoes.sync_conflito_versao",
                        "Rodada de sincronização não está em andamento ou o token da rodada divergiu.",
                    )
                    .com_detalhes(json!({
                        "estado_atual": row.estado,
                        "etag_atual": row.etag,
                    })));
                }

                // Se durante a rodada a área foi desabilitada ou pausada, concluir com `Ok`
                // transita para o estado administrativo correspondente sem travar a rodada.
                let estado_efetivo = if novo_estado == EstadoSync::Ok {
                    if row.habilitado == 0 {
                        EstadoSync::Inativo
                    } else if row.pausado != 0 {
                        EstadoSync::Pausado
                    } else {
                        EstadoSync::Ok
                    }
                } else {
                    novo_estado
                };

                let emitir_aviso = match motivo_limpo.as_deref() {
                    Some(m) => {
                        deve_emitir_aviso_sync_deduplicado(row.ultimo_erro_motivo.as_deref(), m)
                    }
                    None => false,
                };
                let novo_avisado_em = if emitir_aviso {
                    Some(agora_s)
                } else if motivo_limpo.is_none() {
                    None
                } else {
                    row.ultimo_erro_avisado_em
                };
                let commit_final = commit_limpo.or(row.ultimo_commit);

                let upd = sqlx::query(
                    "UPDATE versoes_sync_config \
                        SET estado = ?1, ultimo_commit = ?2, ultimo_sync_em = ?3, \
                            ultimo_erro_motivo = ?4, ultimo_erro_avisado_em = ?5, \
                            rodada_token = NULL, rodada_iniciada_em = NULL, \
                            etag = ?6, atualizado_em = ?7 \
                      WHERE area_id = ?8 AND estado = 'rodando' AND rodada_token = ?9",
                )
                .bind(estado_sync_str(estado_efetivo))
                .bind(&commit_final)
                .bind(agora_s)
                .bind(&motivo_limpo)
                .bind(novo_avisado_em)
                .bind(&novo_etag)
                .bind(agora_s)
                .bind(area_id)
                .bind(token_atual)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("atualizar sync finalizar", e))?;

                if upd.rows_affected() != 1 {
                    return Err(ErroC5::conflito(
                        "versoes.sync_conflito_versao",
                        "Rodada de sincronização foi finalizada ou substituída concorrentemente.",
                    ));
                }

                let lido: LinhaSyncConfig = sqlx::query_as(
                    "SELECT area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
                            cofre_ref, estado, ultimo_commit, ultimo_sync_em, ultimo_erro_motivo, \
                            ultimo_erro_avisado_em, rodada_token, rodada_iniciada_em, etag, atualizado_em \
                       FROM versoes_sync_config \
                      WHERE area_id = ?1",
                )
                .bind(area_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("reler sync finalizado", e))?;

                let convertido = lido.tentar_converter()?;
                if emitir_aviso
                    || matches!(
                        convertido.estado,
                        EstadoSync::Ok | EstadoSync::Pausado | EstadoSync::Inativo
                    )
                {
                    let _ = enfileirar_evento_outbox_na_tx(
                        conn,
                        &NovoEventoConsumoC5 {
                            sessao_id: String::new(),
                            no_id: String::new(),
                            area_id: area_id.to_owned(),
                            pessoa: String::new(),
                            nome: "versao.sync_estado".to_owned(),
                            hora: String::new(),
                            envelope: json!({
                                "area": area_id,
                                "estado": estado_sync_str(convertido.estado),
                                "ultimo_commit": convertido.ultimo_commit,
                                "motivo_erro": convertido.ultimo_erro_motivo,
                            }),
                            criado_em: agora_s,
                        },
                    )
                    .await?;
                }
                Ok((convertido, emitir_aviso))
            },
        )?;

        Ok((salvo, emitir_aviso))
    }

    /// Reconcilia rodadas de sincronização presas em `'rodando'` cujo
    /// `COALESCE(rodada_iniciada_em, atualizado_em) <= agora_s - timeout_orfa_s` (ex.: queda do
    /// processo durante `orq-envio`), marcando `pausado_erro` (ou `inativo`/`pausado` conforme
    /// flags), gravando motivo sanitizado e limpando `rodada_token` e `rodada_iniciada_em`.
    /// Nunca expira rodadas de terceiros com carimbo `> agora_s`.
    /// Retorna `(config_atualizada, emitir_aviso)` por área reconciliada, deduplicando avisos
    /// repetidos dentro da janela de `6 h` (`JANELA_DEDUP_AVISO_SYNC_S`, `C5-24`).
    pub async fn reconciliar_rodadas_sync_orfas(
        &self,
        agora_s: i64,
        timeout_orfa_s: i64,
    ) -> Result<Vec<(SyncConfigPersistida, bool)>, ErroC5> {
        if timeout_orfa_s < 1 {
            return Err(ErroC5::invalido(
                "versoes.sync_timeout_invalido",
                "timeout_orfa_s deve ser um inteiro positivo em segundos.",
            ));
        }
        let corte = agora_s.saturating_sub(timeout_orfa_s);
        let motivo_orfa = "rodada_orfa_expirada";

        tx_imediata!(
            &self.pool_nucleo,
            "reconciliar_rodadas_sync_orfas",
            async |conn| {
                let candidatas: Vec<LinhaSyncConfig> = sqlx::query_as(
                    "SELECT area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
                            cofre_ref, estado, ultimo_commit, ultimo_sync_em, ultimo_erro_motivo, \
                            ultimo_erro_avisado_em, rodada_token, rodada_iniciada_em, etag, atualizado_em \
                       FROM versoes_sync_config \
                      WHERE estado = 'rodando' \
                        AND COALESCE(rodada_iniciada_em, atualizado_em) <= ?1 \
                      ORDER BY area_id ASC",
                )
                .bind(corte)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("selecionar sync orfas", e))?;

                let mut recuperadas = Vec::with_capacity(candidatas.len());
                for row in candidatas {
                    let novo_etag = format!("\"sync-{}\"", gerar_token_csprng_hex(16)?);
                    let estado_final = if row.habilitado == 0 {
                        EstadoSync::Inativo
                    } else if row.pausado != 0 {
                        EstadoSync::Pausado
                    } else {
                        EstadoSync::PausadoErro
                    };
                    let motivo_mudou = deve_emitir_aviso_sync_deduplicado(
                        row.ultimo_erro_motivo.as_deref(),
                        motivo_orfa,
                    );
                    let fora_janela_dedup = row
                        .ultimo_erro_avisado_em
                        .is_none_or(|ant| agora_s.saturating_sub(ant) >= JANELA_DEDUP_AVISO_SYNC_S);
                    let emitir_aviso = motivo_mudou || fora_janela_dedup;
                    let novo_avisado_em = if emitir_aviso {
                        Some(agora_s)
                    } else {
                        row.ultimo_erro_avisado_em
                    };
                    let upd = sqlx::query(
                        "UPDATE versoes_sync_config \
                            SET estado = ?1, ultimo_erro_motivo = ?2, ultimo_erro_avisado_em = ?3, \
                                rodada_token = NULL, rodada_iniciada_em = NULL, \
                                etag = ?4, atualizado_em = ?5 \
                          WHERE area_id = ?6 AND estado = 'rodando' \
                            AND COALESCE(rodada_iniciada_em, atualizado_em) <= ?7",
                    )
                    .bind(estado_sync_str(estado_final))
                    .bind(motivo_orfa)
                    .bind(novo_avisado_em)
                    .bind(&novo_etag)
                    .bind(agora_s)
                    .bind(&row.area_id)
                    .bind(corte)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("atualizar sync orfa", e))?;

                    if upd.rows_affected() != 1 {
                        continue;
                    }

                    let lido: LinhaSyncConfig = sqlx::query_as(
                        "SELECT area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
                                cofre_ref, estado, ultimo_commit, ultimo_sync_em, ultimo_erro_motivo, \
                                ultimo_erro_avisado_em, rodada_token, rodada_iniciada_em, etag, atualizado_em \
                           FROM versoes_sync_config \
                          WHERE area_id = ?1",
                    )
                    .bind(&row.area_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("reler sync orfa", e))?;

                    let convertido = lido.tentar_converter()?;
                    if emitir_aviso
                        || matches!(convertido.estado, EstadoSync::Pausado | EstadoSync::Inativo)
                    {
                        let _ = enfileirar_evento_outbox_na_tx(
                            conn,
                            &NovoEventoConsumoC5 {
                                sessao_id: String::new(),
                                no_id: String::new(),
                                area_id: convertido.area_id.clone(),
                                pessoa: String::new(),
                                nome: "versao.sync_estado".to_owned(),
                                hora: String::new(),
                                envelope: json!({
                                    "area": convertido.area_id,
                                    "estado": estado_sync_str(convertido.estado),
                                    "ultimo_commit": convertido.ultimo_commit,
                                    "motivo_erro": convertido.ultimo_erro_motivo,
                                }),
                                criado_em: agora_s,
                            },
                        )
                        .await?;
                    }
                    recuperadas.push((convertido, emitir_aviso));
                }
                Ok(recuperadas)
            },
        )
    }

    /// Pausa ou retoma a sincronização periódica `orq-envio` (`POST /sincronizacao/pausar`,
    /// `C5-46:L899`): exige Nível 3 administrativo (`administrador`, aparelho `admin`, `CM-27`,
    /// `S-22` e área não arquivada), preservando `estado = 'rodando'`, `rodada_token` e
    /// `rodada_iniciada_em` se uma rodada estiver em curso.
    pub async fn alternar_pausa_sync(
        &self,
        ctx: &ContextoAutorizacaoC5,
        area_id: &str,
        pausado: bool,
        agora_s: i64,
    ) -> Result<SyncConfigPersistida, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Nivel3Administrativa, true, true)?;
        validar_id_area(area_id)?;
        let novo_etag = format!("\"sync-{}\"", gerar_token_csprng_hex(16)?);

        tx_imediata!(&self.pool_nucleo, "alternar_pausa_sync", async |conn| {
            let _ = verificar_acesso_area_na_tx(conn, ctx, "", area_id, true).await?;
            let atual: Option<LinhaSyncConfig> = sqlx::query_as(
                "SELECT area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
                        cofre_ref, estado, ultimo_commit, ultimo_sync_em, ultimo_erro_motivo, \
                        ultimo_erro_avisado_em, rodada_token, rodada_iniciada_em, etag, atualizado_em \
                   FROM versoes_sync_config \
                  WHERE area_id = ?1",
            )
            .bind(area_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("ler sync pausar", e))?;

            let Some(row) = atual else {
                return Err(ErroC5::nao_encontrado(
                    "versoes.sync_nao_configurado",
                    "Sincronização remota não configurada para esta área.",
                ));
            };
            let estado_novo = if row.habilitado == 0 {
                EstadoSync::Inativo
            } else if pausado {
                EstadoSync::Pausado
            } else {
                EstadoSync::Ok
            };

            // Nunca altera `rodada_token` nem `rodada_iniciada_em`.
            sqlx::query(
                "UPDATE versoes_sync_config \
                    SET pausado = ?1, \
                        estado = CASE WHEN estado = 'rodando' THEN 'rodando' ELSE ?2 END, \
                        etag = ?3, atualizado_em = ?4 \
                  WHERE area_id = ?5",
            )
            .bind(i64::from(pausado))
            .bind(estado_sync_str(estado_novo))
            .bind(&novo_etag)
            .bind(agora_s)
            .bind(area_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("atualizar pausa sync", e))?;

            let lido: LinhaSyncConfig = sqlx::query_as(
                "SELECT area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
                        cofre_ref, estado, ultimo_commit, ultimo_sync_em, ultimo_erro_motivo, \
                        ultimo_erro_avisado_em, rodada_token, rodada_iniciada_em, etag, atualizado_em \
                   FROM versoes_sync_config \
                  WHERE area_id = ?1",
            )
            .bind(area_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("reler sync pausar", e))?;

            lido.tentar_converter()
        })
    }

    // ---------------------------------------------------------------------
    // 4. Terminal PTY persistente (`terminal_sessoes`, C5-25..29)
    // ---------------------------------------------------------------------

    /// Abre atomicamente uma sessão PTY em `BEGIN IMMEDIATE` enforcando os tetos
    /// `8`/pessoa, `16`/área e `32`/nó (`429 terminal.limite_sessoes`) e gravando auditoria
    /// estritamente sem teclas ou saída bruta em `eventos.db`.
    pub async fn abrir_sessao_terminal(
        &self,
        ctx: &ContextoAcessoTerminal,
        politica: &PoliticaTerminalNo,
        pedido: &PedidoAbrirTerminalRepo,
        agora_s: i64,
        aditivas: &RegrasCaminhoAditivas,
    ) -> Result<SessaoTerminalPersistida, ErroC5> {
        let mut ctx_eff = ctx.clone();
        ctx_eff.terminal_habilitado = ctx.terminal_habilitado && politica.terminal_habilitado;
        ctx_eff.dono_sessao = None;
        if let Err(e) =
            validar_acesso_terminal(&ctx_eff, &pedido.area_id, AcaoTerminal::AbrirSessao)
        {
            self.auditar_negacao_terminal_403(
                "abrir",
                &ctx.pessoa_atual,
                &pedido.area_id,
                "",
                &e,
                agora_s,
            )
            .await;
            return Err(e);
        }
        let (cols_ok, rows_ok) = validar_dimensoes_terminal(pedido.cols, pedido.rows)?;
        let pasta_rel = match validar_cwd_terminal(
            pedido.pasta_rel_bruta.as_deref(),
            &pedido.raiz_area,
            &politica.pastas_permitidas,
            aditivas,
        ) {
            Ok(p) => p,
            Err(e) => {
                self.auditar_negacao_terminal_403(
                    "abrir",
                    &ctx.pessoa_atual,
                    &pedido.area_id,
                    pedido.pasta_rel_bruta.as_deref().unwrap_or(""),
                    &e,
                    agora_s,
                )
                .await;
                return Err(e);
            }
        };
        let no_ok = validar_identificador_simples(&pedido.no_id, "no_id", 128)?;
        let pessoa_ok = validar_identificador_simples(&ctx.pessoa_atual, "pessoa_atual", 128)?;

        let sessao_res = tx_imediata!(&self.pool_nucleo, "abrir_sessao_terminal", async |conn| {
            // Revalida acesso real à área (arquivada, politica_acesso e areas_membros) sob
            // o lock `BEGIN IMMEDIATE` para fechar TOCTOU (`TC5-14`).
            let _ = verificar_acesso_area_na_tx(conn, &ctx.auth, &pessoa_ok, &pedido.area_id, true)
                .await?;

            let qtd_pessoa_i64: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM terminal_sessoes WHERE pessoa = ?1 AND estado = 'ativa'",
            )
            .bind(&pessoa_ok)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("contar terminal pessoa", e))?;
            let qtd_pessoa = i64_para_usize(qtd_pessoa_i64, "qtd_pessoa")?;
            if qtd_pessoa >= politica.max_por_pessoa {
                return Err(ErroC5::muitas_requisicoes(
                    "terminal.limite_sessoes",
                    format!(
                        "Teto de {} sessões de terminal por pessoa atingido.",
                        politica.max_por_pessoa
                    ),
                )
                .com_detalhes(json!({ "escopo": "pessoa", "limite": politica.max_por_pessoa })));
            }

            let qtd_area_i64: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM terminal_sessoes WHERE area_id = ?1 AND estado = 'ativa'",
            )
            .bind(&pedido.area_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("contar terminal area", e))?;
            let qtd_area = i64_para_usize(qtd_area_i64, "qtd_area")?;
            if qtd_area >= politica.max_por_area {
                return Err(ErroC5::muitas_requisicoes(
                    "terminal.limite_sessoes",
                    format!(
                        "Teto de {} sessões de terminal por área atingido.",
                        politica.max_por_area
                    ),
                )
                .com_detalhes(json!({ "escopo": "area", "limite": politica.max_por_area })));
            }

            let qtd_no_i64: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM terminal_sessoes WHERE no_id = ?1 AND estado = 'ativa'",
            )
            .bind(&no_ok)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("contar terminal no", e))?;
            let qtd_no = i64_para_usize(qtd_no_i64, "qtd_no")?;
            if qtd_no >= politica.max_por_no {
                return Err(ErroC5::muitas_requisicoes(
                    "terminal.limite_sessoes",
                    format!(
                        "Teto de {} sessões de terminal neste nó atingido.",
                        politica.max_por_no
                    ),
                )
                .com_detalhes(json!({ "escopo": "no", "limite": politica.max_por_no })));
            }

            let sessao_term_id = format!(
                "trm_{}",
                gerar_token_csprng_hex(BYTES_ENTROPIA_SESSAO_TERM)?
            );

            sqlx::query(
                "INSERT INTO terminal_sessoes \
                     (sessao_term_id, pessoa, area_id, no_id, pasta_rel, cols, rows, estado, \
                      criado_em, ultima_atividade_em, clientes_conectados, sem_cliente_desde) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'ativa', ?8, ?8, 0, ?8)",
            )
            .bind(&sessao_term_id)
            .bind(&pessoa_ok)
            .bind(&pedido.area_id)
            .bind(&no_ok)
            .bind(&pasta_rel)
            .bind(i64::from(cols_ok))
            .bind(i64::from(rows_ok))
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("inserir terminal_sessoes", e))?;

            let criada = SessaoTerminalPersistida {
                sessao_term_id,
                pessoa: pessoa_ok,
                area_id: pedido.area_id.clone(),
                no_id: no_ok,
                pasta_rel,
                cols: cols_ok,
                rows: rows_ok,
                estado: EstadoTerminalPersistido::Ativa,
                criado_em: agora_s,
                ultima_atividade_em: agora_s,
                encerrado_em: None,
                codigo_saida: None,
                motivo_encerramento: None,
                clientes_conectados: 0,
                sem_cliente_desde: Some(agora_s),
            };

            let _ = enfileirar_evento_outbox_na_tx(
                conn,
                &NovoEventoConsumoC5 {
                    sessao_id: String::new(),
                    no_id: criada.no_id.clone(),
                    area_id: criada.area_id.clone(),
                    pessoa: criada.pessoa.clone(),
                    nome: "terminal.estado".to_owned(),
                    hora: String::new(),
                    envelope: json!({
                        "area": criada.area_id,
                        "sessao_term": criada.sessao_term_id,
                        "estado": "ativa",
                        "motivo": Value::Null,
                    }),
                    criado_em: agora_s,
                },
            )
            .await?;

            Ok(criada)
        });

        let sessao = match sessao_res {
            Ok(s) => s,
            Err(e) => {
                self.auditar_negacao_terminal_403(
                    "abrir",
                    &ctx.pessoa_atual,
                    &pedido.area_id,
                    pedido.pasta_rel_bruta.as_deref().unwrap_or(""),
                    &e,
                    agora_s,
                )
                .await;
                return Err(e);
            }
        };

        self.registrar_auditoria_terminal(&sessao, "abrir", "ativa", agora_s)
            .await?;
        Ok(sessao)
    }

    /// Conecta um cliente SSE/WS à sessão PTY ativa (estritamente pelo dono, `C5-27.4`),
    /// incrementando `clientes_conectados`, limpando `sem_cliente_desde` e atualizando
    /// `ultima_atividade_em`.
    pub async fn conectar_cliente_terminal(
        &self,
        ctx: &ContextoAcessoTerminal,
        area_id: &str,
        sessao_term_id: &str,
        agora_s: i64,
    ) -> Result<SessaoTerminalPersistida, ErroC5> {
        let mut ctx_base = ctx.clone();
        ctx_base.dono_sessao = None;
        if let Err(e) = validar_acesso_terminal(&ctx_base, area_id, AcaoTerminal::ConectarFluxo) {
            self.auditar_negacao_terminal_403(
                "conectar_cliente",
                &ctx.pessoa_atual,
                area_id,
                sessao_term_id,
                &e,
                agora_s,
            )
            .await;
            return Err(e);
        }

        let res = tx_imediata!(
            &self.pool_nucleo,
            "conectar_cliente_terminal",
            async |conn| {
                let linha: Option<LinhaTerminalSessao> = sqlx::query_as(
                    "SELECT sessao_term_id, pessoa, area_id, no_id, pasta_rel, cols, rows, estado, \
                            criado_em, ultima_atividade_em, encerrado_em, codigo_saida, \
                            motivo_encerramento, clientes_conectados, sem_cliente_desde \
                       FROM terminal_sessoes \
                      WHERE sessao_term_id = ?1",
                )
                .bind(sessao_term_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler terminal conectar", e))?;

                let Some(row) = linha else {
                    return Err(ErroC5::nao_encontrado(
                        "terminal.sessao_nao_encontrada",
                        "Sessão de terminal não encontrada.",
                    ));
                };
                let sessao = row.tentar_converter()?;

                let mut ctx_dono = ctx.clone();
                ctx_dono.dono_sessao = Some(sessao.pessoa.clone());
                validar_acesso_terminal(&ctx_dono, area_id, AcaoTerminal::ConectarFluxo)?;

                if sessao.area_id != area_id {
                    return Err(ErroC5::nao_encontrado(
                        "terminal.sessao_nao_encontrada",
                        "Sessão de terminal não pertence a esta área.",
                    ));
                }
                if sessao.estado != EstadoTerminalPersistido::Ativa {
                    return Err(ErroC5::conflito(
                        "terminal.sessao_ja_encerrada",
                        "Sessão de terminal já foi encerrada.",
                    ));
                }

                let novos_clientes = sessao.clientes_conectados.saturating_add(1);
                let nova_ativ = sessao.ultima_atividade_em.max(agora_s);
                let upd = sqlx::query(
                    "UPDATE terminal_sessoes \
                        SET clientes_conectados = ?1, sem_cliente_desde = NULL, \
                            ultima_atividade_em = ?2 \
                      WHERE sessao_term_id = ?3 AND estado = 'ativa'",
                )
                .bind(i64::from(novos_clientes))
                .bind(nova_ativ)
                .bind(sessao_term_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("atualizar conectar cliente terminal", e))?;

                if upd.rows_affected() != 1 {
                    return Err(ErroC5::conflito(
                        "terminal.sessao_ja_encerrada",
                        "Sessão de terminal já foi encerrada.",
                    ));
                }

                Ok(SessaoTerminalPersistida {
                    clientes_conectados: novos_clientes,
                    sem_cliente_desde: None,
                    ultima_atividade_em: nova_ativ,
                    ..sessao
                })
            },
        );
        if let Err(ref e) = res {
            self.auditar_negacao_terminal_403(
                "conectar_cliente",
                &ctx.pessoa_atual,
                area_id,
                sessao_term_id,
                e,
                agora_s,
            )
            .await;
        }
        res
    }

    /// Desconecta um cliente SSE/WS da sessão PTY ativa (estritamente pelo dono, `C5-27.4`),
    /// decrementando `clientes_conectados` e registrando `sem_cliente_desde = agora_s` ao chegar em `0`.
    pub async fn desconectar_cliente_terminal(
        &self,
        ctx: &ContextoAcessoTerminal,
        area_id: &str,
        sessao_term_id: &str,
        agora_s: i64,
    ) -> Result<SessaoTerminalPersistida, ErroC5> {
        let mut ctx_base = ctx.clone();
        ctx_base.dono_sessao = None;
        if let Err(e) = validar_acesso_terminal(&ctx_base, area_id, AcaoTerminal::ConectarFluxo) {
            self.auditar_negacao_terminal_403(
                "desconectar_cliente",
                &ctx.pessoa_atual,
                area_id,
                sessao_term_id,
                &e,
                agora_s,
            )
            .await;
            return Err(e);
        }

        let res = tx_imediata!(
            &self.pool_nucleo,
            "desconectar_cliente_terminal",
            async |conn| {
                let linha: Option<LinhaTerminalSessao> = sqlx::query_as(
                    "SELECT sessao_term_id, pessoa, area_id, no_id, pasta_rel, cols, rows, estado, \
                            criado_em, ultima_atividade_em, encerrado_em, codigo_saida, \
                            motivo_encerramento, clientes_conectados, sem_cliente_desde \
                       FROM terminal_sessoes \
                      WHERE sessao_term_id = ?1",
                )
                .bind(sessao_term_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler terminal desconectar", e))?;

                let Some(row) = linha else {
                    return Err(ErroC5::nao_encontrado(
                        "terminal.sessao_nao_encontrada",
                        "Sessão de terminal não encontrada.",
                    ));
                };
                let sessao = row.tentar_converter()?;

                let mut ctx_dono = ctx.clone();
                ctx_dono.dono_sessao = Some(sessao.pessoa.clone());
                validar_acesso_terminal(&ctx_dono, area_id, AcaoTerminal::ConectarFluxo)?;

                if sessao.area_id != area_id {
                    return Err(ErroC5::nao_encontrado(
                        "terminal.sessao_nao_encontrada",
                        "Sessão de terminal não pertence a esta área.",
                    ));
                }
                if sessao.estado != EstadoTerminalPersistido::Ativa {
                    return Err(ErroC5::conflito(
                        "terminal.sessao_ja_encerrada",
                        "Sessão de terminal já foi encerrada.",
                    ));
                }

                let novos_clientes = sessao.clientes_conectados.saturating_sub(1);
                let novo_sem_cliente = if novos_clientes == 0 {
                    Some(sessao.sem_cliente_desde.unwrap_or(agora_s))
                } else {
                    None
                };
                let upd = sqlx::query(
                    "UPDATE terminal_sessoes \
                        SET clientes_conectados = ?1, sem_cliente_desde = ?2 \
                      WHERE sessao_term_id = ?3 AND estado = 'ativa'",
                )
                .bind(i64::from(novos_clientes))
                .bind(novo_sem_cliente)
                .bind(sessao_term_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("atualizar desconectar cliente terminal", e))?;

                if upd.rows_affected() != 1 {
                    return Err(ErroC5::conflito(
                        "terminal.sessao_ja_encerrada",
                        "Sessão de terminal já foi encerrada.",
                    ));
                }

                Ok(SessaoTerminalPersistida {
                    clientes_conectados: novos_clientes,
                    sem_cliente_desde: novo_sem_cliente,
                    ..sessao
                })
            },
        );
        if let Err(ref e) = res {
            self.auditar_negacao_terminal_403(
                "desconectar_cliente",
                &ctx.pessoa_atual,
                area_id,
                sessao_term_id,
                e,
                agora_s,
            )
            .await;
        }
        res
    }

    /// Registra atividade de entrada/saída na sessão PTY ativa (estritamente pelo dono, sem
    /// jamais persistir teclas ou saída bruta), atualizando `ultima_atividade_em`.
    pub async fn registrar_atividade_terminal(
        &self,
        ctx: &ContextoAcessoTerminal,
        area_id: &str,
        sessao_term_id: &str,
        agora_s: i64,
    ) -> Result<SessaoTerminalPersistida, ErroC5> {
        let mut ctx_base = ctx.clone();
        ctx_base.dono_sessao = None;
        if let Err(e) = validar_acesso_terminal(&ctx_base, area_id, AcaoTerminal::ConectarFluxo) {
            self.auditar_negacao_terminal_403(
                "registrar_atividade",
                &ctx.pessoa_atual,
                area_id,
                sessao_term_id,
                &e,
                agora_s,
            )
            .await;
            return Err(e);
        }

        let res = tx_imediata!(
            &self.pool_nucleo,
            "registrar_atividade_terminal",
            async |conn| {
                let linha: Option<LinhaTerminalSessao> = sqlx::query_as(
                    "SELECT sessao_term_id, pessoa, area_id, no_id, pasta_rel, cols, rows, estado, \
                            criado_em, ultima_atividade_em, encerrado_em, codigo_saida, \
                            motivo_encerramento, clientes_conectados, sem_cliente_desde \
                       FROM terminal_sessoes \
                      WHERE sessao_term_id = ?1",
                )
                .bind(sessao_term_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler terminal atividade", e))?;

                let Some(row) = linha else {
                    return Err(ErroC5::nao_encontrado(
                        "terminal.sessao_nao_encontrada",
                        "Sessão de terminal não encontrada.",
                    ));
                };
                let sessao = row.tentar_converter()?;

                let mut ctx_dono = ctx.clone();
                ctx_dono.dono_sessao = Some(sessao.pessoa.clone());
                validar_acesso_terminal(&ctx_dono, area_id, AcaoTerminal::ConectarFluxo)?;

                if sessao.area_id != area_id {
                    return Err(ErroC5::nao_encontrado(
                        "terminal.sessao_nao_encontrada",
                        "Sessão de terminal não pertence a esta área.",
                    ));
                }
                if sessao.estado != EstadoTerminalPersistido::Ativa {
                    return Err(ErroC5::conflito(
                        "terminal.sessao_ja_encerrada",
                        "Sessão de terminal já foi encerrada.",
                    ));
                }

                let nova_ativ = sessao.ultima_atividade_em.max(agora_s);
                let upd = sqlx::query(
                    "UPDATE terminal_sessoes \
                        SET ultima_atividade_em = ?1 \
                      WHERE sessao_term_id = ?2 AND estado = 'ativa'",
                )
                .bind(nova_ativ)
                .bind(sessao_term_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("atualizar atividade terminal", e))?;

                if upd.rows_affected() != 1 {
                    return Err(ErroC5::conflito(
                        "terminal.sessao_ja_encerrada",
                        "Sessão de terminal já foi encerrada.",
                    ));
                }

                Ok(SessaoTerminalPersistida {
                    ultima_atividade_em: nova_ativ,
                    ..sessao
                })
            },
        );
        if let Err(ref e) = res {
            self.auditar_negacao_terminal_403(
                "registrar_atividade",
                &ctx.pessoa_atual,
                area_id,
                sessao_term_id,
                e,
                agora_s,
            )
            .await;
        }
        res
    }

    async fn auditar_negacao_terminal_403(
        &self,
        acao: &str,
        pessoa: &str,
        area_id: &str,
        alvo: &str,
        erro: &ErroC5,
        agora_s: i64,
    ) {
        if erro.status == 403 {
            let _ = self
                .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                    categoria: "terminal".to_owned(),
                    acao: acao.to_owned(),
                    pessoa: pessoa.trim().to_owned(),
                    area_id: area_id.trim().to_owned(),
                    alvo: alvo.trim().to_owned(),
                    motivo: erro.codigo.clone(),
                    resultado: "bloqueado_403".to_owned(),
                    detalhes: json!({ "regra": "C5-29.4" }),
                    criado_em: agora_s,
                })
                .await;
        }
    }

    async fn registrar_auditoria_terminal(
        &self,
        sessao: &SessaoTerminalPersistida,
        acao: &str,
        estado_str: &str,
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        let aud = sessao.como_auditoria();
        let detalhes = json!({
            "sessao_term_id": aud.sessao_term_id,
            "no_id": aud.no_id,
            "pasta_rel": aud.pasta_rel,
            "criado_em": aud.criado_em,
            "encerrado_em": aud.encerrado_em,
            "duracao_ms": aud.duracao_ms,
            "codigo_saida": aud.codigo_saida,
        });
        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "terminal".to_owned(),
                acao: acao.to_owned(),
                pessoa: aud.pessoa,
                area_id: aud.area_id,
                alvo: aud.sessao_term_id,
                motivo: aud.motivo.unwrap_or_default(),
                resultado: estado_str.to_owned(),
                detalhes,
                criado_em: agora_s,
            })
            .await?;
        Ok(())
    }

    /// Lista sessões PTY ativas pertencentes exclusivamente à própria pessoa na área (`C5-26.1`),
    /// auditando recusas `403` em `auditoria_c5` (`C5-29.4`).
    pub async fn listar_sessoes_terminal_ativas(
        &self,
        ctx: &ContextoAcessoTerminal,
        area_id: &str,
        agora_s: i64,
    ) -> Result<Vec<SessaoTerminalPersistida>, ErroC5> {
        let mut ctx_eff = ctx.clone();
        ctx_eff.dono_sessao = None;
        if let Err(e) = validar_acesso_terminal(&ctx_eff, area_id, AcaoTerminal::ListarSessoes) {
            self.auditar_negacao_terminal_403(
                "listar",
                &ctx.pessoa_atual,
                area_id,
                "",
                &e,
                agora_s,
            )
            .await;
            return Err(e);
        }

        let linhas: Vec<LinhaTerminalSessao> = sqlx::query_as(
            "SELECT sessao_term_id, pessoa, area_id, no_id, pasta_rel, cols, rows, estado, \
                    criado_em, ultima_atividade_em, encerrado_em, codigo_saida, \
                    motivo_encerramento, clientes_conectados, sem_cliente_desde \
               FROM terminal_sessoes \
              WHERE pessoa = ?1 AND area_id = ?2 AND estado = 'ativa' \
              ORDER BY criado_em ASC, sessao_term_id ASC",
        )
        .bind(&ctx.pessoa_atual)
        .bind(area_id)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("listar_sessoes_terminal_ativas", e))?;

        linhas
            .into_iter()
            .map(LinhaTerminalSessao::tentar_converter)
            .collect()
    }

    /// Consulta sessão PTY exigindo estritamente titularidade do dono (`403` inclusive para
    /// `administrador` alheio, `C5-29.3`), auditando toda recusa `403` em `auditoria_c5` (`C5-29.4`).
    pub async fn consultar_sessao_terminal(
        &self,
        ctx: &ContextoAcessoTerminal,
        area_id: &str,
        sessao_term_id: &str,
        agora_s: i64,
    ) -> Result<SessaoTerminalPersistida, ErroC5> {
        // Primeiro valida a ordem fechada de C5-04 / C5-29 antes de qualquer lookup.
        let mut ctx_base = ctx.clone();
        ctx_base.dono_sessao = None;
        if let Err(e) = validar_acesso_terminal(&ctx_base, area_id, AcaoTerminal::ConectarFluxo) {
            self.auditar_negacao_terminal_403(
                "consultar",
                &ctx.pessoa_atual,
                area_id,
                sessao_term_id,
                &e,
                agora_s,
            )
            .await;
            return Err(e);
        }

        let linha: Option<LinhaTerminalSessao> = sqlx::query_as(
            "SELECT sessao_term_id, pessoa, area_id, no_id, pasta_rel, cols, rows, estado, \
                    criado_em, ultima_atividade_em, encerrado_em, codigo_saida, \
                    motivo_encerramento, clientes_conectados, sem_cliente_desde \
               FROM terminal_sessoes \
              WHERE sessao_term_id = ?1",
        )
        .bind(sessao_term_id)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("consultar_sessao_terminal", e))?;

        let Some(row) = linha else {
            return Err(ErroC5::nao_encontrado(
                "terminal.sessao_nao_encontrada",
                "Sessão de terminal não encontrada.",
            ));
        };
        let sessao = row.tentar_converter()?;

        let mut ctx_dono = ctx.clone();
        ctx_dono.dono_sessao = Some(sessao.pessoa.clone());
        if let Err(e) = validar_acesso_terminal(&ctx_dono, area_id, AcaoTerminal::ConectarFluxo) {
            self.auditar_negacao_terminal_403(
                "consultar",
                &ctx.pessoa_atual,
                area_id,
                sessao_term_id,
                &e,
                agora_s,
            )
            .await;
            return Err(e);
        }

        if sessao.area_id != area_id {
            return Err(ErroC5::nao_encontrado(
                "terminal.sessao_nao_encontrada",
                "Sessão de terminal não pertence a esta área.",
            ));
        }
        Ok(sessao)
    }

    /// Redimensiona sessão PTY ativa (`cols 20..=500`, `rows 5..=200`) estritamente pelo dono
    /// (`403` inclusive admin alheio), auditando toda recusa `403` em `auditoria_c5` (`C5-29.4`).
    pub async fn redimensionar_sessao_terminal(
        &self,
        ctx: &ContextoAcessoTerminal,
        area_id: &str,
        sessao_term_id: &str,
        cols: u16,
        rows: u16,
        agora_s: i64,
    ) -> Result<SessaoTerminalPersistida, ErroC5> {
        let mut ctx_base = ctx.clone();
        ctx_base.dono_sessao = None;
        if let Err(e) = validar_acesso_terminal(&ctx_base, area_id, AcaoTerminal::Redimensionar) {
            self.auditar_negacao_terminal_403(
                "redimensionar",
                &ctx.pessoa_atual,
                area_id,
                sessao_term_id,
                &e,
                agora_s,
            )
            .await;
            return Err(e);
        }
        let (cols_ok, rows_ok) = validar_dimensoes_terminal(cols, rows)?;

        let res = tx_imediata!(
            &self.pool_nucleo,
            "redimensionar_sessao_terminal",
            async |conn| {
                let linha: Option<LinhaTerminalSessao> = sqlx::query_as(
                    "SELECT sessao_term_id, pessoa, area_id, no_id, pasta_rel, cols, rows, estado, \
                            criado_em, ultima_atividade_em, encerrado_em, codigo_saida, \
                            motivo_encerramento, clientes_conectados, sem_cliente_desde \
                       FROM terminal_sessoes \
                      WHERE sessao_term_id = ?1",
                )
                .bind(sessao_term_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler terminal redimensionar", e))?;

                let Some(row) = linha else {
                    return Err(ErroC5::nao_encontrado(
                        "terminal.sessao_nao_encontrada",
                        "Sessão de terminal não encontrada.",
                    ));
                };
                let sessao = row.tentar_converter()?;

                let mut ctx_dono = ctx.clone();
                ctx_dono.dono_sessao = Some(sessao.pessoa.clone());
                validar_acesso_terminal(&ctx_dono, area_id, AcaoTerminal::Redimensionar)?;

                if sessao.area_id != area_id {
                    return Err(ErroC5::nao_encontrado(
                        "terminal.sessao_nao_encontrada",
                        "Sessão de terminal não pertence a esta área.",
                    ));
                }
                if sessao.estado != EstadoTerminalPersistido::Ativa {
                    return Err(ErroC5::conflito(
                        "terminal.sessao_ja_encerrada",
                        "Sessão de terminal já foi encerrada.",
                    ));
                }

                let nova_ativ = sessao.ultima_atividade_em.max(agora_s);
                let upd = sqlx::query(
                    "UPDATE terminal_sessoes \
                        SET cols = ?1, rows = ?2, ultima_atividade_em = ?3 \
                      WHERE sessao_term_id = ?4 AND estado = 'ativa'",
                )
                .bind(i64::from(cols_ok))
                .bind(i64::from(rows_ok))
                .bind(nova_ativ)
                .bind(sessao_term_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("atualizar redimensionar terminal", e))?;

                if upd.rows_affected() != 1 {
                    return Err(ErroC5::conflito(
                        "terminal.sessao_ja_encerrada",
                        "Sessão de terminal já foi encerrada.",
                    ));
                }

                Ok(SessaoTerminalPersistida {
                    cols: cols_ok,
                    rows: rows_ok,
                    ultima_atividade_em: nova_ativ,
                    ..sessao
                })
            },
        );
        if let Err(ref e) = res {
            self.auditar_negacao_terminal_403(
                "redimensionar",
                &ctx.pessoa_atual,
                area_id,
                sessao_term_id,
                e,
                agora_s,
            )
            .await;
        }
        res
    }

    /// Encerra sessão PTY em `BEGIN IMMEDIATE` com CAS (`estado = 'ativa' -> 'encerrada'`),
    /// estritamente pelo próprio titular (`403` inclusive para `administrador` alheio),
    /// enfileirando `terminal.estado` em `eventos_outbox` na mesma transação e auditando recusas `403`.
    pub async fn encerrar_sessao_terminal(
        &self,
        ctx: &ContextoAcessoTerminal,
        area_id: &str,
        sessao_term_id: &str,
        codigo_saida: Option<i32>,
        motivo: MotivoEncerramentoTerminal,
        agora_s: i64,
    ) -> Result<RegistroAuditoriaTerminal, ErroC5> {
        let mut ctx_base = ctx.clone();
        ctx_base.dono_sessao = None;
        if let Err(e) = validar_acesso_terminal(&ctx_base, area_id, AcaoTerminal::FecharSessao) {
            self.auditar_negacao_terminal_403(
                "encerrar",
                &ctx.pessoa_atual,
                area_id,
                sessao_term_id,
                &e,
                agora_s,
            )
            .await;
            return Err(e);
        }

        let encerrada_res = tx_imediata!(
            &self.pool_nucleo,
            "encerrar_sessao_terminal",
            async |conn| {
                let linha: Option<LinhaTerminalSessao> = sqlx::query_as(
                    "SELECT sessao_term_id, pessoa, area_id, no_id, pasta_rel, cols, rows, estado, \
                            criado_em, ultima_atividade_em, encerrado_em, codigo_saida, \
                            motivo_encerramento, clientes_conectados, sem_cliente_desde \
                       FROM terminal_sessoes \
                      WHERE sessao_term_id = ?1",
                )
                .bind(sessao_term_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler terminal encerrar", e))?;

                let Some(row) = linha else {
                    return Err(ErroC5::nao_encontrado(
                        "terminal.sessao_nao_encontrada",
                        "Sessão de terminal não encontrada.",
                    ));
                };
                let sessao = row.tentar_converter()?;

                let mut ctx_dono = ctx.clone();
                ctx_dono.dono_sessao = Some(sessao.pessoa.clone());
                validar_acesso_terminal(&ctx_dono, area_id, AcaoTerminal::FecharSessao)?;

                if sessao.area_id != area_id {
                    return Err(ErroC5::nao_encontrado(
                        "terminal.sessao_nao_encontrada",
                        "Sessão de terminal não pertence a esta área.",
                    ));
                }

                let motivo_str = motivo.as_str();
                let nova_ativ = sessao.ultima_atividade_em.max(agora_s);
                let cod_i64 = codigo_saida.map(i64::from);

                let upd = sqlx::query(
                    "UPDATE terminal_sessoes \
                        SET estado = 'encerrada', encerrado_em = ?1, codigo_saida = ?2, \
                            motivo_encerramento = ?3, ultima_atividade_em = ?4, \
                            clientes_conectados = 0 \
                      WHERE sessao_term_id = ?5 AND estado = 'ativa'",
                )
                .bind(agora_s)
                .bind(cod_i64)
                .bind(motivo_str)
                .bind(nova_ativ)
                .bind(sessao_term_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("cas encerrar terminal", e))?;

                if upd.rows_affected() != 1 {
                    return Err(ErroC5::conflito(
                        "terminal.sessao_ja_encerrada",
                        "Sessão de terminal já foi encerrada.",
                    ));
                }

                let encerrada = SessaoTerminalPersistida {
                    estado: EstadoTerminalPersistido::Encerrada,
                    ultima_atividade_em: nova_ativ,
                    encerrado_em: Some(agora_s),
                    codigo_saida,
                    motivo_encerramento: Some(motivo_str.to_owned()),
                    ..sessao
                };

                let _ = enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: encerrada.no_id.clone(),
                        area_id: encerrada.area_id.clone(),
                        pessoa: encerrada.pessoa.clone(),
                        nome: "terminal.estado".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "area": encerrada.area_id,
                            "sessao_term": encerrada.sessao_term_id,
                            "estado": "encerrada",
                            "motivo": encerrada.motivo_encerramento,
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;

                Ok(encerrada)
            },
        );

        let encerrada = match encerrada_res {
            Ok(s) => s,
            Err(e) => {
                self.auditar_negacao_terminal_403(
                    "encerrar",
                    &ctx.pessoa_atual,
                    area_id,
                    sessao_term_id,
                    &e,
                    agora_s,
                )
                .await;
                return Err(e);
            }
        };

        self.registrar_auditoria_terminal(&encerrada, "encerrar", "encerrada", agora_s)
            .await?;
        Ok(encerrada.como_auditoria())
    }

    /// Revoga em lote todas as sessões PTY ativas de uma pessoa (`C5-26.2`, `C5-29.4`),
    /// enfileirando `terminal.estado` em `eventos_outbox` na mesma transação.
    pub async fn revogar_sessoes_terminal_pessoa(
        &self,
        pessoa: &str,
        agora_s: i64,
    ) -> Result<Vec<RegistroAuditoriaTerminal>, ErroC5> {
        let pessoa_ok = validar_identificador_simples(pessoa, "pessoa", 128)?;
        let motivo_str = MotivoEncerramentoTerminal::Revogacao.as_str();

        let encerradas = tx_imediata!(
            &self.pool_nucleo,
            "revogar_sessoes_terminal_pessoa",
            '__tx_c5,
            async |conn| {
                let ativas: Vec<LinhaTerminalSessao> = sqlx::query_as(
                    "SELECT sessao_term_id, pessoa, area_id, no_id, pasta_rel, cols, rows, estado, \
                            criado_em, ultima_atividade_em, encerrado_em, codigo_saida, \
                            motivo_encerramento, clientes_conectados, sem_cliente_desde \
                       FROM terminal_sessoes \
                      WHERE pessoa = ?1 AND estado = 'ativa'",
                )
                .bind(&pessoa_ok)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("selecionar terminal revogar pessoa", e))?;

                if ativas.is_empty() {
                    break '__tx_c5 Ok(Vec::new());
                }

                sqlx::query(
                    "UPDATE terminal_sessoes \
                        SET estado = 'encerrada', encerrado_em = ?1, motivo_encerramento = ?2, \
                            clientes_conectados = 0 \
                      WHERE pessoa = ?3 AND estado = 'ativa'",
                )
                .bind(agora_s)
                .bind(motivo_str)
                .bind(&pessoa_ok)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("revogar terminal pessoa", e))?;

                let mut saida = Vec::with_capacity(ativas.len());
                for r in ativas {
                    let mut s = r.tentar_converter()?;
                    s.estado = EstadoTerminalPersistido::Encerrada;
                    s.encerrado_em = Some(agora_s);
                    s.motivo_encerramento = Some(motivo_str.to_owned());
                    let _ = enfileirar_evento_outbox_na_tx(
                        conn,
                        &NovoEventoConsumoC5 {
                            sessao_id: String::new(),
                            no_id: s.no_id.clone(),
                            area_id: s.area_id.clone(),
                            pessoa: s.pessoa.clone(),
                            nome: "terminal.estado".to_owned(),
                            hora: String::new(),
                            envelope: json!({
                                "area": s.area_id,
                                "sessao_term": s.sessao_term_id,
                                "estado": "encerrada",
                                "motivo": s.motivo_encerramento,
                            }),
                            criado_em: agora_s,
                        },
                    )
                    .await?;
                    saida.push(s);
                }
                Ok(saida)
            },
        )?;

        let mut auditorias = Vec::with_capacity(encerradas.len());
        for s in &encerradas {
            self.registrar_auditoria_terminal(s, "revogar_pessoa", "encerrada", agora_s)
                .await?;
            auditorias.push(s.como_auditoria());
        }
        Ok(auditorias)
    }

    /// Revoga em lote todas as sessões PTY ativas de uma área (`C5-26.2`, arquivamento/remoção),
    /// enfileirando `terminal.estado` em `eventos_outbox` na mesma transação.
    pub async fn revogar_sessoes_terminal_area(
        &self,
        area_id: &str,
        agora_s: i64,
    ) -> Result<Vec<RegistroAuditoriaTerminal>, ErroC5> {
        validar_id_area(area_id)?;
        let motivo_str = MotivoEncerramentoTerminal::AreaArquivada.as_str();

        let encerradas = tx_imediata!(
            &self.pool_nucleo,
            "revogar_sessoes_terminal_area",
            '__tx_c5,
            async |conn| {
                let ativas: Vec<LinhaTerminalSessao> = sqlx::query_as(
                    "SELECT sessao_term_id, pessoa, area_id, no_id, pasta_rel, cols, rows, estado, \
                            criado_em, ultima_atividade_em, encerrado_em, codigo_saida, \
                            motivo_encerramento, clientes_conectados, sem_cliente_desde \
                       FROM terminal_sessoes \
                      WHERE area_id = ?1 AND estado = 'ativa'",
                )
                .bind(area_id)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("selecionar terminal revogar area", e))?;

                if ativas.is_empty() {
                    break '__tx_c5 Ok(Vec::new());
                }

                sqlx::query(
                    "UPDATE terminal_sessoes \
                        SET estado = 'encerrada', encerrado_em = ?1, motivo_encerramento = ?2, \
                            clientes_conectados = 0 \
                      WHERE area_id = ?3 AND estado = 'ativa'",
                )
                .bind(agora_s)
                .bind(motivo_str)
                .bind(area_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("revogar terminal area", e))?;

                let mut saida = Vec::with_capacity(ativas.len());
                for r in ativas {
                    let mut s = r.tentar_converter()?;
                    s.estado = EstadoTerminalPersistido::Encerrada;
                    s.encerrado_em = Some(agora_s);
                    s.motivo_encerramento = Some(motivo_str.to_owned());
                    let _ = enfileirar_evento_outbox_na_tx(
                        conn,
                        &NovoEventoConsumoC5 {
                            sessao_id: String::new(),
                            no_id: s.no_id.clone(),
                            area_id: s.area_id.clone(),
                            pessoa: s.pessoa.clone(),
                            nome: "terminal.estado".to_owned(),
                            hora: String::new(),
                            envelope: json!({
                                "area": s.area_id,
                                "sessao_term": s.sessao_term_id,
                                "estado": "encerrada",
                                "motivo": s.motivo_encerramento,
                            }),
                            criado_em: agora_s,
                        },
                    )
                    .await?;
                    saida.push(s);
                }
                Ok(saida)
            },
        )?;

        let mut auditorias = Vec::with_capacity(encerradas.len());
        for s in &encerradas {
            self.registrar_auditoria_terminal(s, "revogar_area", "encerrada", agora_s)
                .await?;
            auditorias.push(s.como_auditoria());
        }
        Ok(auditorias)
    }

    /// Colhe sessões PTY expiradas por vida absoluta (`12 h`, independente de cliente) ou por
    /// ociosidade (`30 min` **sem cliente conectado**, `clientes_conectados = 0` e
    /// `sem_cliente_desde <= agora_s - ociosidade_s`, `C5-27.4`), sem nunca encerrar sessões
    /// recém-abertas de terceiros por diferença de relógio, enfileirando `terminal.estado` em
    /// `eventos_outbox` na mesma transação.
    pub async fn colher_sessoes_terminal_expiradas(
        &self,
        politica: &PoliticaTerminalNo,
        agora_s: i64,
    ) -> Result<Vec<RegistroAuditoriaTerminal>, ErroC5> {
        let corte_vida = agora_s.saturating_sub(politica.vida_maxima_s.max(1));
        let corte_ocioso = agora_s.saturating_sub(politica.ociosidade_s.max(1));

        let encerradas = tx_imediata!(
            &self.pool_nucleo,
            "colher_sessoes_terminal_expiradas",
            async |conn| {
                let candidatas: Vec<LinhaTerminalSessao> = sqlx::query_as(
                    "SELECT sessao_term_id, pessoa, area_id, no_id, pasta_rel, cols, rows, estado, \
                            criado_em, ultima_atividade_em, encerrado_em, codigo_saida, \
                            motivo_encerramento, clientes_conectados, sem_cliente_desde \
                       FROM terminal_sessoes \
                      WHERE estado = 'ativa' \
                        AND (criado_em <= ?1 \
                             OR (clientes_conectados = 0 \
                                 AND sem_cliente_desde IS NOT NULL \
                                 AND sem_cliente_desde <= ?2))",
                )
                .bind(corte_vida)
                .bind(corte_ocioso)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("selecionar terminal expiradas", e))?;

                let mut saida = Vec::with_capacity(candidatas.len());
                for r in candidatas {
                    let mut s = r.tentar_converter()?;
                    let motivo = if s.criado_em <= corte_vida {
                        MotivoEncerramentoTerminal::LimiteVidaAbsoluta
                    } else {
                        MotivoEncerramentoTerminal::Ociosidade
                    };
                    let motivo_str = motivo.as_str();
                    sqlx::query(
                        "UPDATE terminal_sessoes \
                            SET estado = 'encerrada', encerrado_em = ?1, motivo_encerramento = ?2, \
                                clientes_conectados = 0 \
                          WHERE sessao_term_id = ?3 AND estado = 'ativa'",
                    )
                    .bind(agora_s)
                    .bind(motivo_str)
                    .bind(&s.sessao_term_id)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("atualizar terminal expirada", e))?;

                    s.estado = EstadoTerminalPersistido::Encerrada;
                    s.encerrado_em = Some(agora_s);
                    s.motivo_encerramento = Some(motivo_str.to_owned());
                    s.clientes_conectados = 0;
                    let _ = enfileirar_evento_outbox_na_tx(
                        conn,
                        &NovoEventoConsumoC5 {
                            sessao_id: String::new(),
                            no_id: s.no_id.clone(),
                            area_id: s.area_id.clone(),
                            pessoa: s.pessoa.clone(),
                            nome: "terminal.estado".to_owned(),
                            hora: String::new(),
                            envelope: json!({
                                "area": s.area_id,
                                "sessao_term": s.sessao_term_id,
                                "estado": "encerrada",
                                "motivo": s.motivo_encerramento,
                            }),
                            criado_em: agora_s,
                        },
                    )
                    .await?;
                    saida.push(s);
                }
                Ok(saida)
            },
        )?;

        let mut auditorias = Vec::with_capacity(encerradas.len());
        for s in &encerradas {
            self.registrar_auditoria_terminal(s, "expirar", "encerrada", agora_s)
                .await?;
            auditorias.push(s.como_auditoria());
        }
        Ok(auditorias)
    }

    /// Reconcilia sessões PTY ativas no boot/reinício do serviço (`C5-27.4`): como conexões
    /// SSE/WS são efêmeras em memória, zera `clientes_conectados = 0` e define
    /// `sem_cliente_desde = COALESCE(sem_cliente_desde, agora_s)` em toda sessão ativa que
    /// ficou com `clientes_conectados > 0` ou `sem_cliente_desde IS NULL`, preservando
    /// `sem_cliente_desde` anterior de sessões já ociosas e evitando clientes fantasmas que
    /// travariam o teto de 8 sessões por 12 h.
    /// Retorna a quantidade de sessões reconciliadas.
    pub async fn reconciliar_clientes_terminal_no_boot(&self, agora_s: i64) -> Result<u64, ErroC5> {
        tx_imediata!(
            &self.pool_nucleo,
            "reconciliar_clientes_terminal_no_boot",
            async |conn| {
                let upd = sqlx::query(
                    "UPDATE terminal_sessoes \
                        SET clientes_conectados = 0, \
                            sem_cliente_desde = COALESCE(sem_cliente_desde, ?1) \
                      WHERE estado = 'ativa' \
                        AND (clientes_conectados > 0 OR sem_cliente_desde IS NULL)",
                )
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("reconciliar_clientes_terminal_no_boot", e))?;
                Ok(upd.rows_affected())
            },
        )
    }

    // ---------------------------------------------------------------------
    // 5. Instruções fixas (`C5-30`) e Habilidades / Quarentena (`C5-31..34`)
    // ---------------------------------------------------------------------

    /// Consulta o estado persistido em `instrucoes_geradas_estado` (`C5-30.3`).
    pub async fn obter_estado_instrucoes(
        &self,
        escopo: EscopoInstrucoes,
        alvo_id: &str,
    ) -> Result<Option<EstadoInstrucoesPersistido>, ErroC5> {
        let linha: Option<LinhaInstrucoesEstado> = sqlx::query_as(
            "SELECT escopo, alvo_id, hash_sha256, versao_gerador, gerado_em \
               FROM instrucoes_geradas_estado \
              WHERE escopo = ?1 AND alvo_id = ?2",
        )
        .bind(escopo.as_str())
        .bind(alvo_id)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("obter_estado_instrucoes", e))?;

        match linha {
            Some(r) => Ok(Some(EstadoInstrucoesPersistido {
                escopo: EscopoInstrucoes::parsear(&r.escopo)?,
                alvo_id: r.alvo_id,
                hash_sha256: r.hash_sha256,
                versao_gerador: i64_para_u32(r.versao_gerador, "versao_gerador")?,
                gerado_em: r.gerado_em,
            })),
            None => Ok(None),
        }
    }

    /// Gera determinísticamente as instruções fixas (`C5-30`, `REC-04`) e só grava em
    /// `instrucoes_geradas_estado` quando o `sha256` efetivamente mudar. Retorna `(geradas, mudou)`.
    pub async fn sincronizar_instrucoes_fixas(
        &self,
        escopo: EscopoInstrucoes,
        alvo_id: &str,
        entrada: &EntradaInstrucoesFixas,
        agora_s: i64,
    ) -> Result<(InstrucoesGeradas, bool), ErroC5> {
        let alvo_ok = validar_identificador_simples(alvo_id, "alvo_id", 128)?;
        let geradas = gerar_instrucoes_fixas(entrada)?;
        let sha_novo = geradas.sha256.clone();
        let ver_i64 = i64::from(geradas.versao_gerador);

        let mudou = tx_imediata!(
            &self.pool_nucleo,
            "sincronizar_instrucoes_fixas",
            '__tx_c5,
            async |conn| {
                let hash_atual: Option<String> = sqlx::query_scalar(
                    "SELECT hash_sha256 FROM instrucoes_geradas_estado \
                      WHERE escopo = ?1 AND alvo_id = ?2",
                )
                .bind(escopo.as_str())
                .bind(&alvo_ok)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler instrucoes_geradas_estado", e))?;

                if !precisa_regravar_instrucoes(hash_atual.as_deref(), &geradas) {
                    break '__tx_c5 Ok(false);
                }

                sqlx::query(
                    "INSERT INTO instrucoes_geradas_estado \
                     (escopo, alvo_id, hash_sha256, versao_gerador, gerado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5) \
                     ON CONFLICT(escopo, alvo_id) DO UPDATE SET \
                         hash_sha256 = excluded.hash_sha256, \
                         versao_gerador = excluded.versao_gerador, \
                         gerado_em = excluded.gerado_em",
                )
                .bind(escopo.as_str())
                .bind(&alvo_ok)
                .bind(&sha_novo)
                .bind(ver_i64)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("gravar instrucoes_geradas_estado", e))?;

                Ok(true)
            },
        )?;

        Ok((geradas, mudou))
    }

    /// Semeia idempotentemente as 6 habilidades de fábrica (`SLUGS_FABRICA`) em `habilidades_instaladas`.
    pub async fn semear_habilidades_fabrica(&self, agora_s: i64) -> Result<usize, ErroC5> {
        tx_imediata!(
            &self.pool_nucleo,
            "semear_habilidades_fabrica",
            async |conn| {
                let mut inseridas: usize = 0;
                for slug in SLUGS_FABRICA {
                    let id = format!("hab_fab_{slug}");
                    let manifesto_sha = sha256_hex(format!("fabrica:{slug}:1.0.0").as_bytes());
                    let res = sqlx::query(
                        "INSERT INTO habilidades_instaladas \
                         (id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, versao, \
                          terceiro, ligada, manifesto_sha256, arquivos_sha256_json, instalada_por, \
                          instalada_em, atualizada_em) \
                         VALUES (?1, ?2, 'fabrica', NULL, NULL, NULL, 'fabrica', 'fabrica', '1.0.0', \
                                 0, 1, ?3, '{}', 'sistema', ?4, ?4) \
                         ON CONFLICT DO NOTHING",
                    )
                    .bind(&id)
                    .bind(slug)
                    .bind(&manifesto_sha)
                    .bind(agora_s)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("semear habilidade fabrica", e))?;
                    if res.rows_affected() > 0 {
                        inseridas = inseridas.saturating_add(1);
                    }
                }
                Ok(inseridas)
            },
        )
    }

    /// Inspeciona estaticamente um pacote único e registra quarentena em `habilidades_quarentena`
    /// (`C5-34.1`, `C5-34.1-bis`, `modo = 'unica'`).
    pub async fn registrar_quarentena_habilidade(
        &self,
        pedido: &PedidoInspecaoHabilidade,
        entradas: &[EntradaArquivoPacote],
        caminho_temp: &str,
        agora_s: i64,
    ) -> Result<QuarentenaHabilidade, ErroC5> {
        let caminho_temp_ok = validar_identificador_simples(caminho_temp, "caminho_temp", 512)?;
        let quarentena = inspecionar_pacote_habilidade(pedido, entradas, agora_s)?;
        let envelope = EnvelopeRelatorioQuarentena {
            relatorio: quarentena.relatorio.clone(),
            arquivos_sha256: quarentena.arquivos_sha256.clone(),
        };
        let relatorio_json = serde_json::to_string(&envelope).map_err(|_| {
            ErroC5::interno(
                "habilidade.serializacao_quarentena",
                "Falha ao serializar relatório de inspeção em quarentena.",
            )
        })?;

        let q_clone = quarentena.clone();
        tx_imediata!(
            &self.pool_nucleo,
            "registrar_quarentena_habilidade",
            async |conn| {
                sqlx::query(
                    "INSERT INTO habilidades_quarentena \
                     (inspecao_id, pessoa, modo, origem, origem_ref, itens_selecionados_json, \
                      escopo_alvo, area_id, pasta_rel, resumo_sha256, tem_scripts, relatorio_json, \
                      caminho_temp, criado_em, expira_em) \
                     VALUES (?1, ?2, 'unica', ?3, ?4, '[]', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                )
                .bind(&q_clone.inspecao_id)
                .bind(&q_clone.pessoa)
                .bind(origem_instalacao_str(q_clone.origem))
                .bind(&q_clone.origem_ref)
                .bind(escopo_alvo_habilidade_str(q_clone.escopo_alvo))
                .bind(&q_clone.area_id)
                .bind(&q_clone.pasta_rel)
                .bind(&q_clone.resumo_sha256)
                .bind(i64::from(q_clone.tem_scripts))
                .bind(&relatorio_json)
                .bind(&caminho_temp_ok)
                .bind(q_clone.criado_em)
                .bind(q_clone.expira_em)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("inserir habilidades_quarentena", e))?;
                Ok(())
            },
        )?;

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "habilidade".to_owned(),
                acao: "inspecionar".to_owned(),
                pessoa: quarentena.pessoa.clone(),
                area_id: quarentena.area_id.clone().unwrap_or_default(),
                alvo: quarentena.slug.clone(),
                motivo: quarentena.inspecao_id.clone(),
                resultado: "quarentena_aberta".to_owned(),
                detalhes: json!({
                    "modo": "unica",
                    "origem": origem_instalacao_str(quarentena.origem),
                    "licenca_spdx": quarentena.licenca_spdx,
                    "tem_scripts": quarentena.tem_scripts,
                    "resumo_sha256": quarentena.resumo_sha256,
                }),
                criado_em: agora_s,
            })
            .await?;

        Ok(quarentena)
    }

    /// Inspeciona seletivamente um pacote multi-item e registra sessão `modo = 'pacote'` em
    /// `habilidades_quarentena` (`C5-33.3`, `C5-34.1-bis`).
    pub async fn registrar_quarentena_pacote_habilidades(
        &self,
        pedido: &PedidoInspecaoPacoteHabilidades,
        entradas: &[EntradaArquivoPacote],
        caminho_temp: &str,
        agora_s: i64,
    ) -> Result<QuarentenaPacoteHabilidades, ErroC5> {
        let caminho_temp_ok = validar_identificador_simples(caminho_temp, "caminho_temp", 512)?;
        let quarentena = inspecionar_pacote_seletivo_habilidades(pedido, entradas, agora_s)?;
        let itens_sel_json =
            serde_json::to_string(&quarentena.itens_selecionados).map_err(|_| {
                ErroC5::interno(
                    "habilidade.serializacao_quarentena",
                    "Falha ao serializar itens_selecionados da quarentena.",
                )
            })?;
        let envelope = EnvelopeRelatorioPacoteQuarentena {
            total_arquivos_pacote: quarentena.total_arquivos_pacote,
            total_bytes_pacote: quarentena.total_bytes_pacote,
            itens: quarentena.itens.clone(),
        };
        let relatorio_json = serde_json::to_string(&envelope).map_err(|_| {
            ErroC5::interno(
                "habilidade.serializacao_quarentena",
                "Falha ao serializar relatório de inspeção de pacote em quarentena.",
            )
        })?;

        let q_clone = quarentena.clone();
        tx_imediata!(
            &self.pool_nucleo,
            "registrar_quarentena_pacote_habilidades",
            async |conn| {
                sqlx::query(
                    "INSERT INTO habilidades_quarentena \
                     (inspecao_id, pessoa, modo, origem, origem_ref, itens_selecionados_json, \
                      escopo_alvo, area_id, pasta_rel, resumo_sha256, tem_scripts, relatorio_json, \
                      caminho_temp, criado_em, expira_em) \
                     VALUES (?1, ?2, 'pacote', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                )
                .bind(&q_clone.inspecao_id)
                .bind(&q_clone.pessoa)
                .bind(origem_instalacao_str(q_clone.origem))
                .bind(&q_clone.origem_ref)
                .bind(&itens_sel_json)
                .bind(escopo_alvo_habilidade_str(q_clone.escopo_alvo))
                .bind(&q_clone.area_id)
                .bind(&q_clone.pasta_rel)
                .bind(&q_clone.resumo_sha256)
                .bind(i64::from(q_clone.tem_scripts))
                .bind(&relatorio_json)
                .bind(&caminho_temp_ok)
                .bind(q_clone.criado_em)
                .bind(q_clone.expira_em)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("inserir habilidades_quarentena pacote", e))?;
                Ok(())
            },
        )?;

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "habilidade".to_owned(),
                acao: "inspecionar_pacote".to_owned(),
                pessoa: quarentena.pessoa.clone(),
                area_id: quarentena.area_id.clone().unwrap_or_default(),
                alvo: quarentena.origem_ref.clone(),
                motivo: quarentena.inspecao_id.clone(),
                resultado: "quarentena_pacote_aberta".to_owned(),
                detalhes: json!({
                    "modo": "pacote",
                    "origem": origem_instalacao_str(quarentena.origem),
                    "itens_qtd": quarentena.itens_selecionados.len(),
                    "tem_scripts": quarentena.tem_scripts,
                    "resumo_sha256": quarentena.resumo_sha256,
                }),
                criado_em: agora_s,
            })
            .await?;

        Ok(quarentena)
    }

    /// Consome atomicamente uma sessão de quarentena única (CAS `consumido_em IS NULL`) em
    /// `BEGIN IMMEDIATE` e instala/atualiza o registro em `habilidades_instaladas` (`C5-34.2`).
    pub async fn instalar_habilidade_da_quarentena(
        &self,
        pedido: &PedidoInstalacaoHabilidade,
        contexto: &ContextoInstalacaoHabilidade,
    ) -> Result<(HabilidadeInstaladaPersistida, PlanoInstalacaoHabilidade), ErroC5> {
        let (instalada, plano) = tx_imediata!(
            &self.pool_nucleo,
            "instalar_habilidade_da_quarentena",
            async |conn| {
                let linha_q: Option<LinhaHabilidadeQuarentena> = sqlx::query_as(
                    "SELECT inspecao_id, pessoa, modo, origem, origem_ref, \
                            itens_selecionados_json, escopo_alvo, area_id, pasta_rel, \
                            resumo_sha256, tem_scripts, relatorio_json, criado_em, expira_em, \
                            consumido_em \
                       FROM habilidades_quarentena \
                      WHERE inspecao_id = ?1",
                )
                .bind(&pedido.inspecao_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler quarentena", e))?;

                let Some(row_q) = linha_q else {
                    return Err(ErroC5::nao_encontrado(
                        "habilidade.inspecao_nao_encontrada",
                        "Sessão de quarentena não encontrada.",
                    ));
                };
                let quarentena = row_q.tentar_converter()?;

                // Fail-closed sob recuo de relógio ou expiração acima do TTL de 30 min.
                if contexto.agora_s < quarentena.criado_em
                    || contexto.agora_s.saturating_sub(quarentena.criado_em)
                        >= TTL_QUARENTENA_SEGUNDOS
                {
                    return Err(ErroC5::conflito(
                        "habilidade.inspecao_expirada",
                        "Sessão de quarentena expirou ou sofreu recuo de relógio (fail-closed).",
                    ));
                }

                let plano = avaliar_instalacao_habilidade(&quarentena, pedido, contexto)?;
                let camada_str = camada_habilidade_str(plano.camada_destino);
                let area_norm = plano.area_id.as_deref().unwrap_or("");
                let pasta_norm = plano.pasta_rel.as_deref().unwrap_or("");
                let pessoa_dest = if plano.camada_destino == CamadaHabilidade::Pessoal {
                    Some(contexto.ator_pessoa.clone())
                } else {
                    None
                };
                let pessoa_norm = pessoa_dest.as_deref().unwrap_or("");

                let existente: Option<LinhaExistenteHabilidade> = sqlx::query_as(
                    "SELECT id, slug, versao, tem_scripts, manifesto_sha256, arquivos_sha256_json \
                       FROM habilidades_instaladas \
                      WHERE slug = ?1 \
                        AND camada = ?2 \
                        AND COALESCE(area_id, '') = ?3 \
                        AND COALESCE(pasta_rel, '') = ?4 \
                        AND COALESCE(pessoa, '') = ?5",
                )
                .bind(&plano.slug)
                .bind(camada_str)
                .bind(area_norm)
                .bind(pasta_norm)
                .bind(pessoa_norm)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("checar habilidade existente", e))?;

                let (existente_id, existente_tem_scripts) = if let Some(exist) = existente {
                    if !pedido.sobrescrever {
                        return Err(ErroC5::conflito(
                            "habilidade.ja_existe",
                            format!(
                                "Habilidade '{}' já existe no destino; confirme sobrescrever: true.",
                                plano.slug
                            ),
                        ));
                    }
                    let Some(ref inst_ext) = contexto.instalacao_existente else {
                        return Err(ErroC5::conflito(
                            "habilidade.estado_existente_obrigatorio",
                            format!(
                                "Sobrescrever habilidade existente '{}' exige contexto.instalacao_existente atualizado para preservação HAB-08 e backup HAB-09.",
                                plano.slug
                            ),
                        ));
                    };
                    if !manifesto_anterior_concilia_com_existente(
                        &inst_ext.manifesto_anterior,
                        &exist,
                    )? {
                        return Err(ErroC5::conflito(
                            "habilidade.manifesto_existente_desatualizado",
                            format!(
                                "Manifesto anterior informado para '{}' diverge do manifesto_sha256 autoritativo em nucleo.db (recarregue o estado antes de sobrescrever).",
                                plano.slug
                            ),
                        ));
                    }
                    (Some(exist.id), exist.tem_scripts != 0)
                } else {
                    if contexto.instalacao_existente.is_some() {
                        return Err(ErroC5::conflito(
                            "habilidade.manifesto_existente_desatualizado",
                            format!(
                                "Estado anterior informado para '{}', mas não existe instalação persistida correspondente no banco.",
                                plano.slug
                            ),
                        ));
                    }
                    (None, false)
                };

                let ha_arquivo_preservado_hab08 = !plano.divergencias_hab08.is_empty()
                    || plano
                        .plano_atualizacao
                        .as_ref()
                        .is_some_and(|pa| !pa.arquivos_preservar_editados.is_empty());
                let tem_scripts_instalada = quarentena.tem_scripts
                    || !quarentena.relatorio.scripts_executaveis.is_empty()
                    || (ha_arquivo_preservado_hab08 && existente_tem_scripts)
                    || plano
                        .manifesto
                        .sha256_arquivos
                        .keys()
                        .any(|caminho| !detectar_motivos_executavel(caminho, &[]).is_empty());
                if plano.camada_destino == CamadaHabilidade::Area
                    && tem_scripts_instalada
                    && (contexto.papel != PapelConta::Administrador
                        || contexto.tipo_ator != TipoAtor::Pessoa
                        || contexto.escopo_aparelho != EscopoAparelho::Admin
                        || !contexto.nivel3_ok)
                {
                    return Err(ErroC5::proibido(
                        "habilidade.scripts_requer_nivel3",
                        "Atualização de habilidade de equipe preservando scripts executáveis (HAB-08) exige administrador humano, aparelho admin e confirmação Nível 3.",
                    ));
                }

                // CAS de consumo único na quarentena.
                let cons = sqlx::query(
                    "UPDATE habilidades_quarentena \
                        SET consumido_em = ?1 \
                      WHERE inspecao_id = ?2 AND consumido_em IS NULL",
                )
                .bind(contexto.agora_s)
                .bind(&pedido.inspecao_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("consumir quarentena cas", e))?;
                if cons.rows_affected() != 1 {
                    return Err(ErroC5::conflito(
                        "habilidade.inspecao_expirada",
                        "Sessão de quarentena já foi consumida concorrentemente.",
                    ));
                }

                let arquivos_json = serde_json::to_string(&plano.manifesto.sha256_arquivos)
                    .map_err(|_| {
                        ErroC5::interno(
                            "habilidade.serializacao_manifesto",
                            "Falha ao serializar sha256_arquivos do manifesto.",
                        )
                    })?;
                let origem_hab = OrigemHabilidade::from(plano.manifesto.origem);
                let tem_scripts_i64 = i64::from(tem_scripts_instalada);
                let caminho_pacote = plano.manifesto.caminho_no_pacote.as_deref().unwrap_or("");

                let hab_id = if let Some(id_atual) = existente_id {
                    sqlx::query(
                        "UPDATE habilidades_instaladas \
                            SET origem = ?1, origem_ref = ?2, versao = ?3, terceiro = 1, \
                                licenca_spdx = ?4, licenca_aceite_por = ?5, licenca_aceite_em = ?6, \
                                autor_origem = ?7, origem_url = ?8, commit_sha = ?9, \
                                caminho_no_pacote = ?10, tem_scripts = ?11, \
                                manifesto_sha256 = ?12, arquivos_sha256_json = ?13, \
                                atualizada_em = ?14 \
                          WHERE id = ?15",
                    )
                    .bind(origem_habilidade_str(origem_hab))
                    .bind(&plano.manifesto.origem_ref)
                    .bind(&plano.manifesto.versao)
                    .bind(&plano.manifesto.licenca_spdx)
                    .bind(&plano.manifesto.licenca_aceite_por)
                    .bind(plano.manifesto.licenca_aceite_em)
                    .bind(&plano.manifesto.autor_origem)
                    .bind(&plano.manifesto.origem_url)
                    .bind(&plano.manifesto.commit_sha)
                    .bind(caminho_pacote)
                    .bind(tem_scripts_i64)
                    .bind(&plano.manifesto_sha256)
                    .bind(&arquivos_json)
                    .bind(contexto.agora_s)
                    .bind(&id_atual)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("atualizar habilidade instalada", e))?;
                    id_atual
                } else {
                    let novo_id = format!("hab_{}", gerar_token_csprng_hex(16)?);
                    sqlx::query(
                        "INSERT INTO habilidades_instaladas \
                         (id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, versao, \
                          terceiro, licenca_spdx, licenca_aceite_por, licenca_aceite_em, \
                          autor_origem, origem_url, commit_sha, caminho_no_pacote, ligada, \
                          tem_scripts, manifesto_sha256, arquivos_sha256_json, instalada_por, \
                          instalada_em, atualizada_em) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10, ?11, ?12, ?13, ?14, \
                                 ?15, ?16, 1, ?17, ?18, ?19, ?20, ?21, ?21)",
                    )
                    .bind(&novo_id)
                    .bind(&plano.slug)
                    .bind(camada_str)
                    .bind(&plano.area_id)
                    .bind(&plano.pasta_rel)
                    .bind(&pessoa_dest)
                    .bind(origem_habilidade_str(origem_hab))
                    .bind(&plano.manifesto.origem_ref)
                    .bind(&plano.manifesto.versao)
                    .bind(&plano.manifesto.licenca_spdx)
                    .bind(&plano.manifesto.licenca_aceite_por)
                    .bind(plano.manifesto.licenca_aceite_em)
                    .bind(&plano.manifesto.autor_origem)
                    .bind(&plano.manifesto.origem_url)
                    .bind(&plano.manifesto.commit_sha)
                    .bind(caminho_pacote)
                    .bind(tem_scripts_i64)
                    .bind(&plano.manifesto_sha256)
                    .bind(&arquivos_json)
                    .bind(&contexto.ator_pessoa)
                    .bind(contexto.agora_s)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("inserir habilidade instalada", e))?;
                    novo_id
                };

                let lida: LinhaHabilidadeInstalada = sqlx::query_as(
                    "SELECT id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, \
                            versao, terceiro, licenca_spdx, licenca_aceite_por, licenca_aceite_em, \
                            autor_origem, origem_url, commit_sha, caminho_no_pacote, ligada, \
                            tem_scripts, manifesto_sha256, arquivos_sha256_json, instalada_por, \
                            instalada_em, atualizada_em \
                       FROM habilidades_instaladas \
                      WHERE id = ?1",
                )
                .bind(&hab_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("reler habilidade instalada", e))?;

                let instalada = lida.tentar_converter()?;
                let _ = enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: instalada.area_id.clone().unwrap_or_default(),
                        pessoa: contexto.ator_pessoa.clone(),
                        nome: "habilidade.alterada".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "id": instalada.id,
                            "slug": instalada.slug,
                            "camada": camada_habilidade_str(instalada.camada),
                            "acao": "instalar",
                        }),
                        criado_em: contexto.agora_s,
                    },
                )
                .await?;

                Ok((instalada, plano))
            },
        )?;

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "habilidade".to_owned(),
                acao: "instalar".to_owned(),
                pessoa: contexto.ator_pessoa.clone(),
                area_id: instalada.area_id.clone().unwrap_or_default(),
                alvo: instalada.slug.clone(),
                motivo: pedido.inspecao_id.clone(),
                resultado: "instalada".to_owned(),
                detalhes: json!({
                    "habilidade_id": instalada.id,
                    "camada": camada_habilidade_str(instalada.camada),
                    "terceiro": instalada.terceiro,
                    "licenca_spdx": instalada.licenca_spdx,
                    "licenca_aceite_por": instalada.licenca_aceite_por,
                }),
                criado_em: contexto.agora_s,
            })
            .await?;

        Ok((instalada, plano))
    }

    /// Consome atomicamente uma sessão de quarentena de pacote (`modo = 'pacote'`, CAS
    /// `consumido_em IS NULL`) em `BEGIN IMMEDIATE`, pré-valida todo o lote (fail-closed antes de
    /// gravar qualquer item) e persiste todas as habilidades selecionadas com proveniência e
    /// licença SPDX individuais (`C5-34.2-bis`).
    pub async fn instalar_pacote_habilidades_da_quarentena(
        &self,
        pedido: &PedidoInstalacaoPacoteHabilidades,
        contexto: &ContextoInstalacaoPacoteHabilidades,
    ) -> Result<
        (
            Vec<HabilidadeInstaladaPersistida>,
            PlanoInstalacaoPacoteHabilidades,
        ),
        ErroC5,
    > {
        let (instaladas, plano_pacote) = tx_imediata!(
            &self.pool_nucleo,
            "instalar_pacote_habilidades_da_quarentena",
            async |conn| {
                let linha_q: Option<LinhaHabilidadeQuarentena> = sqlx::query_as(
                    "SELECT inspecao_id, pessoa, modo, origem, origem_ref, \
                            itens_selecionados_json, escopo_alvo, area_id, pasta_rel, \
                            resumo_sha256, tem_scripts, relatorio_json, criado_em, expira_em, \
                            consumido_em \
                       FROM habilidades_quarentena \
                      WHERE inspecao_id = ?1",
                )
                .bind(&pedido.inspecao_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler quarentena pacote", e))?;

                let Some(row_q) = linha_q else {
                    return Err(ErroC5::nao_encontrado(
                        "habilidade.inspecao_nao_encontrada",
                        "Sessão de quarentena não encontrada.",
                    ));
                };
                let quarentena = row_q.tentar_converter_pacote()?;

                if contexto.agora_s < quarentena.criado_em
                    || contexto.agora_s.saturating_sub(quarentena.criado_em)
                        >= TTL_QUARENTENA_SEGUNDOS
                {
                    return Err(ErroC5::conflito(
                        "habilidade.inspecao_expirada",
                        "Sessão de quarentena expirou ou sofreu recuo de relógio (fail-closed).",
                    ));
                }

                // Pré-validação completa de todo o lote ANTES de consumir a quarentena ou gravar.
                let plano_pacote =
                    avaliar_instalacao_pacote_habilidades(&quarentena, pedido, contexto)?;

                let camada_str = camada_habilidade_str(plano_pacote.camada_destino);
                let area_norm = plano_pacote.area_id.as_deref().unwrap_or("");
                let pasta_norm = plano_pacote.pasta_rel.as_deref().unwrap_or("");
                let pessoa_dest = if plano_pacote.camada_destino == CamadaHabilidade::Pessoal {
                    Some(contexto.ator_pessoa.clone())
                } else {
                    None
                };
                let pessoa_norm = pessoa_dest.as_deref().unwrap_or("");

                // Verifica colisões e conciliação autoritativa HAB-08/HAB-09 no banco para TODOS
                // os itens ANTES de consumir a quarentena (fail-closed).
                let mut scripts_por_caminho: BTreeMap<&str, bool> = BTreeMap::new();
                for it in &quarentena.itens {
                    let ts = it.tem_scripts
                        || it
                            .relatorio
                            .as_ref()
                            .is_some_and(|r| !r.scripts_executaveis.is_empty());
                    scripts_por_caminho.insert(it.caminho_no_pacote.as_str(), ts);
                }

                let mut existentes_por_slug: BTreeMap<String, (String, bool)> = BTreeMap::new();
                for plano_item in &plano_pacote.itens {
                    let existente: Option<LinhaExistenteHabilidade> = sqlx::query_as(
                        "SELECT id, slug, versao, tem_scripts, manifesto_sha256, arquivos_sha256_json \
                           FROM habilidades_instaladas \
                          WHERE slug = ?1 \
                            AND camada = ?2 \
                            AND COALESCE(area_id, '') = ?3 \
                            AND COALESCE(pasta_rel, '') = ?4 \
                            AND COALESCE(pessoa, '') = ?5",
                    )
                    .bind(&plano_item.slug)
                    .bind(camada_str)
                    .bind(area_norm)
                    .bind(pasta_norm)
                    .bind(pessoa_norm)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("checar colisao pacote", e))?;

                    let existente_tem_scripts = if let Some(exist) = existente {
                        if !pedido.sobrescrever {
                            return Err(ErroC5::conflito(
                                "habilidade.ja_existe",
                                format!(
                                    "Habilidade '{}' já existe no destino; confirme sobrescrever: true.",
                                    plano_item.slug
                                ),
                            ));
                        }
                        let Some(inst_ext) = contexto.instalacoes_existentes.get(&plano_item.slug)
                        else {
                            return Err(ErroC5::conflito(
                                "habilidade.estado_existente_obrigatorio",
                                format!(
                                    "Sobrescrever habilidade existente '{}' em lote exige entrada correspondente em contexto.instalacoes_existentes para preservação HAB-08 e backup HAB-09.",
                                    plano_item.slug
                                ),
                            ));
                        };
                        if !manifesto_anterior_concilia_com_existente(
                            &inst_ext.manifesto_anterior,
                            &exist,
                        )? {
                            return Err(ErroC5::conflito(
                                "habilidade.manifesto_existente_desatualizado",
                                format!(
                                    "Manifesto anterior informado para '{}' diverge do manifesto_sha256 autoritativo em nucleo.db (recarregue o estado antes de sobrescrever).",
                                    plano_item.slug
                                ),
                            ));
                        }
                        let ts_ant = exist.tem_scripts != 0;
                        existentes_por_slug.insert(plano_item.slug.clone(), (exist.id, ts_ant));
                        ts_ant
                    } else if contexto
                        .instalacoes_existentes
                        .contains_key(&plano_item.slug)
                    {
                        return Err(ErroC5::conflito(
                            "habilidade.manifesto_existente_desatualizado",
                            format!(
                                "Estado anterior informado para '{}', mas não existe instalação persistida correspondente no banco.",
                                plano_item.slug
                            ),
                        ));
                    } else {
                        false
                    };

                    let caminho_pacote = plano_item
                        .manifesto
                        .caminho_no_pacote
                        .as_deref()
                        .unwrap_or("");
                    let ha_arquivo_preservado_hab08 = !plano_item.divergencias_hab08.is_empty()
                        || plano_item
                            .plano_atualizacao
                            .as_ref()
                            .is_some_and(|pa| !pa.arquivos_preservar_editados.is_empty());
                    let tem_scripts_item = scripts_por_caminho
                        .get(caminho_pacote)
                        .copied()
                        .unwrap_or(false)
                        || (ha_arquivo_preservado_hab08 && existente_tem_scripts)
                        || plano_item
                            .manifesto
                            .sha256_arquivos
                            .keys()
                            .any(|c| !detectar_motivos_executavel(c, &[]).is_empty());
                    if plano_pacote.camada_destino == CamadaHabilidade::Area
                        && tem_scripts_item
                        && (contexto.papel != PapelConta::Administrador
                            || contexto.tipo_ator != TipoAtor::Pessoa
                            || contexto.escopo_aparelho != EscopoAparelho::Admin
                            || !contexto.nivel3_ok)
                    {
                        return Err(ErroC5::proibido(
                            "habilidade.scripts_requer_nivel3",
                            "Atualização em lote de habilidade de equipe preservando scripts executáveis (HAB-08) exige administrador humano, aparelho admin e confirmação Nível 3.",
                        ));
                    }
                }

                // CAS de consumo único da sessão de quarentena.
                let cons = sqlx::query(
                    "UPDATE habilidades_quarentena \
                        SET consumido_em = ?1 \
                      WHERE inspecao_id = ?2 AND consumido_em IS NULL",
                )
                .bind(contexto.agora_s)
                .bind(&pedido.inspecao_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("consumir quarentena pacote cas", e))?;
                if cons.rows_affected() != 1 {
                    return Err(ErroC5::conflito(
                        "habilidade.inspecao_expirada",
                        "Sessão de quarentena já foi consumida concorrentemente.",
                    ));
                }

                let mut instaladas: Vec<HabilidadeInstaladaPersistida> =
                    Vec::with_capacity(plano_pacote.itens.len());
                for plano_item in &plano_pacote.itens {
                    let arquivos_json = serde_json::to_string(
                        &plano_item.manifesto.sha256_arquivos,
                    )
                    .map_err(|_| {
                        ErroC5::interno(
                            "habilidade.serializacao_manifesto",
                            "Falha ao serializar sha256_arquivos do manifesto.",
                        )
                    })?;
                    let origem_hab = OrigemHabilidade::from(plano_item.manifesto.origem);
                    let caminho_pacote = plano_item
                        .manifesto
                        .caminho_no_pacote
                        .as_deref()
                        .unwrap_or("");
                    let existente_tem_scripts = existentes_por_slug
                        .get(&plano_item.slug)
                        .is_some_and(|(_, ts)| *ts);
                    let ha_arquivo_preservado_hab08 = !plano_item.divergencias_hab08.is_empty()
                        || plano_item
                            .plano_atualizacao
                            .as_ref()
                            .is_some_and(|pa| !pa.arquivos_preservar_editados.is_empty());
                    let tem_scripts_item = scripts_por_caminho
                        .get(caminho_pacote)
                        .copied()
                        .unwrap_or(false)
                        || (ha_arquivo_preservado_hab08 && existente_tem_scripts)
                        || plano_item
                            .manifesto
                            .sha256_arquivos
                            .keys()
                            .any(|c| !detectar_motivos_executavel(c, &[]).is_empty());
                    let tem_scripts_i64 = i64::from(tem_scripts_item);

                    let hab_id =
                        if let Some((id_atual, _)) = existentes_por_slug.get(&plano_item.slug) {
                            sqlx::query(
                                "UPDATE habilidades_instaladas \
                                SET origem = ?1, origem_ref = ?2, versao = ?3, terceiro = 1, \
                                    licenca_spdx = ?4, licenca_aceite_por = ?5, \
                                    licenca_aceite_em = ?6, autor_origem = ?7, origem_url = ?8, \
                                    commit_sha = ?9, caminho_no_pacote = ?10, tem_scripts = ?11, \
                                    manifesto_sha256 = ?12, arquivos_sha256_json = ?13, \
                                    atualizada_em = ?14 \
                              WHERE id = ?15",
                            )
                            .bind(origem_habilidade_str(origem_hab))
                            .bind(&plano_item.manifesto.origem_ref)
                            .bind(&plano_item.manifesto.versao)
                            .bind(&plano_item.manifesto.licenca_spdx)
                            .bind(&plano_item.manifesto.licenca_aceite_por)
                            .bind(plano_item.manifesto.licenca_aceite_em)
                            .bind(&plano_item.manifesto.autor_origem)
                            .bind(&plano_item.manifesto.origem_url)
                            .bind(&plano_item.manifesto.commit_sha)
                            .bind(caminho_pacote)
                            .bind(tem_scripts_i64)
                            .bind(&plano_item.manifesto_sha256)
                            .bind(&arquivos_json)
                            .bind(contexto.agora_s)
                            .bind(id_atual)
                            .execute(&mut *conn)
                            .await
                            .map_err(|e| mapear_erro_sqlx("atualizar habilidade pacote", e))?;
                            id_atual.clone()
                        } else {
                            let novo_id = format!("hab_{}", gerar_token_csprng_hex(16)?);
                            sqlx::query(
                                "INSERT INTO habilidades_instaladas \
                             (id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, \
                              versao, terceiro, licenca_spdx, licenca_aceite_por, \
                              licenca_aceite_em, autor_origem, origem_url, commit_sha, \
                              caminho_no_pacote, ligada, tem_scripts, manifesto_sha256, \
                              arquivos_sha256_json, instalada_por, instalada_em, atualizada_em) \
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10, ?11, ?12, ?13, \
                                     ?14, ?15, ?16, 1, ?17, ?18, ?19, ?20, ?21, ?21)",
                            )
                            .bind(&novo_id)
                            .bind(&plano_item.slug)
                            .bind(camada_str)
                            .bind(&plano_item.area_id)
                            .bind(&plano_item.pasta_rel)
                            .bind(&pessoa_dest)
                            .bind(origem_habilidade_str(origem_hab))
                            .bind(&plano_item.manifesto.origem_ref)
                            .bind(&plano_item.manifesto.versao)
                            .bind(&plano_item.manifesto.licenca_spdx)
                            .bind(&plano_item.manifesto.licenca_aceite_por)
                            .bind(plano_item.manifesto.licenca_aceite_em)
                            .bind(&plano_item.manifesto.autor_origem)
                            .bind(&plano_item.manifesto.origem_url)
                            .bind(&plano_item.manifesto.commit_sha)
                            .bind(caminho_pacote)
                            .bind(tem_scripts_i64)
                            .bind(&plano_item.manifesto_sha256)
                            .bind(&arquivos_json)
                            .bind(&contexto.ator_pessoa)
                            .bind(contexto.agora_s)
                            .execute(&mut *conn)
                            .await
                            .map_err(|e| mapear_erro_sqlx("inserir habilidade pacote", e))?;
                            novo_id
                        };

                    let lida: LinhaHabilidadeInstalada = sqlx::query_as(
                        "SELECT id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, \
                                versao, terceiro, licenca_spdx, licenca_aceite_por, \
                                licenca_aceite_em, autor_origem, origem_url, commit_sha, \
                                caminho_no_pacote, ligada, tem_scripts, manifesto_sha256, \
                                arquivos_sha256_json, instalada_por, instalada_em, atualizada_em \
                           FROM habilidades_instaladas \
                          WHERE id = ?1",
                    )
                    .bind(&hab_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("reler habilidade pacote", e))?;

                    let instalada = lida.tentar_converter()?;
                    let _ = enfileirar_evento_outbox_na_tx(
                        conn,
                        &NovoEventoConsumoC5 {
                            sessao_id: String::new(),
                            no_id: String::new(),
                            area_id: instalada.area_id.clone().unwrap_or_default(),
                            pessoa: contexto.ator_pessoa.clone(),
                            nome: "habilidade.alterada".to_owned(),
                            hora: String::new(),
                            envelope: json!({
                                "id": instalada.id,
                                "slug": instalada.slug,
                                "camada": camada_habilidade_str(instalada.camada),
                                "acao": "instalar",
                            }),
                            criado_em: contexto.agora_s,
                        },
                    )
                    .await?;

                    instaladas.push(instalada);
                }

                Ok((instaladas, plano_pacote))
            },
        )?;

        let slugs_instalados: Vec<&str> = instaladas.iter().map(|h| h.slug.as_str()).collect();
        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "habilidade".to_owned(),
                acao: "instalar_pacote".to_owned(),
                pessoa: contexto.ator_pessoa.clone(),
                area_id: plano_pacote.area_id.clone().unwrap_or_default(),
                alvo: slugs_instalados.join(","),
                motivo: pedido.inspecao_id.clone(),
                resultado: "pacote_instalado".to_owned(),
                detalhes: json!({
                    "quantidade": instaladas.len(),
                    "camada": camada_habilidade_str(plano_pacote.camada_destino),
                    "aceitar_licenca_bloqueada": pedido.aceitar_licenca_bloqueada,
                }),
                criado_em: contexto.agora_s,
            })
            .await?;

        Ok((instaladas, plano_pacote))
    }

    /// Consulta o catálogo consolidado de habilidades (`C5-31`, `C5-32`, `HAB-16`) impondo
    /// `C5-04` e autorização real em `areas` + `areas_membros` + `politica_acesso` (bloqueando
    /// `so_apps`/`servico`, áreas alheias e `somente_admins` mesmo com vínculo residual).
    pub async fn listar_habilidades(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        filtro: &FiltroCatalogoHabilidade,
    ) -> Result<RespostaCatalogoHabilidade, ErroC5> {
        validar_autorizacao_c5(
            ctx,
            TipoOperacaoC5::Leitura,
            filtro.area_id.is_some(),
            false,
        )?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        if let Some(ref area) = filtro.area_id {
            validar_id_area(area)?;
        }
        let eh_admin = ctx.papel_conta.eh_administrador();

        let linhas: Vec<LinhaHabilidadeInstalada> =
            tx_imediata!(&self.pool_nucleo, "listar_habilidades", async |conn| {
                if let Some(ref area) = filtro.area_id {
                    let _ = verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, area, false).await?;
                }
                if eh_admin {
                    sqlx::query_as(
                        "SELECT id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, \
                                versao, terceiro, licenca_spdx, licenca_aceite_por, \
                                licenca_aceite_em, autor_origem, origem_url, commit_sha, \
                                caminho_no_pacote, ligada, tem_scripts, manifesto_sha256, \
                                arquivos_sha256_json, instalada_por, instalada_em, atualizada_em \
                           FROM habilidades_instaladas \
                          WHERE camada = 'fabrica' \
                             OR (camada = 'pessoal' AND pessoa = ?1) \
                             OR (camada IN ('area', 'pasta') AND (?2 IS NULL OR area_id = ?2))",
                    )
                    .bind(&pessoa_ok)
                    .bind(&filtro.area_id)
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("listar_habilidades admin", e))
                } else {
                    sqlx::query_as(
                        "SELECT h.id, h.slug, h.camada, h.area_id, h.pasta_rel, h.pessoa, \
                                h.origem, h.origem_ref, h.versao, h.terceiro, h.licenca_spdx, \
                                h.licenca_aceite_por, h.licenca_aceite_em, h.autor_origem, \
                                h.origem_url, h.commit_sha, h.caminho_no_pacote, h.ligada, \
                                h.tem_scripts, h.manifesto_sha256, h.arquivos_sha256_json, \
                                h.instalada_por, h.instalada_em, h.atualizada_em \
                           FROM habilidades_instaladas h \
                          WHERE h.camada = 'fabrica' \
                             OR (h.camada = 'pessoal' AND h.pessoa = ?1) \
                             OR (h.camada IN ('area', 'pasta') \
                                 AND (?2 IS NULL OR h.area_id = ?2) \
                                 AND EXISTS ( \
                                     SELECT 1 FROM areas a \
                                      WHERE a.id = h.area_id \
                                        AND (a.politica_acesso = 'todos_membros' \
                                             OR (a.politica_acesso = 'lista' AND EXISTS ( \
                                                 SELECT 1 FROM areas_membros m \
                                                  WHERE m.area_id = a.id AND m.pessoa = ?1)))))",
                    )
                    .bind(&pessoa_ok)
                    .bind(&filtro.area_id)
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("listar_habilidades membro", e))
                }
            },)?;

        let mut itens = Vec::with_capacity(linhas.len());
        for row in linhas {
            itens.push(row.tentar_converter()?.como_item_catalogo());
        }
        Ok(consultar_catalogo_habilidades(
            &itens,
            &pessoa_ok,
            ctx.papel_conta,
            filtro,
        ))
    }

    /// Obtém uma habilidade específica respeitando a visibilidade `C5-04`: devolve `404` sem
    /// oráculo tanto para `id` inexistente quanto para habilidade pessoal de outro titular ou de
    /// área fora do acesso do ator (`C5-34.3`).
    pub async fn obter_habilidade_visivel(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        id: &str,
    ) -> Result<HabilidadeInstaladaPersistida, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Leitura, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        let eh_admin = ctx.papel_conta.eh_administrador();

        let linha: Option<LinhaHabilidadeInstalada> = tx_imediata!(
            &self.pool_nucleo,
            "obter_habilidade_visivel",
            async |conn| {
                if eh_admin {
                    sqlx::query_as(
                        "SELECT id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, \
                                versao, terceiro, licenca_spdx, licenca_aceite_por, \
                                licenca_aceite_em, autor_origem, origem_url, commit_sha, \
                                caminho_no_pacote, ligada, tem_scripts, manifesto_sha256, \
                                arquivos_sha256_json, instalada_por, instalada_em, atualizada_em \
                           FROM habilidades_instaladas \
                          WHERE id = ?1 \
                            AND (camada = 'fabrica' \
                                 OR (camada = 'pessoal' AND pessoa = ?2) \
                                 OR camada IN ('area', 'pasta'))",
                    )
                    .bind(id)
                    .bind(&pessoa_ok)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("obter_habilidade_visivel admin", e))
                } else {
                    sqlx::query_as(
                        "SELECT h.id, h.slug, h.camada, h.area_id, h.pasta_rel, h.pessoa, \
                                h.origem, h.origem_ref, h.versao, h.terceiro, h.licenca_spdx, \
                                h.licenca_aceite_por, h.licenca_aceite_em, h.autor_origem, \
                                h.origem_url, h.commit_sha, h.caminho_no_pacote, h.ligada, \
                                h.tem_scripts, h.manifesto_sha256, h.arquivos_sha256_json, \
                                h.instalada_por, h.instalada_em, h.atualizada_em \
                           FROM habilidades_instaladas h \
                          WHERE h.id = ?1 \
                            AND (h.camada = 'fabrica' \
                                 OR (h.camada = 'pessoal' AND h.pessoa = ?2) \
                                 OR (h.camada IN ('area', 'pasta') \
                                     AND EXISTS ( \
                                         SELECT 1 FROM areas a \
                                          WHERE a.id = h.area_id \
                                            AND (a.politica_acesso = 'todos_membros' \
                                                 OR (a.politica_acesso = 'lista' AND EXISTS ( \
                                                     SELECT 1 FROM areas_membros m \
                                                      WHERE m.area_id = a.id AND m.pessoa = ?2))))))",
                    )
                    .bind(id)
                    .bind(&pessoa_ok)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("obter_habilidade_visivel membro", e))
                }
            },
        )?;

        match linha {
            Some(row) => row.tentar_converter(),
            None => Err(ErroC5::nao_encontrado(
                "habilidade.nao_encontrada",
                "Habilidade não encontrada.",
            )),
        }
    }

    /// Verifica somente leitura a integridade das habilidades visíveis (`C5-34.3`,
    /// `GET /api/v1/habilidades/integridade?area=&id=`):
    /// - impõe visibilidade `C5-04` (`so_apps`/`servico` -> `403`, área fora do acesso -> `403`,
    ///   `id` inexistente ou de outro titular/área -> `404` sem oráculo);
    /// - compara cada registro autoritativo em `habilidades_instaladas` contra o retrato em disco
    ///   fornecido por `obter_estado_disco` sem jamais executar código da habilidade.
    pub async fn verificar_integridade_habilidades<F>(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        area_filtro: Option<&str>,
        id_filtro: Option<&str>,
        mut obter_estado_disco: F,
    ) -> Result<Vec<RelatorioIntegridadeHabilidade>, ErroC5>
    where
        F: FnMut(&HabilidadeInstaladaPersistida) -> Result<EstadoDiscoHabilidade, ErroC5>,
    {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Leitura, area_filtro.is_some(), false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        if let Some(area) = area_filtro {
            validar_id_area(area)?;
        }
        let eh_admin = ctx.papel_conta.eh_administrador();

        let linhas: Vec<LinhaHabilidadeInstalada> = tx_imediata!(
            &self.pool_nucleo,
            "verificar_integridade_habilidades",
            async |conn| {
                if let Some(area) = area_filtro {
                    let _ = verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, area, false).await?;
                }
                if eh_admin {
                    sqlx::query_as(
                        "SELECT id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, \
                                versao, terceiro, licenca_spdx, licenca_aceite_por, \
                                licenca_aceite_em, autor_origem, origem_url, commit_sha, \
                                caminho_no_pacote, ligada, tem_scripts, manifesto_sha256, \
                                arquivos_sha256_json, instalada_por, instalada_em, atualizada_em \
                           FROM habilidades_instaladas \
                          WHERE (?3 IS NULL OR id = ?3) \
                            AND (camada = 'fabrica' \
                                 OR (camada = 'pessoal' AND pessoa = ?1) \
                                 OR (camada IN ('area', 'pasta') AND (?2 IS NULL OR area_id = ?2))) \
                          ORDER BY slug ASC, id ASC",
                    )
                    .bind(&pessoa_ok)
                    .bind(area_filtro)
                    .bind(id_filtro)
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("integridade_habilidades admin", e))
                } else {
                    sqlx::query_as(
                        "SELECT h.id, h.slug, h.camada, h.area_id, h.pasta_rel, h.pessoa, \
                                h.origem, h.origem_ref, h.versao, h.terceiro, h.licenca_spdx, \
                                h.licenca_aceite_por, h.licenca_aceite_em, h.autor_origem, \
                                h.origem_url, h.commit_sha, h.caminho_no_pacote, h.ligada, \
                                h.tem_scripts, h.manifesto_sha256, h.arquivos_sha256_json, \
                                h.instalada_por, h.instalada_em, h.atualizada_em \
                           FROM habilidades_instaladas h \
                          WHERE (?3 IS NULL OR h.id = ?3) \
                            AND (h.camada = 'fabrica' \
                                 OR (h.camada = 'pessoal' AND h.pessoa = ?1) \
                                 OR (h.camada IN ('area', 'pasta') \
                                     AND (?2 IS NULL OR h.area_id = ?2) \
                                     AND EXISTS ( \
                                         SELECT 1 FROM areas a \
                                          WHERE a.id = h.area_id \
                                            AND (a.politica_acesso = 'todos_membros' \
                                                 OR (a.politica_acesso = 'lista' AND EXISTS ( \
                                                     SELECT 1 FROM areas_membros m \
                                                      WHERE m.area_id = a.id AND m.pessoa = ?1)))))) \
                          ORDER BY h.slug ASC, h.id ASC",
                    )
                    .bind(&pessoa_ok)
                    .bind(area_filtro)
                    .bind(id_filtro)
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("integridade_habilidades membro", e))
                }
            },
        )?;

        if id_filtro.is_some() && linhas.is_empty() {
            return Err(ErroC5::nao_encontrado(
                "habilidade.nao_encontrada",
                "Habilidade não encontrada.",
            ));
        }

        let mut relatorios = Vec::with_capacity(linhas.len());
        for row in linhas {
            let hab = row.tentar_converter()?;
            let disco = obter_estado_disco(&hab)?;
            relatorios.push(verificar_integridade_habilidade(
                &hab.como_registro_autoritativo(),
                &disco,
            ));
        }
        Ok(relatorios)
    }

    /// Liga ou desliga uma habilidade (`PATCH /api/v1/habilidades/{id}`, `C5-32.3`), validando
    /// `C5-04` antes de qualquer `SELECT` (zero oráculo `404`), conferindo acesso real à área em
    /// `areas`/`areas_membros` e enfileirando `habilidade.alterada` em `eventos_outbox` na mesma tx.
    pub async fn alternar_habilidade_ligada(
        &self,
        ctx: &ContextoAutorizacaoC5,
        id: &str,
        ligada: bool,
        ator_pessoa: &str,
        agora_s: i64,
    ) -> Result<HabilidadeInstaladaPersistida, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let ator_ok = validar_identificador_simples(ator_pessoa, "ator_pessoa", 128)?;

        tx_imediata!(
            &self.pool_nucleo,
            "alternar_habilidade_ligada",
            async |conn| {
                let linha: Option<LinhaHabilidadeInstalada> = sqlx::query_as(
                    "SELECT id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, \
                            versao, terceiro, licenca_spdx, licenca_aceite_por, licenca_aceite_em, \
                            autor_origem, origem_url, commit_sha, caminho_no_pacote, ligada, \
                            tem_scripts, manifesto_sha256, arquivos_sha256_json, instalada_por, \
                            instalada_em, atualizada_em \
                       FROM habilidades_instaladas \
                      WHERE id = ?1",
                )
                .bind(id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler habilidade alternar", e))?;

                let Some(row) = linha else {
                    return Err(ErroC5::nao_encontrado(
                        "habilidade.nao_encontrada",
                        "Habilidade não encontrada.",
                    ));
                };
                let mut hab = row.tentar_converter()?;
                let operador_area = match hab.camada {
                    CamadaHabilidade::Area | CamadaHabilidade::Pasta => {
                        if !ctx.autorizado_no_s22 {
                            return Err(ErroC5::proibido(
                                "acesso.no_fora_s22",
                                "Operação de habilidade em área exige autorização S-22 no nó.",
                            ));
                        }
                        let area = hab.area_id.as_deref().ok_or_else(|| {
                            ErroC5::interno(
                                "habilidade.area_corrompida",
                                "Habilidade de área/pasta sem area_id.",
                            )
                        })?;
                        let papel_real =
                            verificar_acesso_area_na_tx(conn, ctx, &ator_ok, area, true).await?;
                        papel_real != PapelArea::SomenteLeitura
                    }
                    CamadaHabilidade::Pessoal | CamadaHabilidade::Fabrica => false,
                };
                avaliar_alternar_habilidade(
                    &hab.como_item_catalogo(),
                    &ator_ok,
                    ctx.papel_conta,
                    ctx.tipo_ator,
                    operador_area,
                )?;

                sqlx::query(
                    "UPDATE habilidades_instaladas SET ligada = ?1, atualizada_em = ?2 WHERE id = ?3",
                )
                .bind(i64::from(ligada))
                .bind(agora_s)
                .bind(id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("atualizar ligada habilidade", e))?;

                hab.ligada = ligada;
                hab.atualizada_em = agora_s;

                let _ = enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: hab.area_id.clone().unwrap_or_default(),
                        pessoa: ator_ok.clone(),
                        nome: "habilidade.alterada".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "id": hab.id,
                            "slug": hab.slug,
                            "camada": camada_habilidade_str(hab.camada),
                            "acao": if ligada { "ligar" } else { "desligar" },
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;

                Ok(hab)
            },
        )
    }

    /// Promove atomicamente habilidade `pessoal -> area` sem duplicar (`C5-32.4`, `C5-46:L903`):
    /// valida `C5-04` e papel administrador antes de qualquer `SELECT` (zero oráculo `404`),
    /// detecta scripts (declarados, por extensão em `arquivos_sha256` ou por histórico de
    /// quarentena) exigindo Nível 3 administrativo quando houver scripts, e enfileira
    /// `habilidade.alterada` em `eventos_outbox` na mesma transação.
    pub async fn promover_habilidade_pessoal_para_area(
        &self,
        ctx: &ContextoAutorizacaoC5,
        id: &str,
        area_destino: &str,
        ator_pessoa: &str,
        tem_scripts_declarado: bool,
        agora_s: i64,
    ) -> Result<HabilidadeInstaladaPersistida, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, true, true)?;
        if !ctx.papel_conta.eh_administrador() {
            return Err(ErroC5::proibido(
                "habilidade.promocao_proibida",
                "Promover habilidade para a área exige administrador humano.",
            ));
        }
        if tem_scripts_declarado {
            validar_autorizacao_c5(ctx, TipoOperacaoC5::Nivel3Administrativa, true, true)?;
        }
        validar_id_area(area_destino)?;
        let ator_ok = validar_identificador_simples(ator_pessoa, "ator_pessoa", 128)?;

        let promovida = tx_imediata!(
            &self.pool_nucleo,
            "promover_habilidade_pessoal_para_area",
            async |conn| {
                let _ =
                    verificar_acesso_area_na_tx(conn, ctx, &ator_ok, area_destino, true).await?;

                let linha: Option<LinhaHabilidadeInstalada> = sqlx::query_as(
                    "SELECT id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, \
                            versao, terceiro, licenca_spdx, licenca_aceite_por, licenca_aceite_em, \
                            autor_origem, origem_url, commit_sha, caminho_no_pacote, ligada, \
                            tem_scripts, manifesto_sha256, arquivos_sha256_json, instalada_por, \
                            instalada_em, atualizada_em \
                       FROM habilidades_instaladas \
                      WHERE id = ?1",
                )
                .bind(id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler habilidade promover", e))?;

                let Some(row) = linha else {
                    return Err(ErroC5::nao_encontrado(
                        "habilidade.nao_encontrada",
                        "Habilidade não encontrada.",
                    ));
                };
                let hab = row.tentar_converter()?;

                if hab.terceiro {
                    match classificar_licenca_spdx(&hab.licenca_spdx).classificacao {
                        ClassificacaoLicencaSpdx::Vedada => {
                            return Err(ErroC5::improprio(
                                "habilidade.licenca_vedada",
                                "Habilidade com licença vedada (AGPL/GPL) não pode ser promovida.",
                            ));
                        }
                        ClassificacaoLicencaSpdx::RequerAceite => {
                            validar_autorizacao_c5(
                                ctx,
                                TipoOperacaoC5::Nivel3Administrativa,
                                true,
                                true,
                            )
                            .map_err(|_| {
                                ErroC5::proibido(
                                    "habilidade.licenca_aceite_requer_nivel3",
                                    "Promover habilidade com licença não-permissiva para a área exige administrador humano, aparelho admin (CM-13) e confirmação Nível 3 (CM-27).",
                                )
                                .com_detalhes(json!({
                                    "licenca_spdx": hab.licenca_spdx,
                                    "exige_aparelho_admin": true,
                                    "exige_nivel3": true,
                                }))
                            })?;
                        }
                        ClassificacaoLicencaSpdx::Aprovada => {}
                    }
                }

                let detectou_script_em_arquivos = hab
                    .arquivos_sha256
                    .keys()
                    .any(|caminho| !detectar_motivos_executavel(caminho, &[]).is_empty());
                let detectou_script_em_quarentena: Option<i64> =
                    if hab.tem_scripts || tem_scripts_declarado || detectou_script_em_arquivos {
                        None
                    } else {
                        let resumo_arqs = calcular_resumo_sha256(&hab.arquivos_sha256);
                        sqlx::query_scalar(
                            "SELECT 1 FROM habilidades_quarentena \
                          WHERE (resumo_sha256 = ?1 OR resumo_sha256 = ?2) AND tem_scripts = 1 \
                          LIMIT 1",
                        )
                        .bind(&hab.manifesto_sha256)
                        .bind(&resumo_arqs)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(|e| mapear_erro_sqlx("checar quarentena tem_scripts", e))?
                    };

                let tem_scripts = hab.tem_scripts
                    || tem_scripts_declarado
                    || detectou_script_em_arquivos
                    || detectou_script_em_quarentena.is_some();
                if tem_scripts {
                    validar_autorizacao_c5(
                        ctx,
                        TipoOperacaoC5::Nivel3Administrativa,
                        true,
                        true,
                    )
                    .map_err(|_| {
                        ErroC5::proibido(
                            "habilidade.equipe_scripts_requer_nivel3",
                            "Promover habilidade com scripts executáveis para a área exige confirmação Nível 3 administrativa (C5-46).",
                        )
                        .com_detalhes(json!({
                            "tem_scripts": true,
                            "exige_nivel3": true,
                        }))
                    })?;
                }

                let slugs_area: Vec<String> = sqlx::query_scalar(
                    "SELECT slug FROM habilidades_instaladas WHERE camada = 'area' AND area_id = ?1",
                )
                .bind(area_destino)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("listar slugs area promover", e))?;

                let plano = avaliar_promocao_habilidade(
                    &hab.como_item_catalogo(),
                    area_destino,
                    &slugs_area,
                    &ator_ok,
                    ctx.papel_conta,
                    ctx.tipo_ator,
                )?;

                let upd = sqlx::query(
                    "UPDATE habilidades_instaladas \
                        SET camada = 'area', area_id = ?1, pessoa = NULL, atualizada_em = ?2 \
                      WHERE id = ?3 AND camada = 'pessoal'",
                )
                .bind(&plano.area_destino)
                .bind(agora_s)
                .bind(id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("promover habilidade", e))?;

                if upd.rows_affected() != 1 {
                    return Err(ErroC5::conflito(
                        "habilidade.promocao_concorrente",
                        "Habilidade não está mais na camada pessoal para promoção.",
                    ));
                }

                let promovida = HabilidadeInstaladaPersistida {
                    camada: CamadaHabilidade::Area,
                    area_id: Some(plano.area_destino),
                    pessoa: None,
                    atualizada_em: agora_s,
                    ..hab
                };

                let _ = enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: area_destino.to_owned(),
                        pessoa: ator_ok.clone(),
                        nome: "habilidade.alterada".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "id": promovida.id,
                            "slug": promovida.slug,
                            "camada": "area",
                            "acao": "promover",
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;

                Ok(promovida)
            },
        )?;

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "habilidade".to_owned(),
                acao: "promover".to_owned(),
                pessoa: ator_ok,
                area_id: area_destino.to_owned(),
                alvo: promovida.slug.clone(),
                motivo: String::new(),
                resultado: "promovida".to_owned(),
                detalhes: json!({ "habilidade_id": promovida.id }),
                criado_em: agora_s,
            })
            .await?;

        Ok(promovida)
    }

    /// Executa a desinstalação limpa autoritativa (`DELETE /api/v1/habilidades/{id}`, `C5-34.3`):
    /// - valida `C5-04`, recusa `fabrica` (`403`) e checa permissão por camada (`pessoal` = titular,
    ///   `area` = `administrador`, `pasta` = `administrador` ou `operador` autorizado);
    /// - constrói o plano de remoção **exclusivamente** a partir de
    ///   `habilidades_instaladas.arquivos_sha256_json` no `nucleo.db` (revalidando cada caminho
    ///   sob `C5-05`/`C5-06` e ignorando `.nucleo-habilidade.json` adulterado em disco);
    /// - quando `alvo_disco` (`raiz_confinamento` + `caminho_rel_habilidade`) é informado, caminha
    ///   e opera estritamente por descritor confinado (`C5-06`), remove apenas os arquivos
    ///   autorizados + `.nucleo-habilidade.json`, preserva órfãos da pessoa, apaga a pasta só se
    ///   ficar vazia e limpa projeções/enlaces gerenciados em `diretorios_adaptadores` (`C5-31.2`);
    /// - remove a linha de `habilidades_instaladas`, enfileira `habilidade.alterada` em
    ///   `eventos_outbox` e grava auditoria em `eventos.db`.
    pub async fn desinstalar_habilidade_limpa(
        &self,
        ctx: &ContextoAutorizacaoC5,
        id: &str,
        ator_pessoa: &str,
        alvo_disco: Option<AlvoDiscoHabilidade<'_>>,
        diretorios_adaptadores: &[PathBuf],
        agora_s: i64,
    ) -> Result<ResultadoDesinstalacaoHabilidade, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let ator_ok = validar_identificador_simples(ator_pessoa, "ator_pessoa", 128)?;

        let (removida, plano, disco) = tx_imediata!(
            &self.pool_nucleo,
            "desinstalar_habilidade_limpa",
            async |conn| {
                let linha: Option<LinhaHabilidadeInstalada> = sqlx::query_as(
                    "SELECT id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, \
                            versao, terceiro, licenca_spdx, licenca_aceite_por, licenca_aceite_em, \
                            autor_origem, origem_url, commit_sha, caminho_no_pacote, ligada, \
                            tem_scripts, manifesto_sha256, arquivos_sha256_json, instalada_por, \
                            instalada_em, atualizada_em \
                       FROM habilidades_instaladas \
                      WHERE id = ?1",
                )
                .bind(id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler habilidade desinstalar", e))?;

                let Some(row) = linha else {
                    return Err(ErroC5::nao_encontrado(
                        "habilidade.nao_encontrada",
                        "Habilidade não encontrada.",
                    ));
                };
                let hab = row.tentar_converter()?;
                let operador_area = match hab.camada {
                    CamadaHabilidade::Area | CamadaHabilidade::Pasta => {
                        if !ctx.autorizado_no_s22 {
                            return Err(ErroC5::proibido(
                                "acesso.no_fora_s22",
                                "Remoção de habilidade de área exige autorização S-22 no nó.",
                            ));
                        }
                        if let Some(ref area) = hab.area_id {
                            let papel_real =
                                verificar_acesso_area_na_tx(conn, ctx, &ator_ok, area, true)
                                    .await?;
                            papel_real != PapelArea::SomenteLeitura
                        } else {
                            false
                        }
                    }
                    CamadaHabilidade::Pessoal | CamadaHabilidade::Fabrica => false,
                };

                if hab.camada == CamadaHabilidade::Pasta
                    && let Some(ref pasta_rel) = hab.pasta_rel
                    && classificar_caminho_relativo(pasta_rel)?
                        == ClassificacaoCaminho::ExecucaoAutomatica
                {
                    validar_autorizacao_c5(ctx, TipoOperacaoC5::Nivel3Administrativa, false, true)
                        .map_err(|_| {
                            ErroC5::proibido(
                                "habilidade.execucao_automatica_requer_nivel3",
                                "Desinstalação em pasta de execução automática (C5-07.4) exige administrador humano, aparelho admin (CM-13) e confirmação Nível 3 (CM-27).",
                            )
                        })?;
                }

                let plano = planejar_desinstalacao_habilidade(
                    &hab.como_registro_autoritativo(),
                    &ator_ok,
                    ctx.papel_conta,
                    ctx.tipo_ator,
                    ctx.escopo_aparelho,
                    operador_area,
                    ctx.nivel3_confirmado,
                )?;

                let disco = if let Some(alvo) = alvo_disco {
                    Some(executar_desinstalacao_habilidade_disco(
                        alvo.raiz_confinamento,
                        alvo.caminho_rel_habilidade,
                        &plano,
                        diretorios_adaptadores,
                    )?)
                } else {
                    None
                };

                sqlx::query("DELETE FROM habilidades_instaladas WHERE id = ?1")
                    .bind(id)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("remover habilidade", e))?;

                let _ = enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: hab.area_id.clone().unwrap_or_default(),
                        pessoa: ator_ok.clone(),
                        nome: "habilidade.alterada".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "id": hab.id,
                            "slug": hab.slug,
                            "camada": camada_habilidade_str(hab.camada),
                            "acao": "remover",
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;

                Ok((hab, plano, disco))
            },
        )?;

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "habilidade".to_owned(),
                acao: "remover".to_owned(),
                pessoa: ator_ok,
                area_id: removida.area_id.clone().unwrap_or_default(),
                alvo: removida.slug.clone(),
                motivo: String::new(),
                resultado: "removida".to_owned(),
                detalhes: json!({
                    "habilidade_id": removida.id,
                    "arquivos_removidos_qtd": disco.as_ref().map(|d| d.arquivos_removidos.len()).unwrap_or(0),
                    "orfaos_preservados_qtd": disco.as_ref().map(|d| d.orfaos_preservados.len()).unwrap_or(0),
                }),
                criado_em: agora_s,
            })
            .await?;

        Ok(ResultadoDesinstalacaoHabilidade {
            habilidade_removida: removida,
            plano,
            disco,
        })
    }

    /// Remove habilidade no banco (atalho compatível sem limpeza de diretório em disco; delega
    /// integralmente para [`Self::desinstalar_habilidade_limpa`]).
    pub async fn remover_habilidade(
        &self,
        ctx: &ContextoAutorizacaoC5,
        id: &str,
        ator_pessoa: &str,
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        let _ = self
            .desinstalar_habilidade_limpa(ctx, id, ator_pessoa, None, &[], agora_s)
            .await?;
        Ok(())
    }

    /// Remove sessões de quarentena consumidas ou vencidas (`expira_em <= agora_s`, `C5-34.2`) em
    /// transação `BEGIN IMMEDIATE` (com PRAGMAs), sem expirar sessões recém-abertas de terceiros.
    pub async fn limpar_quarentenas_expiradas(&self, agora_s: i64) -> Result<u64, ErroC5> {
        tx_imediata!(
            &self.pool_nucleo,
            "limpar_quarentenas_expiradas",
            async |conn| {
                let res = sqlx::query(
                    "DELETE FROM habilidades_quarentena \
                      WHERE consumido_em IS NOT NULL OR expira_em <= ?1",
                )
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("limpar_quarentenas_expiradas", e))?;
                Ok(res.rows_affected())
            },
        )
    }

    // ---------------------------------------------------------------------
    // 6. Ditado (`ditado_config`) e Glossário (`ditado_glossario`, C5-35..38)
    // ---------------------------------------------------------------------

    /// Consulta segura `GET /api/v1/config/ditado` (`C5-38.3`): **nunca** devolve valor da chave
    /// externa em claro (apenas `chave_configurada: bool` e referência opaca `origem_chave`).
    pub async fn obter_config_ditado(
        &self,
        modelo_local_disponivel: bool,
        endpoint_externo: Option<&str>,
    ) -> Result<RespostaGetConfigDitado, ErroC5> {
        let linha: Option<LinhaDitadoConfig> = sqlx::query_as(
            "SELECT modo, idioma_padrao, provedor_externo, chave_ref, ociosidade_min, etag \
               FROM ditado_config \
              WHERE id = 1",
        )
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("obter_config_ditado", e))?;

        let row = match linha {
            Some(r) => r,
            None => {
                tx_imediata!(&self.pool_nucleo, "seed_ditado_config", async |conn| {
                    garantir_ditado_config_inicial(conn).await
                })?;
                sqlx::query_as(
                    "SELECT modo, idioma_padrao, provedor_externo, chave_ref, ociosidade_min, etag \
                       FROM ditado_config \
                      WHERE id = 1",
                )
                .fetch_one(&self.pool_nucleo)
                .await
                .map_err(|e| mapear_erro_sqlx("reler_config_ditado", e))?
            }
        };

        let modo = parsear_modo_ditado(&row.modo)?;
        let chave_configurada = row.chave_ref.as_deref().is_some_and(|s| !s.is_empty());
        let motor_efetivo = selecionar_motor_ditado(
            modo,
            chave_configurada,
            endpoint_externo,
            modelo_local_disponivel,
        )
        .ok();

        Ok(RespostaGetConfigDitado {
            modo,
            motor_efetivo,
            idioma_padrao: row.idioma_padrao,
            modelo_local_disponivel,
            provedor_externo: row.provedor_externo,
            chave_configurada,
            origem_chave: row.chave_ref,
            ociosidade_min: i64_para_u32(row.ociosidade_min, "ociosidade_min")?,
            etag: row.etag,
        })
    }

    /// Atualiza `ditado_config` com concorrência otimista real (`etag_base` → `409`) em
    /// `BEGIN IMMEDIATE`, exigindo Nível 3 administrativo e teste prévio da nova chave (`DIT-08`).
    /// Nunca persiste chave em claro em `ditado_config` (somente `chave_ref` de cofre).
    #[allow(clippy::too_many_arguments)]
    pub async fn atualizar_config_ditado(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_ator: &str,
        pedido: &PedidoAtualizarConfigDitado,
        teste_chave_externa_ok: Option<bool>,
        nova_chave_ref: Option<&str>,
        modelo_local: Option<&str>,
        modelo_local_disponivel: bool,
        agora_s: i64,
    ) -> Result<RespostaGetConfigDitado, ErroC5> {
        let novo_etag = format!("\"ditado-{}\"", gerar_token_csprng_hex(16)?);
        let modelo_local_opt = modelo_local.map(str::to_owned);
        let nova_ref_opt = nova_chave_ref.map(str::trim).map(str::to_owned);

        let resposta = tx_imediata!(&self.pool_nucleo, "atualizar_config_ditado", async |conn| {
            garantir_ditado_config_inicial(conn).await?;

            let atual: LinhaDitadoConfig = sqlx::query_as(
                "SELECT modo, idioma_padrao, provedor_externo, chave_ref, ociosidade_min, etag \
                       FROM ditado_config \
                      WHERE id = 1",
            )
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("ler ditado_config", e))?;

            let validada = validar_atualizacao_config_ditado(
                ctx,
                pedido,
                &atual.etag,
                teste_chave_externa_ok,
            )?;

            let chave_ref_final = if validada.alterar_chave_cofre {
                let Some(ref_str) = nova_ref_opt.as_deref().filter(|s| !s.is_empty()) else {
                    return Err(ErroC5::invalido(
                        "ditado.chave_ref_obrigatoria",
                        "A chave externa deve ser salva no cofre HKDF e referenciada via cofre://, pass:// ou op://.",
                    ));
                };
                let esquema_ok = ref_str.starts_with("cofre://")
                    || ref_str.starts_with("pass://")
                    || ref_str.starts_with("op://");
                if !esquema_ok || contem_controle_ou_m73(ref_str) {
                    return Err(ErroC5::invalido(
                        "ditado.chave_ref_invalida",
                        "chave_ref de ditado deve ser uma referência de cofre válida (nunca segredo em claro).",
                    ));
                }
                if let Some(claro) = pedido.nova_chave_externa.as_deref()
                    && igualdade_tempo_constante(ref_str.as_bytes(), claro.as_bytes())
                {
                    return Err(ErroC5::invalido(
                        "ditado.chave_em_claro_proibida",
                        "ditado_config nunca pode gravar o valor em claro da chave externa.",
                    ));
                }
                Some(ref_str.to_owned())
            } else if validada.remover_chave_cofre {
                None
            } else {
                atual.chave_ref
            };

            let upd = sqlx::query(
                "UPDATE ditado_config \
                        SET modo = ?1, idioma_padrao = ?2, provedor_externo = ?3, \
                            chave_ref = ?4, modelo_local = COALESCE(?5, modelo_local), \
                            ociosidade_min = ?6, etag = ?7, atualizado_em = ?8 \
                      WHERE id = 1 AND etag = ?9",
            )
            .bind(modo_ditado_str(validada.modo))
            .bind(&validada.idioma_padrao)
            .bind(&validada.provedor_externo)
            .bind(&chave_ref_final)
            .bind(&modelo_local_opt)
            .bind(i64::from(validada.ociosidade_min))
            .bind(&novo_etag)
            .bind(agora_s)
            .bind(&atual.etag)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("cas atualizar ditado_config", e))?;

            if upd.rows_affected() != 1 {
                return Err(ErroC5::conflito(
                    "ditado.conflito_versao",
                    "Configuração de ditado foi alterada concorrentemente.",
                ));
            }

            let chave_configurada = chave_ref_final.as_deref().is_some_and(|s| !s.is_empty());
            let motor_efetivo = selecionar_motor_ditado(
                validada.modo,
                chave_configurada,
                validada.endpoint_externo.as_deref(),
                modelo_local_disponivel,
            )
            .ok();

            Ok(RespostaGetConfigDitado {
                modo: validada.modo,
                motor_efetivo,
                idioma_padrao: validada.idioma_padrao,
                modelo_local_disponivel,
                provedor_externo: validada.provedor_externo,
                chave_configurada,
                origem_chave: chave_ref_final,
                ociosidade_min: validada.ociosidade_min,
                etag: novo_etag,
            })
        },)?;

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "ditado".to_owned(),
                acao: "atualizar_config".to_owned(),
                pessoa: pessoa_ator.to_owned(),
                area_id: String::new(),
                alvo: "ditado_config".to_owned(),
                motivo: String::new(),
                resultado: "ok".to_owned(),
                detalhes: json!({
                    "modo": modo_ditado_str(resposta.modo),
                    "idioma_padrao": resposta.idioma_padrao,
                    "chave_configurada": resposta.chave_configurada,
                    "ociosidade_min": resposta.ociosidade_min,
                }),
                criado_em: agora_s,
            })
            .await?;

        Ok(resposta)
    }

    fn resolver_escopo_id_glossario(
        escopo: EscopoGlossario,
        area_id: Option<&str>,
        pessoa: &str,
    ) -> Result<String, ErroC5> {
        match escopo {
            EscopoGlossario::Global => Ok("_".to_owned()),
            EscopoGlossario::Area => {
                let Some(area) = area_id else {
                    return Err(ErroC5::invalido(
                        "ditado.glossario_area_obrigatoria",
                        "Escopo 'area' do glossário exige area_id.",
                    ));
                };
                validar_id_area(area)?;
                Ok(area.to_owned())
            }
            EscopoGlossario::Pessoa => validar_identificador_simples(pessoa, "pessoa", 128),
        }
    }

    /// Adiciona termo ao `ditado_glossario` em `BEGIN IMMEDIATE` enforcando atomicamente o teto
    /// de `100` termos por `(escopo, escopo_id)` (`422 ditado.glossario_cheio`, `C5-37`) e
    /// validando acesso real em `areas` + `areas_membros` + `politica_acesso` quando `escopo == Area`.
    #[allow(clippy::too_many_arguments)]
    pub async fn adicionar_termo_glossario(
        &self,
        ctx: &ContextoAutorizacaoC5,
        escopo: EscopoGlossario,
        area_id: Option<&str>,
        pessoa_atual: &str,
        termo_canonico: &str,
        variacoes: &[String],
        agora_s: i64,
    ) -> Result<TermoGlossario, ErroC5> {
        let dono_opt = (escopo == EscopoGlossario::Pessoa).then_some(pessoa_atual);
        validar_permissao_glossario(ctx, escopo, pessoa_atual, dono_opt, true)?;
        let escopo_id = Self::resolver_escopo_id_glossario(escopo, area_id, pessoa_atual)?;
        let criado_por = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;

        tx_imediata!(
            &self.pool_nucleo,
            "adicionar_termo_glossario",
            async |conn| {
                if escopo == EscopoGlossario::Area {
                    let papel_real =
                        verificar_acesso_area_na_tx(conn, ctx, &criado_por, &escopo_id, true)
                            .await?;
                    let mut ctx_real = ctx.clone();
                    ctx_real.papel_area = Some(papel_real);
                    validar_permissao_glossario(&ctx_real, escopo, &criado_por, None, true)?;
                }

                let total_i64: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM ditado_glossario WHERE escopo = ?1 AND escopo_id = ?2",
                )
                .bind(escopo_glossario_str(escopo))
                .bind(&escopo_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("contar ditado_glossario", e))?;
                let total = i64_para_usize(total_i64, "total_glossario")?;

                let validado = validar_termo_glossario(termo_canonico, variacoes, total, true)?;
                let variacoes_json = serde_json::to_string(&validado.variacoes).map_err(|_| {
                    ErroC5::interno(
                        "ditado.serializacao_variacoes",
                        "Falha ao serializar variações do glossário.",
                    )
                })?;
                let id = format!("gls_{}", gerar_token_csprng_hex(16)?);

                sqlx::query(
                    "INSERT INTO ditado_glossario \
                     (id, escopo, escopo_id, termo_canonico, termo_normalizado, variacoes_json, \
                      criado_por, criado_em, atualizado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
                )
                .bind(&id)
                .bind(escopo_glossario_str(escopo))
                .bind(&escopo_id)
                .bind(&validado.termo_canonico)
                .bind(&validado.termo_normalizado)
                .bind(&variacoes_json)
                .bind(&criado_por)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(|e| {
                    let mapeado = mapear_erro_sqlx("inserir ditado_glossario", e);
                    if mapeado.codigo == "banco.duplicado" {
                        ErroC5::conflito(
                            "ditado.glossario_duplicado",
                            "Já existe um termo equivalente neste escopo do glossário.",
                        )
                    } else {
                        mapeado
                    }
                })?;

                Ok(TermoGlossario {
                    id,
                    escopo,
                    escopo_id,
                    termo_canonico: validado.termo_canonico,
                    termo_normalizado: validado.termo_normalizado,
                    variacoes: validado.variacoes,
                })
            },
        )
    }

    /// Edita termo existente em `ditado_glossario` validando `C5-04` antes de qualquer `SELECT`
    /// (zero oráculo `404`) e conferindo `areas` + `areas_membros` + `politica_acesso` contra o
    /// `escopo_id` real do termo (`C5-37.1`, anti-IDOR entre áreas).
    pub async fn editar_termo_glossario(
        &self,
        ctx: &ContextoAutorizacaoC5,
        termo_id: &str,
        pessoa_atual: &str,
        termo_canonico: &str,
        variacoes: &[String],
        agora_s: i64,
    ) -> Result<TermoGlossario, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;

        tx_imediata!(&self.pool_nucleo, "editar_termo_glossario", async |conn| {
            let linha: Option<LinhaDitadoGlossario> = sqlx::query_as(
                "SELECT id, escopo, escopo_id, termo_canonico, termo_normalizado, variacoes_json \
                       FROM ditado_glossario \
                      WHERE id = ?1",
            )
            .bind(termo_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("ler termo glossario", e))?;

            let Some(row) = linha else {
                return Err(ErroC5::nao_encontrado(
                    "ditado.glossario_nao_encontrado",
                    "Termo do glossário não encontrado.",
                ));
            };
            let atual = row.tentar_converter()?;
            let mut ctx_real = ctx.clone();
            if atual.escopo == EscopoGlossario::Area {
                let papel_real =
                    verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, &atual.escopo_id, true)
                        .await?;
                ctx_real.papel_area = Some(papel_real);
            }
            let dono_opt =
                (atual.escopo == EscopoGlossario::Pessoa).then_some(atual.escopo_id.as_str());
            validar_permissao_glossario(&ctx_real, atual.escopo, &pessoa_ok, dono_opt, true)?;

            let validado = validar_termo_glossario(termo_canonico, variacoes, 0, false)?;
            let variacoes_json = serde_json::to_string(&validado.variacoes).map_err(|_| {
                ErroC5::interno(
                    "ditado.serializacao_variacoes",
                    "Falha ao serializar variações do glossário.",
                )
            })?;

            sqlx::query(
                "UPDATE ditado_glossario \
                        SET termo_canonico = ?1, termo_normalizado = ?2, variacoes_json = ?3, \
                            atualizado_em = ?4 \
                      WHERE id = ?5",
            )
            .bind(&validado.termo_canonico)
            .bind(&validado.termo_normalizado)
            .bind(&variacoes_json)
            .bind(agora_s)
            .bind(termo_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| {
                let mapeado = mapear_erro_sqlx("atualizar ditado_glossario", e);
                if mapeado.codigo == "banco.duplicado" {
                    ErroC5::conflito(
                        "ditado.glossario_duplicado",
                        "Já existe um termo equivalente neste escopo do glossário.",
                    )
                } else {
                    mapeado
                }
            })?;

            Ok(TermoGlossario {
                id: atual.id,
                escopo: atual.escopo,
                escopo_id: atual.escopo_id,
                termo_canonico: validado.termo_canonico,
                termo_normalizado: validado.termo_normalizado,
                variacoes: validado.variacoes,
            })
        })
    }

    /// Remove termo existente em `ditado_glossario` validando `C5-04` antes de qualquer `SELECT`
    /// (zero oráculo `404`) e conferindo `areas` + `areas_membros` + `politica_acesso` contra o
    /// `escopo_id` real do termo (`C5-37.1`, anti-IDOR entre áreas).
    pub async fn remover_termo_glossario(
        &self,
        ctx: &ContextoAutorizacaoC5,
        termo_id: &str,
        pessoa_atual: &str,
    ) -> Result<(), ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;

        tx_imediata!(&self.pool_nucleo, "remover_termo_glossario", async |conn| {
            let linha: Option<LinhaDitadoGlossario> = sqlx::query_as(
                "SELECT id, escopo, escopo_id, termo_canonico, termo_normalizado, variacoes_json \
                       FROM ditado_glossario \
                      WHERE id = ?1",
            )
            .bind(termo_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("ler termo remover", e))?;

            let Some(row) = linha else {
                return Err(ErroC5::nao_encontrado(
                    "ditado.glossario_nao_encontrado",
                    "Termo do glossário não encontrado.",
                ));
            };
            let atual = row.tentar_converter()?;
            let mut ctx_real = ctx.clone();
            if atual.escopo == EscopoGlossario::Area {
                let papel_real =
                    verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, &atual.escopo_id, true)
                        .await?;
                ctx_real.papel_area = Some(papel_real);
            }
            let dono_opt =
                (atual.escopo == EscopoGlossario::Pessoa).then_some(atual.escopo_id.as_str());
            validar_permissao_glossario(&ctx_real, atual.escopo, &pessoa_ok, dono_opt, true)?;

            sqlx::query("DELETE FROM ditado_glossario WHERE id = ?1")
                .bind(termo_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("remover ditado_glossario", e))?;
            Ok(())
        })
    }

    /// Lista termos de um escopo de `ditado_glossario` validando permissão de leitura (`C5-37`)
    /// e acesso real em `areas` + `areas_membros` + `politica_acesso` quando `escopo == Area`.
    pub async fn listar_glossario_escopo(
        &self,
        ctx: &ContextoAutorizacaoC5,
        escopo: EscopoGlossario,
        area_id: Option<&str>,
        pessoa_atual: &str,
        dono_escopo_pessoa: Option<&str>,
    ) -> Result<Vec<TermoGlossario>, ErroC5> {
        validar_permissao_glossario(ctx, escopo, pessoa_atual, dono_escopo_pessoa, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        let pessoa_chave = dono_escopo_pessoa.unwrap_or(&pessoa_ok);
        let escopo_id = Self::resolver_escopo_id_glossario(escopo, area_id, pessoa_chave)?;

        tx_imediata!(&self.pool_nucleo, "listar_glossario_escopo", async |conn| {
            if escopo == EscopoGlossario::Area {
                let _ =
                    verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, &escopo_id, false).await?;
            }
            Self::carregar_termos_escopo_na_tx(conn, escopo, &escopo_id).await
        },)
    }

    async fn carregar_termos_escopo_na_tx(
        conn: &mut SqliteConnection,
        escopo: EscopoGlossario,
        escopo_id: &str,
    ) -> Result<Vec<TermoGlossario>, ErroC5> {
        let linhas: Vec<LinhaDitadoGlossario> = sqlx::query_as(
            "SELECT id, escopo, escopo_id, termo_canonico, termo_normalizado, variacoes_json \
               FROM ditado_glossario \
              WHERE escopo = ?1 AND escopo_id = ?2 \
              ORDER BY criado_em ASC, id ASC",
        )
        .bind(escopo_glossario_str(escopo))
        .bind(escopo_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlx("carregar_termos_escopo", e))?;

        linhas
            .into_iter()
            .map(LinhaDitadoGlossario::tentar_converter)
            .collect()
    }

    /// Resolve a união cumulativa de `ditado_glossario` na ordem `pessoa -> area -> global`
    /// com teto efetivo de `100` termos (`C5-37.3`), impondo `C5-04` e acesso real à área
    /// (`areas` + `areas_membros` + `politica_acesso`) quando `area_id` for informada.
    pub async fn resolver_glossario_cumulativo(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa: &str,
        area_id: Option<&str>,
    ) -> Result<Vec<TermoGlossario>, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Leitura, area_id.is_some(), false)?;
        let pessoa_ok = validar_identificador_simples(pessoa, "pessoa", 128)?;
        if let Some(area) = area_id {
            validar_id_area(area)?;
        }

        tx_imediata!(
            &self.pool_nucleo,
            "resolver_glossario_cumulativo",
            async |conn| {
                if let Some(area) = area_id {
                    let _ = verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, area, false).await?;
                }
                let termos_pessoa =
                    Self::carregar_termos_escopo_na_tx(conn, EscopoGlossario::Pessoa, &pessoa_ok)
                        .await?;
                let termos_area = if let Some(area) = area_id {
                    Self::carregar_termos_escopo_na_tx(conn, EscopoGlossario::Area, area).await?
                } else {
                    Vec::new()
                };
                let termos_global =
                    Self::carregar_termos_escopo_na_tx(conn, EscopoGlossario::Global, "_").await?;

                Ok(resolver_glossario_efetivo(
                    &termos_pessoa,
                    &termos_area,
                    &termos_global,
                ))
            },
        )
    }

    // ---------------------------------------------------------------------
    // 7. Cofres externos/locais, Chaves e Pedidos `pedir_chave` (`C5-39..43`)
    // ---------------------------------------------------------------------

    /// Cadastra um cofre em `cofres_externos` (`C5-39`, `C5-40`):
    /// - `pessoal`: titular + reautenticação (`C5-04.1.5`, permitido em aparelho `operacao`);
    /// - `restrito` / `time`: Nível 3 administrativo;
    /// - Provedor externo exige teste prévio (`teste_provedor_ok == Some(true)` → `502` sem salvar)
    ///   e cifra a credencial via `crates/fundacao::cofre` (`v2` HKDF-AES-256-GCM);
    /// - Enforça teto atômico de `20` cofres restritos em `BEGIN IMMEDIATE` (`422 cofre.limite_restritos`).
    #[allow(clippy::too_many_arguments)]
    pub async fn criar_cofre(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        reauth_titular_ok: bool,
        cofre_hkdf: &Cofre,
        pedido: &PedidoCriarCofre,
        teste_provedor_ok: Option<bool>,
        agora_s: i64,
    ) -> Result<CofreMetadados, ErroC5> {
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        let eh_pessoal = pedido.escopo == EscopoCofreC5::Pessoal;
        validar_autorizacao_mutacao_cofre_ou_chave(
            ctx,
            eh_pessoal,
            eh_pessoal.then_some(pessoa_ok.as_str()),
            &pessoa_ok,
            reauth_titular_ok,
        )?;

        let nome_ok = validar_identificador_simples(&pedido.nome, "cofre.nome", 64)?;
        let dono_pessoa = eh_pessoal.then(|| pessoa_ok.clone());
        let cofre_id = format!("cfr_{}", gerar_token_csprng_hex(16)?);
        let etag = format!("\"cfr-{}\"", gerar_token_csprng_hex(16)?);

        let (credencial_enc, estado, ultimo_teste_em) = match pedido.provedor {
            ProvedorCofre::LocalHkdf => (None, EstadoCofreC5::Ativo, Some(agora_s)),
            ProvedorCofre::ProtonPass
            | ProvedorCofre::OnePassword
            | ProvedorCofre::LastPass
            | ProvedorCofre::Bitwarden => {
                let Some(cred) = pedido.credencial.as_deref() else {
                    return Err(ErroC5::invalido(
                        "cofre.credencial_obrigatoria",
                        "Cofre externo exige credencial válida.",
                    ));
                };
                validar_valor_segredo(cred)?;
                if teste_provedor_ok != Some(true) {
                    return Err(ErroC5::gateway_ruim(
                        "cofre.teste_falhou",
                        "Falha ao autenticar no provedor externo de cofre; nenhum dado foi salvo.",
                    ));
                }
                let escopo_cifra =
                    escopo_hkdf_cofre(pedido.escopo, dono_pessoa.as_deref(), &cofre_id);
                let cifrada = cofre_hkdf
                    .cifrar_no_escopo(&escopo_cifra, cred)
                    .map_err(|_| {
                        ErroC5::indisponivel(
                            "cofre.chave_mestra_indisponivel",
                            "Chave mestra HKDF indisponível para cifrar credencial do cofre.",
                        )
                    })?;
                (Some(cifrada), EstadoCofreC5::Ativo, Some(agora_s))
            }
        };

        let cofres_visiveis_json =
            serde_json::to_string(&pedido.cofres_visiveis).map_err(|_| {
                ErroC5::interno(
                    "cofre.serializacao_visiveis",
                    "Falha ao serializar cofres visíveis.",
                )
            })?;

        let mut acessos_limpos = Vec::new();
        for p in &pedido.lista_acesso {
            let limpo = validar_identificador_simples(p, "lista_acesso", 128)?;
            if !acessos_limpos.contains(&limpo) {
                acessos_limpos.push(limpo);
            }
        }
        acessos_limpos.sort();
        let acessos_para_tx = acessos_limpos.clone();
        let visiveis_clone = pedido.cofres_visiveis.clone();
        let eh_admin = ctx.papel_conta.eh_administrador();

        let criado = tx_imediata!(&self.pool_nucleo, "criar_cofre", async |conn| {
            if pedido.escopo == EscopoCofreC5::Restrito {
                let qtd_restritos_i64: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM cofres_externos WHERE escopo = 'restrito'",
                )
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("contar cofres restritos", e))?;
                let qtd_restritos = i64_para_usize(qtd_restritos_i64, "qtd_restritos")?;
                if qtd_restritos >= MAX_COFRES_RESTRITOS {
                    return Err(ErroC5::improprio(
                        "cofre.limite_restritos",
                        "Limite máximo de 20 cofres restritos por instalação atingido.",
                    ));
                }
            }

            sqlx::query(
                "INSERT INTO cofres_externos \
                 (id, nome, provedor, escopo, dono_pessoa, prioridade, credencial_enc, estado, \
                  cofres_visiveis_json, ultimo_teste_em, ultimo_erro_sanitizado, criado_por, \
                  criado_em, atualizado_em, etag) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11, ?12, ?12, ?13)",
            )
            .bind(&cofre_id)
            .bind(&nome_ok)
            .bind(pedido.provedor.as_str())
            .bind(pedido.escopo.as_str())
            .bind(&dono_pessoa)
            .bind(pedido.prioridade)
            .bind(&credencial_enc)
            .bind(estado.as_str())
            .bind(&cofres_visiveis_json)
            .bind(ultimo_teste_em)
            .bind(&pessoa_ok)
            .bind(agora_s)
            .bind(&etag)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("inserir cofres_externos", e))?;

            for membro in &acessos_para_tx {
                sqlx::query(
                    "INSERT INTO cofres_acessos (cofre_id, pessoa, adicionado_por, adicionado_em) \
                     VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
                )
                .bind(&cofre_id)
                .bind(membro)
                .bind(&pessoa_ok)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("inserir cofres_acessos", e))?;
            }

            let criado = CofreMetadados {
                id: cofre_id,
                nome: nome_ok,
                provedor: pedido.provedor,
                escopo: pedido.escopo,
                dono_pessoa,
                prioridade: pedido.prioridade,
                estado,
                cofres_visiveis: visiveis_clone,
                ultimo_teste_em,
                ultimo_erro_sanitizado: None,
                lista_acesso: eh_admin.then_some(acessos_para_tx),
                etag,
                criado_em: agora_s,
                atualizado_em: agora_s,
            };

            let _ = enfileirar_evento_outbox_na_tx(
                conn,
                &NovoEventoConsumoC5 {
                    sessao_id: String::new(),
                    no_id: String::new(),
                    area_id: String::new(),
                    pessoa: pessoa_ok.clone(),
                    nome: "cofre.alterado".to_owned(),
                    hora: String::new(),
                    envelope: json!({
                        "cofre_id": criado.id,
                        "escopo": criado.escopo.as_str(),
                        "estado": criado.estado.as_str(),
                    }),
                    criado_em: agora_s,
                },
            )
            .await?;

            Ok(criado)
        })?;

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "cofre".to_owned(),
                acao: "criar".to_owned(),
                pessoa: pessoa_atual.to_owned(),
                area_id: String::new(),
                alvo: criado.id.clone(),
                motivo: String::new(),
                resultado: "ativo".to_owned(),
                detalhes: json!({
                    "escopo": criado.escopo.as_str(),
                    "provedor": criado.provedor.as_str(),
                }),
                criado_em: agora_s,
            })
            .await?;

        Ok(criado)
    }

    /// Lista cofres visíveis para a pessoa na ordem de resolução `pessoal -> restritos -> time`
    /// (`C5-40.3`, `C5-42.2`), **nunca** devolvendo credenciais e ocultando `lista_acesso` de não-admins.
    pub async fn listar_cofres_visiveis(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
    ) -> Result<Vec<CofreMetadados>, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Leitura, false, false)?;
        let eh_admin = ctx.papel_conta.eh_administrador();

        let linhas: Vec<LinhaCofreExterno> = if eh_admin {
            sqlx::query_as(
                "SELECT id, nome, provedor, escopo, dono_pessoa, prioridade, estado, \
                        cofres_visiveis_json, ultimo_teste_em, ultimo_erro_sanitizado, \
                        etag, criado_em, atualizado_em \
                   FROM cofres_externos \
                  WHERE (escopo = 'pessoal' AND dono_pessoa = ?1) \
                     OR escopo IN ('restrito', 'time') \
                  ORDER BY CASE escopo WHEN 'pessoal' THEN 0 WHEN 'restrito' THEN 1 ELSE 2 END ASC, \
                           prioridade ASC, id ASC",
            )
            .bind(pessoa_atual)
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlx("listar_cofres_visiveis admin", e))?
        } else {
            sqlx::query_as(
                "SELECT c.id, c.nome, c.provedor, c.escopo, c.dono_pessoa, c.prioridade, c.estado, \
                        c.cofres_visiveis_json, c.ultimo_teste_em, c.ultimo_erro_sanitizado, \
                        c.etag, c.criado_em, c.atualizado_em \
                   FROM cofres_externos c \
                  WHERE (c.escopo = 'pessoal' AND lower(c.dono_pessoa) = lower(?1)) \
                     OR (c.escopo = 'time' AND ( \
                            NOT EXISTS (SELECT 1 FROM cofres_acessos a WHERE a.cofre_id = c.id) \
                            OR EXISTS (SELECT 1 FROM cofres_acessos a WHERE a.cofre_id = c.id AND lower(a.pessoa) = lower(?1)) \
                        )) \
                     OR (c.escopo = 'restrito' AND EXISTS ( \
                            SELECT 1 FROM cofres_acessos a \
                             WHERE a.cofre_id = c.id AND lower(a.pessoa) = lower(?1))) \
                  ORDER BY CASE c.escopo WHEN 'pessoal' THEN 0 WHEN 'restrito' THEN 1 ELSE 2 END ASC, \
                           c.prioridade ASC, c.id ASC",
            )
            .bind(pessoa_atual)
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlx("listar_cofres_visiveis membro", e))?
        };

        let mut saida = Vec::with_capacity(linhas.len());
        for row in linhas {
            let lista_acesso = if eh_admin {
                let pessoas: Vec<String> = sqlx::query_scalar(
                    "SELECT pessoa FROM cofres_acessos WHERE cofre_id = ?1 ORDER BY pessoa ASC",
                )
                .bind(&row.id)
                .fetch_all(&self.pool_nucleo)
                .await
                .map_err(|e| mapear_erro_sqlx("listar acessos cofre", e))?;
                Some(pessoas)
            } else {
                None
            };
            saida.push(row.tentar_converter(lista_acesso)?);
        }
        Ok(saida)
    }

    /// Remove cofre (`DELETE /api/v1/conexoes/cofres/{id}`, `C5-40.4`): valida `C5-04` antes de
    /// qualquer `SELECT` (zero oráculo `404`) e recusa com **`409 cofre.tem_chaves`**
    /// (`detalhes.chaves_qtd`) se houver chaves apontando para o cofre.
    pub async fn remover_cofre(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        reauth_titular_ok: bool,
        cofre_id: &str,
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;

        let escopo_rem = tx_imediata!(&self.pool_nucleo, "remover_cofre", async |conn| {
            let linha: Option<LinhaCofreExterno> = sqlx::query_as(
                "SELECT id, nome, provedor, escopo, dono_pessoa, prioridade, estado, \
                            cofres_visiveis_json, ultimo_teste_em, ultimo_erro_sanitizado, \
                            etag, criado_em, atualizado_em \
                       FROM cofres_externos \
                      WHERE id = ?1",
            )
            .bind(cofre_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("ler cofre remover", e))?;

            let Some(row) = linha else {
                return Err(ErroC5::nao_encontrado(
                    "cofre.nao_encontrado",
                    "Cofre não encontrado.",
                ));
            };
            let escopo = EscopoCofreC5::parsear(&row.escopo)?;
            let eh_pessoal = escopo == EscopoCofreC5::Pessoal;
            validar_autorizacao_mutacao_cofre_ou_chave(
                ctx,
                eh_pessoal,
                row.dono_pessoa.as_deref(),
                &pessoa_ok,
                reauth_titular_ok,
            )?;

            let chaves_qtd: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM chaves_cofre WHERE cofre_id = ?1")
                    .bind(cofre_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("contar chaves cofre", e))?;

            if chaves_qtd > 0 {
                return Err(ErroC5::conflito(
                    "cofre.tem_chaves",
                    "Não é possível remover o cofre enquanto houver chaves associadas.",
                )
                .com_detalhes(json!({ "chaves_qtd": chaves_qtd })));
            }

            sqlx::query("DELETE FROM cofres_externos WHERE id = ?1")
                .bind(cofre_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| {
                    let m = mapear_erro_sqlx("deletar cofre", e);
                    if m.codigo == "banco.integridade_referencial" {
                        ErroC5::conflito(
                            "cofre.tem_chaves",
                            "Não é possível remover o cofre enquanto houver chaves associadas.",
                        )
                    } else {
                        m
                    }
                })?;

            Ok(escopo)
        })?;

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "cofre".to_owned(),
                acao: "remover".to_owned(),
                pessoa: pessoa_ok,
                area_id: String::new(),
                alvo: cofre_id.to_owned(),
                motivo: String::new(),
                resultado: "removido".to_owned(),
                detalhes: json!({ "escopo": escopo_rem.as_str() }),
                criado_em: agora_s,
            })
            .await?;

        Ok(())
    }

    /// Rotaciona credencial de cofre externo (`PUT /cofres/{id}/credencial`, `C5-40.2`):
    /// valida `C5-04` antes de qualquer teste/lookup (zero oráculo `404`), exige teste prévio
    /// (`502` sem gravar se falhar), CAS por `etag_base` (`409`) e cifra HKDF-v2.
    #[allow(clippy::too_many_arguments)]
    pub async fn rotacionar_credencial_cofre(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        reauth_titular_ok: bool,
        cofre_hkdf: &Cofre,
        cofre_id: &str,
        nova_credencial: &str,
        etag_base: &str,
        teste_provedor_ok: bool,
        agora_s: i64,
    ) -> Result<CofreMetadados, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        validar_valor_segredo(nova_credencial)?;
        if !teste_provedor_ok {
            return Err(ErroC5::gateway_ruim(
                "cofre.teste_falhou",
                "Falha ao validar nova credencial no provedor externo; nenhuma alteração gravada.",
            ));
        }
        let novo_etag = format!("\"cfr-{}\"", gerar_token_csprng_hex(16)?);
        let eh_admin = ctx.papel_conta.eh_administrador();

        let atualizado = tx_imediata!(
            &self.pool_nucleo,
            "rotacionar_credencial_cofre",
            async |conn| {
                let linha: Option<LinhaCofreExterno> = sqlx::query_as(
                    "SELECT id, nome, provedor, escopo, dono_pessoa, prioridade, estado, \
                            cofres_visiveis_json, ultimo_teste_em, ultimo_erro_sanitizado, \
                            etag, criado_em, atualizado_em \
                       FROM cofres_externos \
                      WHERE id = ?1",
                )
                .bind(cofre_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler cofre rotacionar", e))?;

                let Some(row) = linha else {
                    return Err(ErroC5::nao_encontrado(
                        "cofre.nao_encontrado",
                        "Cofre não encontrado.",
                    ));
                };
                let escopo = EscopoCofreC5::parsear(&row.escopo)?;
                let provedor = ProvedorCofre::parsear(&row.provedor)?;
                if provedor == ProvedorCofre::LocalHkdf {
                    return Err(ErroC5::invalido(
                        "cofre.provedor_local_sem_credencial",
                        "Cofre local HKDF não possui credencial externa para rotação.",
                    ));
                }
                validar_autorizacao_mutacao_cofre_ou_chave(
                    ctx,
                    escopo == EscopoCofreC5::Pessoal,
                    row.dono_pessoa.as_deref(),
                    &pessoa_ok,
                    reauth_titular_ok,
                )?;
                if !igualdade_tempo_constante(
                    etag_base.trim().as_bytes(),
                    row.etag.trim().as_bytes(),
                ) {
                    return Err(ErroC5::conflito(
                        "cofre.conflito_versao",
                        "Cofre foi alterado concorrentemente.",
                    )
                    .com_detalhes(json!({ "etag_atual": row.etag })));
                }

                let escopo_cifra = escopo_hkdf_cofre(escopo, row.dono_pessoa.as_deref(), &row.id);
                let cred_enc = cofre_hkdf
                    .cifrar_no_escopo(&escopo_cifra, nova_credencial)
                    .map_err(|_| {
                        ErroC5::indisponivel(
                            "cofre.chave_mestra_indisponivel",
                            "Chave mestra HKDF indisponível para cifrar credencial.",
                        )
                    })?;

                let upd = sqlx::query(
                    "UPDATE cofres_externos \
                        SET credencial_enc = ?1, estado = 'ativo', ultimo_teste_em = ?2, \
                            ultimo_erro_sanitizado = NULL, etag = ?3, atualizado_em = ?2 \
                      WHERE id = ?4 AND etag = ?5",
                )
                .bind(&cred_enc)
                .bind(agora_s)
                .bind(&novo_etag)
                .bind(cofre_id)
                .bind(&row.etag)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("cas rotacionar credencial cofre", e))?;
                if upd.rows_affected() != 1 {
                    return Err(ErroC5::conflito(
                        "cofre.conflito_versao",
                        "Cofre foi alterado concorrentemente.",
                    ));
                }

                let lista_acesso = if eh_admin {
                    let pessoas: Vec<String> = sqlx::query_scalar(
                        "SELECT pessoa FROM cofres_acessos WHERE cofre_id = ?1 ORDER BY pessoa ASC",
                    )
                    .bind(cofre_id)
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("listar acessos cofre", e))?;
                    Some(pessoas)
                } else {
                    None
                };

                let mut meta = row.tentar_converter(lista_acesso)?;
                meta.estado = EstadoCofreC5::Ativo;
                meta.ultimo_teste_em = Some(agora_s);
                meta.ultimo_erro_sanitizado = None;
                meta.etag = novo_etag;
                meta.atualizado_em = agora_s;
                Ok(meta)
            },
        )?;

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "cofre".to_owned(),
                acao: "rotacionar_credencial".to_owned(),
                pessoa: pessoa_ok,
                area_id: String::new(),
                alvo: cofre_id.to_owned(),
                motivo: String::new(),
                resultado: "ativo".to_owned(),
                detalhes: json!({ "escopo": atualizado.escopo.as_str() }),
                criado_em: agora_s,
            })
            .await?;

        Ok(atualizado)
    }

    /// Edita metadados (`nome`, `cofres_visiveis`) e/ou rotaciona a credencial cifrada em HKDF-v2
    /// de um cofre (`PATCH /conexoes/cofres/{id}`), com validação `C5-04`, prova de titular ou
    /// Nível 3, e CAS por `etag_base` (`409`).
    #[allow(clippy::too_many_arguments)]
    pub async fn atualizar_cofre(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        reauth_titular_ok: bool,
        cofre_hkdf: &Cofre,
        cofre_id: &str,
        novo_nome: Option<&str>,
        novos_cofres_visiveis: Option<&[String]>,
        nova_credencial: Option<&str>,
        etag_base: &str,
        agora_s: i64,
    ) -> Result<CofreMetadados, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        if novo_nome.is_none() && novos_cofres_visiveis.is_none() && nova_credencial.is_none() {
            return Err(ErroC5::invalido(
                "cofre.edicao_vazia",
                "Informe ao menos um campo para atualizar o cofre.",
            ));
        }
        let nome_ok = match novo_nome {
            Some(n) => {
                let limpo = n.trim();
                if limpo.is_empty() || limpo.chars().count() > 64 {
                    return Err(ErroC5::invalido(
                        "cofre.nome_invalido",
                        "Nome do cofre deve ter entre 1 e 64 caracteres.",
                    ));
                }
                Some(limpo.to_owned())
            }
            None => None,
        };
        if let Some(cred) = nova_credencial {
            validar_valor_segredo(cred)?;
        }
        let visiveis_json_novo = match novos_cofres_visiveis {
            Some(v) => Some(serde_json::to_string(v).map_err(|_| {
                ErroC5::invalido("cofre.cofres_visiveis_invalido", "cofres_visiveis inválido.")
            })?),
            None => None,
        };
        let novo_etag = format!("\"cfr-{}\"", gerar_token_csprng_hex(16)?);
        let eh_admin = ctx.papel_conta.eh_administrador();
        let trocou_credencial = nova_credencial.is_some();

        let atualizado = tx_imediata!(&self.pool_nucleo, "atualizar_cofre", async |conn| {
            let linha: Option<LinhaCofreExterno> = sqlx::query_as(
                "SELECT id, nome, provedor, escopo, dono_pessoa, prioridade, estado, \
                        cofres_visiveis_json, ultimo_teste_em, ultimo_erro_sanitizado, \
                        etag, criado_em, atualizado_em \
                   FROM cofres_externos \
                  WHERE id = ?1",
            )
            .bind(cofre_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("ler cofre editar", e))?;

            let Some(row) = linha else {
                return Err(ErroC5::nao_encontrado(
                    "cofre.nao_encontrado",
                    "Cofre não encontrado.",
                ));
            };
            let escopo = EscopoCofreC5::parsear(&row.escopo)?;
            let provedor = ProvedorCofre::parsear(&row.provedor)?;
            if provedor == ProvedorCofre::LocalHkdf && nova_credencial.is_some() {
                return Err(ErroC5::invalido(
                    "cofre.provedor_local_sem_credencial",
                    "Cofre local HKDF não possui credencial externa para rotação.",
                ));
            }
            if provedor == ProvedorCofre::LocalHkdf
                && novos_cofres_visiveis.is_some_and(|v| !v.is_empty())
            {
                return Err(ErroC5::invalido(
                    "cofre.cofres_visiveis_local",
                    "Cofre local HKDF não usa lista de cofres visíveis.",
                ));
            }
            validar_autorizacao_mutacao_cofre_ou_chave(
                ctx,
                escopo == EscopoCofreC5::Pessoal,
                row.dono_pessoa.as_deref(),
                &pessoa_ok,
                reauth_titular_ok,
            )?;
            if !igualdade_tempo_constante(etag_base.trim().as_bytes(), row.etag.trim().as_bytes()) {
                return Err(ErroC5::conflito(
                    "cofre.conflito_versao",
                    "Cofre foi alterado concorrentemente.",
                )
                .com_detalhes(json!({ "etag_atual": row.etag })));
            }

            let nome_final = nome_ok.clone().unwrap_or_else(|| row.nome.clone());
            let visiveis_json_final = visiveis_json_novo
                .clone()
                .unwrap_or_else(|| row.cofres_visiveis_json.clone());

            let upd = if let Some(cred) = nova_credencial {
                let escopo_cifra = escopo_hkdf_cofre(escopo, row.dono_pessoa.as_deref(), &row.id);
                let cred_enc = cofre_hkdf
                    .cifrar_no_escopo(&escopo_cifra, cred)
                    .map_err(|_| {
                        ErroC5::indisponivel(
                            "cofre.chave_mestra_indisponivel",
                            "Chave mestra HKDF indisponível para cifrar credencial.",
                        )
                    })?;
                sqlx::query(
                    "UPDATE cofres_externos \
                        SET nome = ?1, cofres_visiveis_json = ?2, credencial_enc = ?3, \
                            estado = 'nao_testado', ultimo_erro_sanitizado = NULL, \
                            etag = ?4, atualizado_em = ?5 \
                      WHERE id = ?6 AND etag = ?7",
                )
                .bind(&nome_final)
                .bind(&visiveis_json_final)
                .bind(&cred_enc)
                .bind(&novo_etag)
                .bind(agora_s)
                .bind(cofre_id)
                .bind(&row.etag)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("cas atualizar cofre com credencial", e))?
            } else {
                sqlx::query(
                    "UPDATE cofres_externos \
                        SET nome = ?1, cofres_visiveis_json = ?2, etag = ?3, atualizado_em = ?4 \
                      WHERE id = ?5 AND etag = ?6",
                )
                .bind(&nome_final)
                .bind(&visiveis_json_final)
                .bind(&novo_etag)
                .bind(agora_s)
                .bind(cofre_id)
                .bind(&row.etag)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("cas atualizar cofre", e))?
            };
            if upd.rows_affected() != 1 {
                return Err(ErroC5::conflito(
                    "cofre.conflito_versao",
                    "Cofre foi alterado concorrentemente.",
                ));
            }

            let lista_acesso = if eh_admin {
                let pessoas: Vec<String> = sqlx::query_scalar(
                    "SELECT pessoa FROM cofres_acessos WHERE cofre_id = ?1 ORDER BY pessoa ASC",
                )
                .bind(cofre_id)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("listar acessos cofre", e))?;
                Some(pessoas)
            } else {
                None
            };

            let mut meta = row.tentar_converter(lista_acesso)?;
            meta.nome = nome_final;
            if let Some(vis) = novos_cofres_visiveis {
                meta.cofres_visiveis = vis.to_vec();
            }
            if trocou_credencial {
                meta.estado = EstadoCofreC5::NaoTestado;
                meta.ultimo_erro_sanitizado = None;
            }
            meta.etag = novo_etag;
            meta.atualizado_em = agora_s;
            Ok(meta)
        })?;

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "cofre".to_owned(),
                acao: "editar".to_owned(),
                pessoa: pessoa_ok,
                area_id: String::new(),
                alvo: cofre_id.to_owned(),
                motivo: String::new(),
                resultado: "ok".to_owned(),
                detalhes: json!({
                    "escopo": atualizado.escopo.as_str(),
                    "trocou_credencial": trocou_credencial,
                }),
                criado_em: agora_s,
            })
            .await?;

        Ok(atualizado)
    }

    /// Grava o resultado de `POST /conexoes/cofres/{id}/testar` (`C5:531`): `estado` (`ativo` ou
    /// `erro`), `ultimo_teste_em` e `ultimo_erro_sanitizado`. Autoriza como o handler (`C5-04`):
    /// cofre `pessoal` só o próprio titular; `restrito`/`time` só administrador. Testar não é
    /// edição: não troca `etag` (não invalida o CAS de quem está editando o cofre) nem mexe em
    /// credencial. A falha grava só um texto fixo, nunca o erro do provedor (pode trazer segredo).
    pub async fn marcar_teste_cofre(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        cofre_id: &str,
        ok: bool,
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        self.marcar_teste_cofre_com_detalhe(ctx, pessoa_atual, cofre_id, ok, None, agora_s)
            .await
    }

    /// Grava o resultado do teste do cofre com resumo sanitizado opcional em caso de erro.
    pub async fn marcar_teste_cofre_com_detalhe(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        cofre_id: &str,
        ok: bool,
        detalhe_erro: Option<&str>,
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        let id_ok = validar_identificador_simples(cofre_id, "cofre_id", 128)?;
        let eh_admin = ctx.papel_conta.eh_administrador();
        let erro_limpo = detalhe_erro
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| crate::texto::cortar_chars(s, 220, true));
        let (estado, erro_sanitizado): (&str, Option<&str>) = if ok {
            ("ativo", None)
        } else {
            (
                "erro",
                Some(erro_limpo.as_deref().unwrap_or("Falha no teste do cofre.")),
            )
        };

        let escopo = tx_imediata!(&self.pool_nucleo, "marcar_teste_cofre", async |conn| {
            let linha: Option<(String, Option<String>)> =
                sqlx::query_as("SELECT escopo, dono_pessoa FROM cofres_externos WHERE id = ?1")
                    .bind(&id_ok)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("ler cofre marcar teste", e))?;
            let Some((escopo_txt, dono)) = linha else {
                return Err(ErroC5::nao_encontrado(
                    "cofre.nao_encontrado",
                    "Cofre não encontrado.",
                ));
            };
            let escopo = EscopoCofreC5::parsear(&escopo_txt)?;
            if escopo == EscopoCofreC5::Pessoal {
                let titular_ok = dono
                    .as_deref()
                    .is_some_and(|d| igualdade_tempo_constante(d.as_bytes(), pessoa_ok.as_bytes()));
                if !titular_ok {
                    return Err(ErroC5::proibido(
                        "cofre.acesso_negado",
                        "Só o titular testa o próprio cofre pessoal.",
                    ));
                }
            } else if !eh_admin {
                return Err(ErroC5::proibido(
                    "cofre.acesso_negado",
                    "Só um administrador testa cofre restrito ou do time.",
                ));
            }
            let upd = sqlx::query(
                "UPDATE cofres_externos \
                    SET estado = ?1, ultimo_teste_em = ?2, ultimo_erro_sanitizado = ?3, \
                        atualizado_em = ?2 \
                  WHERE id = ?4",
            )
            .bind(estado)
            .bind(agora_s)
            .bind(erro_sanitizado)
            .bind(&id_ok)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("gravar teste cofre", e))?;
            if upd.rows_affected() != 1 {
                return Err(ErroC5::nao_encontrado(
                    "cofre.nao_encontrado",
                    "Cofre não encontrado.",
                ));
            }
            Ok(escopo)
        })?;

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "cofre".to_owned(),
                acao: "testar".to_owned(),
                pessoa: pessoa_ok,
                area_id: String::new(),
                alvo: id_ok,
                motivo: String::new(),
                resultado: estado.to_owned(),
                detalhes: json!({ "escopo": escopo.as_str() }),
                criado_em: agora_s,
            })
            .await?;
        Ok(())
    }

    /// Atualiza lista de acesso e prioridade de um cofre restrito/time (`PUT /cofres/{id}/acessos`),
    /// exigindo Nível 3 administrativo, barrando estritamente mutação de cofre `pessoal` (`C5-40.1`)
    /// e enforçando CAS por `etag_base` (`409`).
    #[allow(clippy::too_many_arguments)]
    pub async fn atualizar_acessos_cofre(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        cofre_id: &str,
        lista_acesso: &[String],
        nova_prioridade: Option<i64>,
        etag_base: &str,
        agora_s: i64,
    ) -> Result<CofreMetadados, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Nivel3Administrativa, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        let mut acessos_limpos = Vec::new();
        for p in lista_acesso {
            let limpo = validar_identificador_simples(p, "lista_acesso", 128)?;
            if !acessos_limpos.contains(&limpo) {
                acessos_limpos.push(limpo);
            }
        }
        acessos_limpos.sort();
        let novo_etag = format!("\"cfr-{}\"", gerar_token_csprng_hex(16)?);

        tx_imediata!(&self.pool_nucleo, "atualizar_acessos_cofre", async |conn| {
            let linha: Option<LinhaCofreExterno> = sqlx::query_as(
                "SELECT id, nome, provedor, escopo, dono_pessoa, prioridade, estado, \
                            cofres_visiveis_json, ultimo_teste_em, ultimo_erro_sanitizado, \
                            etag, criado_em, atualizado_em \
                       FROM cofres_externos \
                      WHERE id = ?1",
            )
            .bind(cofre_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("ler cofre acessos", e))?;

            let Some(row) = linha else {
                return Err(ErroC5::nao_encontrado(
                    "cofre.nao_encontrado",
                    "Cofre não encontrado.",
                ));
            };
            let escopo = EscopoCofreC5::parsear(&row.escopo)?;
            if escopo == EscopoCofreC5::Pessoal {
                return Err(ErroC5::proibido(
                    "cofre.pessoal_nao_compartilhavel",
                    "Cofre pessoal pertence exclusivamente ao titular e não pode ser compartilhado ou alterado por administradores (C5-40.1).",
                ));
            }
            if !igualdade_tempo_constante(etag_base.trim().as_bytes(), row.etag.trim().as_bytes()) {
                return Err(ErroC5::conflito(
                    "cofre.conflito_versao",
                    "Cofre foi alterado concorrentemente.",
                )
                .com_detalhes(json!({ "etag_atual": row.etag })));
            }
            let prio_final = nova_prioridade.unwrap_or(row.prioridade);

            let upd = sqlx::query(
                "UPDATE cofres_externos \
                        SET prioridade = ?1, etag = ?2, atualizado_em = ?3 \
                      WHERE id = ?4 AND etag = ?5",
            )
            .bind(prio_final)
            .bind(&novo_etag)
            .bind(agora_s)
            .bind(cofre_id)
            .bind(&row.etag)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("cas atualizar acessos cofre", e))?;
            if upd.rows_affected() != 1 {
                return Err(ErroC5::conflito(
                    "cofre.conflito_versao",
                    "Cofre foi alterado concorrentemente.",
                ));
            }

            sqlx::query("DELETE FROM cofres_acessos WHERE cofre_id = ?1")
                .bind(cofre_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("limpar cofres_acessos", e))?;

            for membro in &acessos_limpos {
                sqlx::query(
                    "INSERT INTO cofres_acessos (cofre_id, pessoa, adicionado_por, adicionado_em) \
                         VALUES (?1, ?2, ?3, ?4)",
                )
                .bind(cofre_id)
                .bind(membro)
                .bind(&pessoa_ok)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("inserir cofres_acessos", e))?;
            }

            let mut meta = row.tentar_converter(Some(acessos_limpos))?;
            meta.prioridade = prio_final;
            meta.etag = novo_etag;
            meta.atualizado_em = agora_s;
            Ok(meta)
        })
    }

    /// Remove uma chave de `chaves_cofre` (`DELETE /conexoes/chaves/{id}`, `C5-41.3`, `EP10-11`),
    /// validando `C5-04` antes de qualquer `SELECT` (zero oráculo `404`).
    pub async fn remover_chave_cofre(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        reauth_titular_ok: bool,
        chave_id: &str,
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;

        let removida = tx_imediata!(&self.pool_nucleo, "remover_chave_cofre", async |conn| {
            let linha: Option<LinhaChaveMetadados> = sqlx::query_as(
                "SELECT id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, tipo, uso, \
                            alvos_json, area_id, campos_meta_json, sufixo_mascarado, servico, \
                            finalidade, expira_em, criado_por, criado_em, rotacionado_em, etag \
                       FROM chaves_cofre \
                      WHERE id = ?1",
            )
            .bind(chave_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("ler chave remover", e))?;

            let Some(row) = linha else {
                return Err(ErroC5::nao_encontrado(
                    "chave.nao_encontrada",
                    "Chave não encontrada.",
                ));
            };
            let meta = row.tentar_converter()?;
            let eh_pessoal = meta.escopo == EscopoChaveC5::Pessoal;
            validar_autorizacao_mutacao_cofre_ou_chave(
                ctx,
                eh_pessoal,
                eh_pessoal.then_some(meta.dono_ou_app_id.as_str()),
                &pessoa_ok,
                reauth_titular_ok,
            )?;

            sqlx::query("DELETE FROM chaves_cofre WHERE id = ?1")
                    .bind(chave_id)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| {
                        let m = mapear_erro_sqlx("remover chaves_cofre", e);
                        if m.codigo == "banco.integridade_referencial" {
                            ErroC5::conflito(
                                "chave.referenciada",
                                "Chave está referenciada por uma conta dependente e não pode ser removida.",
                            )
                        } else {
                            m
                        }
                    })?;
            Ok(meta)
        },)?;

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "chave".to_owned(),
                acao: "remover".to_owned(),
                pessoa: pessoa_ok,
                area_id: String::new(),
                alvo: removida.nome,
                motivo: String::new(),
                resultado: "removida".to_owned(),
                detalhes: json!({
                    "chave_id": removida.id,
                    "cofre_id": removida.cofre_id,
                    "escopo": removida.escopo.as_str(),
                }),
                criado_em: agora_s,
            })
            .await?;

        Ok(())
    }

    /// Quando o cofre destino é `proton_pass`, aceita tanto referência `pass://…` quanto um
    /// segredo cru: neste caso cria o item customizado diretamente no Proton Pass (via stdin,
    /// fora de transação SQLite) e devolve a referência canônica `pass://…` para persistir no
    /// CorpPane no lugar do segredo cru.
    async fn preparar_valor_cofre_proton(
        &self,
        cofre_hkdf: &Cofre,
        cofre_id: &str,
        nome_chave: &str,
        servico: &str,
        finalidade: &str,
        valor_cru: &str,
    ) -> Result<Option<ReferenciaProtonPass>, ErroC5> {
        let provedor_opt: Option<String> =
            sqlx::query_scalar("SELECT provedor FROM cofres_externos WHERE id = ?1")
                .bind(cofre_id)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|e| mapear_erro_sqlx("ler provedor cofre", e))?;
        let Some(provedor_str) = provedor_opt else {
            return Err(ErroC5::nao_encontrado(
                "cofre.nao_encontrado",
                "Cofre destino não encontrado.",
            ));
        };
        if provedor_str != "proton_pass" {
            return Ok(None);
        }
        let aparado = valor_cru.trim();
        if aparado.starts_with("pass://") {
            return Ok(Some(ReferenciaProtonPass::parsear(aparado)?));
        }
        let (_prov, cred, visiveis) = self
            .ler_credencial_cofre_externo(cofre_hkdf, cofre_id)
            .await?;
        let titulo = if servico.trim().is_empty() {
            nome_chave.to_owned()
        } else {
            format!("{nome_chave} ({})", servico.trim())
        };
        let nota = if finalidade.trim().is_empty() {
            format!("Chave {nome_chave} criada pelo CorpPane.")
        } else {
            format!("Chave {nome_chave} (CorpPane): {}", finalidade.trim())
        };
        let ref_criada = self
            .resolvedor_externo
            .criar_item_proton(
                cred.as_str(),
                &visiveis,
                &titulo,
                "secret",
                valor_cru,
                &nota,
            )
            .await?;
        Ok(Some(ref_criada))
    }

    /// Grava uma nova chave cifrada via HKDF-v2 em `chaves_cofre` (`C5-41`).
    pub async fn salvar_chave_cofre(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        reauth_titular_ok: bool,
        cofre_hkdf: &Cofre,
        pedido: &PedidoSalvarChave,
        agora_s: i64,
    ) -> Result<ChaveMetadados, ErroC5> {
        self.salvar_chave_cofre_com_opcoes(
            ctx,
            pessoa_atual,
            reauth_titular_ok,
            cofre_hkdf,
            pedido,
            &OpcoesSalvarChaveExtras::default(),
            agora_s,
        )
        .await
    }

    /// Grava uma nova chave cifrada com `tipo`, `uso`, `alvos` e `campos` compostos opcionais na
    /// mesma transação atômica (1 confirmação de passkey, migração 124).
    #[allow(clippy::too_many_arguments)]
    pub async fn salvar_chave_cofre_com_opcoes(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        reauth_titular_ok: bool,
        cofre_hkdf: &Cofre,
        pedido: &PedidoSalvarChave,
        extras: &OpcoesSalvarChaveExtras,
        agora_s: i64,
    ) -> Result<ChaveMetadados, ErroC5> {
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        let nome_ok = validar_nome_chave(&pedido.nome)?;
        let valor_principal = Zeroizing::new(escolher_valor_principal(&pedido.valor, &extras.campos));
        validar_valor_segredo(&valor_principal)?;

        let tipo_efetivo = extras.tipo.unwrap_or(TipoItemCofre::Api);
        let uso_efetivo = extras.uso.unwrap_or(UsoItemCofre::Intermediado);
        if tipo_efetivo == TipoItemCofre::Senha && uso_efetivo == UsoItemCofre::Processo {
            return Err(ErroC5::invalido(
                "chave.senha_nao_vai_a_processo",
                "Senha de site só pode ser usada no navegador (uso = intermediado).",
            ));
        }
        let mut alvos_norm: Vec<String> = Vec::new();
        if let Some(ref raw_alvos) = extras.alvos {
            if raw_alvos.len() > MAX_ALVOS_ITEM_COFRE {
                return Err(ErroC5::invalido(
                    "chave.alvos_excesso",
                    format!("No máximo {MAX_ALVOS_ITEM_COFRE} alvos permitidos."),
                ));
            }
            for a in raw_alvos {
                let norm = normalizar_alvo_cofre(a)?;
                if !alvos_norm.contains(&norm) {
                    alvos_norm.push(norm);
                }
            }
            alvos_norm.sort();
        }
        let alvos_json = serde_json::to_string(&alvos_norm).unwrap_or_else(|_| "[]".to_owned());

        let dono_ou_app_id = match pedido.escopo {
            EscopoChaveC5::Pessoal => pedido
                .dono_ou_app_id
                .clone()
                .unwrap_or_else(|| pessoa_ok.clone()),
            EscopoChaveC5::Restrito => pedido.cofre_id.clone(),
            EscopoChaveC5::Time => "_".to_owned(),
            EscopoChaveC5::App => {
                let Some(app) = pedido
                    .dono_ou_app_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != "_")
                else {
                    return Err(ErroC5::invalido(
                        "chave.app_obrigatorio",
                        "Chave de escopo app exige identificador de aplicativo.",
                    ));
                };
                app.to_owned()
            }
        };

        let eh_pessoal = pedido.escopo == EscopoChaveC5::Pessoal;
        validar_autorizacao_mutacao_cofre_ou_chave(
            ctx,
            eh_pessoal,
            eh_pessoal.then_some(dono_ou_app_id.as_str()),
            &pessoa_ok,
            reauth_titular_ok,
        )?;

        // Pré-checa conflito de nome antes de criar item externo no Proton Pass (evita órfão).
        let ja_existe: Option<String> = sqlx::query_scalar(
            "SELECT id FROM chaves_cofre \
              WHERE nome = ?1 AND escopo = ?2 AND dono_ou_app_id = ?3",
        )
        .bind(&nome_ok)
        .bind(pedido.escopo.as_str())
        .bind(&dono_ou_app_id)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("checar duplicidade chaves_cofre", e))?;
        if ja_existe.is_some() {
            return Err(ErroC5::conflito(
                "chave.ja_existe",
                "Já existe uma chave com este nome neste escopo.",
            ));
        }

        let ref_proton = self
            .preparar_valor_cofre_proton(
                cofre_hkdf,
                &pedido.cofre_id,
                &nome_ok,
                &pedido.servico,
                &pedido.finalidade,
                &valor_principal,
            )
            .await?;
        let valor_para_cifrar = ref_proton
            .as_ref()
            .map(ReferenciaProtonPass::canonica);
        let valor_efetivo = valor_para_cifrar
            .as_deref()
            .unwrap_or(valor_principal.as_str());

        let escopo_cifra = escopo_hkdf_chave(pedido.escopo, &dono_ou_app_id);
        let valor_enc = cofre_hkdf
            .cifrar_no_escopo(&escopo_cifra, valor_efetivo)
            .map_err(|_| {
                ErroC5::indisponivel(
                    "cofre.chave_mestra_indisponivel",
                    "Chave mestra HKDF indisponível para cifrar segredo.",
                )
            })?;
        let sufixo_padrao = calcular_sufixo_mascarado(&valor_principal);
        let chave_id = format!("chv_{}", gerar_token_csprng_hex(16)?);
        let etag = format!("\"chv-{}\"", gerar_token_csprng_hex(16)?);
        let defs_padrao = if extras.definicoes_campos.is_empty() {
            campos_padrao_para_tipo(tipo_efetivo)
        } else {
            extras.definicoes_campos.clone()
        };

        let salva = tx_imediata!(&self.pool_nucleo, "salvar_chave_cofre", async |conn| {
            let provedor_opt: Option<String> =
                sqlx::query_scalar("SELECT provedor FROM cofres_externos WHERE id = ?1")
                    .bind(&pedido.cofre_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("ler provedor cofre", e))?;

            let Some(provedor_str) = provedor_opt else {
                return Err(ErroC5::nao_encontrado(
                    "cofre.nao_encontrado",
                    "Cofre destino não encontrado.",
                ));
            };
            let provedor = ProvedorCofre::parsear(&provedor_str)?;
            let (tipo_valor, sufixo_mascarado) = if provedor == ProvedorCofre::LocalHkdf {
                (TipoValorChave::SecretoLocal, sufixo_padrao.clone())
            } else if provedor == ProvedorCofre::ProtonPass {
                let ref_p = match ref_proton.as_ref() {
                    Some(r) => r.clone(),
                    None => ReferenciaProtonPass::parsear(&valor_principal)?,
                };
                (TipoValorChave::ReferenciaExterna, ref_p.sufixo_mascarado())
            } else {
                (TipoValorChave::ReferenciaExterna, sufixo_padrao.clone())
            };

            let (campos_enc, campos_meta_json, campos_metas) = preparar_campos_cifrados(
                cofre_hkdf,
                &escopo_cifra,
                provedor,
                &extras.campos,
                &defs_padrao,
            )?;

            sqlx::query(
                "INSERT INTO chaves_cofre \
                     (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc, \
                      sufixo_mascarado, servico, finalidade, expira_em, criado_por, criado_em, \
                      rotacionado_em, etag, tipo, uso, alvos_json, campos_enc, campos_meta_json) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13, ?14, \
                             ?15, ?16, ?17, ?18, ?19)",
            )
            .bind(&chave_id)
            .bind(&nome_ok)
            .bind(pedido.escopo.as_str())
            .bind(&dono_ou_app_id)
            .bind(&pedido.cofre_id)
            .bind(tipo_valor.as_str())
            .bind(&valor_enc)
            .bind(&sufixo_mascarado)
            .bind(&pedido.servico)
            .bind(&pedido.finalidade)
            .bind(pedido.expira_em)
            .bind(&pessoa_ok)
            .bind(agora_s)
            .bind(&etag)
            .bind(tipo_efetivo.as_str())
            .bind(uso_efetivo.as_str())
            .bind(&alvos_json)
            .bind(&campos_enc)
            .bind(&campos_meta_json)
            .execute(&mut *conn)
            .await
            .map_err(|e| {
                let m = mapear_erro_sqlx("inserir chaves_cofre", e);
                if m.codigo == "banco.duplicado" {
                    ErroC5::conflito(
                        "chave.ja_existe",
                        "Já existe uma chave com este nome neste escopo.",
                    )
                } else {
                    m
                }
            })?;

            Ok(ChaveMetadados {
                id: chave_id,
                nome: nome_ok,
                escopo: pedido.escopo,
                dono_ou_app_id,
                cofre_id: pedido.cofre_id.clone(),
                tipo_valor,
                tipo: tipo_efetivo,
                uso: uso_efetivo,
                alvos: alvos_norm,
                area_id: None,
                campos: campos_metas,
                sufixo_mascarado,
                servico: pedido.servico.clone(),
                finalidade: pedido.finalidade.clone(),
                expira_em: pedido.expira_em,
                criado_por: pessoa_ok,
                criado_em: agora_s,
                rotacionado_em: agora_s,
                etag,
            })
        })?;

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "chave".to_owned(),
                acao: "salvar".to_owned(),
                pessoa: pessoa_atual.to_owned(),
                area_id: String::new(),
                alvo: salva.nome.clone(),
                motivo: String::new(),
                resultado: "salva".to_owned(),
                detalhes: json!({
                    "chave_id": salva.id,
                    "cofre_id": salva.cofre_id,
                    "escopo": salva.escopo.as_str(),
                }),
                criado_em: agora_s,
            })
            .await?;

        Ok(salva)
    }

    /// Conferência barata, sem gravar e sem prova, de [`Self::rotacionar_valor_chave`]: chave
    /// existe, cofre local, `etag_base` igual e nenhum dependente que quebraria. O handler roda
    /// antes de pedir a confirmação (não gasta a prova num pedido que vai falhar); a rotação repete
    /// tudo dentro da transação.
    pub async fn conferir_troca_valor_chave(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        cas: &CasChave<'_>,
    ) -> Result<ChaveMetadados, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        let eh_admin = ctx.papel_conta.eh_administrador();
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlx("conferir troca chave", e))?;
        let meta = ler_chave_meta_na_conexao(&mut conn, cas.chave_id).await?;
        conferir_troca_na_conexao(&mut conn, &meta, cas.etag_base, &pessoa_ok, eh_admin).await?;
        Ok(meta)
    }

    /// Troca o valor de uma chave existente (`PUT /conexoes/chaves/{id}` com `valor`, `C5:537`):
    /// `C5-04` antes de qualquer `SELECT`, prova pelo escopo da chave (`pessoal` → titular;
    /// demais → Nível 3), CAS por `etag_base` (`409 chave.conflito_versao`), cifra HKDF-v2 no
    /// escopo da própria chave. Na mesma transação: `valor_enc`, `sufixo_mascarado`,
    /// `rotacionado_em` e `etag` novos, ou nada. O `id` não muda. A auditoria não leva valor.
    pub async fn rotacionar_valor_chave(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        reauth_titular_ok: bool,
        cofre_hkdf: &Cofre,
        novo_valor: &str,
        cas: &CasChave<'_>,
    ) -> Result<ChaveMetadados, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        validar_valor_segredo(novo_valor)?;
        let eh_admin = ctx.papel_conta.eh_administrador();
        let novo_etag = format!("\"chv-{}\"", gerar_token_csprng_hex(16)?);
        let agora_s = cas.agora_s;

        // Pré-valida chave/autorização/CAS fora da transação de escrita para criar item no Proton
        // Pass sem segurar lock SQLite.
        let mut conn_pre = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlx("pre-ler chave rotacao", e))?;
        let meta_pre = ler_chave_meta_na_conexao(&mut conn_pre, cas.chave_id).await?;
        let eh_pessoal_pre = meta_pre.escopo == EscopoChaveC5::Pessoal;
        validar_autorizacao_mutacao_cofre_ou_chave(
            ctx,
            eh_pessoal_pre,
            eh_pessoal_pre.then_some(meta_pre.dono_ou_app_id.as_str()),
            &pessoa_ok,
            reauth_titular_ok,
        )?;
        conferir_troca_na_conexao(&mut conn_pre, &meta_pre, cas.etag_base, &pessoa_ok, eh_admin)
            .await?;
        drop(conn_pre);

        let ref_proton = self
            .preparar_valor_cofre_proton(
                cofre_hkdf,
                &meta_pre.cofre_id,
                &meta_pre.nome,
                &meta_pre.servico,
                &meta_pre.finalidade,
                novo_valor,
            )
            .await?;
        let valor_canonico = ref_proton.as_ref().map(ReferenciaProtonPass::canonica);
        let valor_efetivo = valor_canonico.as_deref().unwrap_or(novo_valor);
        let sufixo = ref_proton
            .as_ref()
            .map(ReferenciaProtonPass::sufixo_mascarado)
            .unwrap_or_else(|| calcular_sufixo_mascarado(novo_valor));

        let trocada = tx_imediata!(&self.pool_nucleo, "rotacionar_valor_chave", async |conn| {
            let mut meta = ler_chave_meta_na_conexao(conn, cas.chave_id).await?;
            let eh_pessoal = meta.escopo == EscopoChaveC5::Pessoal;
            validar_autorizacao_mutacao_cofre_ou_chave(
                ctx,
                eh_pessoal,
                eh_pessoal.then_some(meta.dono_ou_app_id.as_str()),
                &pessoa_ok,
                reauth_titular_ok,
            )?;
            conferir_troca_na_conexao(conn, &meta, cas.etag_base, &pessoa_ok, eh_admin).await?;

            let escopo_cifra = escopo_hkdf_chave(meta.escopo, &meta.dono_ou_app_id);
            let valor_enc = cofre_hkdf
                .cifrar_no_escopo(&escopo_cifra, valor_efetivo)
                .map_err(|_| {
                    ErroC5::indisponivel(
                        "cofre.chave_mestra_indisponivel",
                        "Chave mestra HKDF indisponível para cifrar segredo.",
                    )
                })?;
            let upd = sqlx::query(
                "UPDATE chaves_cofre \
                    SET valor_enc = ?1, sufixo_mascarado = ?2, rotacionado_em = ?3, etag = ?4 \
                  WHERE id = ?5 AND etag = ?6",
            )
            .bind(&valor_enc)
            .bind(&sufixo)
            .bind(agora_s)
            .bind(&novo_etag)
            .bind(&meta.id)
            .bind(&meta.etag)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("cas rotacionar valor chave", e))?;
            if upd.rows_affected() != 1 {
                return Err(ErroC5::conflito(
                    "chave.conflito_versao",
                    "A chave mudou desde que foi lida.",
                ));
            }
            meta.sufixo_mascarado = sufixo;
            meta.rotacionado_em = agora_s;
            meta.etag = novo_etag;
            Ok(meta)
        })?;

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "chave".to_owned(),
                acao: "rotacionar".to_owned(),
                pessoa: pessoa_ok,
                area_id: String::new(),
                alvo: trocada.nome.clone(),
                motivo: String::new(),
                resultado: "rotacionada".to_owned(),
                detalhes: json!({
                    "chave_id": trocada.id,
                    "cofre_id": trocada.cofre_id,
                    "escopo": trocada.escopo.as_str(),
                }),
                criado_em: agora_s,
            })
            .await?;

        Ok(trocada)
    }

    /// Conferência barata, sem gravar e sem prova, de [`Self::mover_chave_cofre`] (ver
    /// `planejar_mover_na_conexao`). Devolve o plano: o handler escolhe a prova por ele.
    pub async fn conferir_mover_chave(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        pedido: &PedidoMoverChave<'_>,
    ) -> Result<PlanoMoverChave, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        let eh_admin = ctx.papel_conta.eh_administrador();
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlx("conferir mover chave", e))?;
        let meta = ler_chave_meta_na_conexao(&mut conn, pedido.cas.chave_id).await?;
        planejar_mover_na_conexao(&mut conn, &meta, pedido, &pessoa_ok, eh_admin).await
    }

    /// Move uma chave para outro cofre local (`PUT /conexoes/chaves/{id}` com `cofre_id`,
    /// `C5:537`). Numa transação só: abre o valor no escopo antigo (em `Zeroizing`, zerado ao
    /// sair), cifra de novo no escopo do destino e troca `escopo`, `dono_ou_app_id` (`restrito ⇒`
    /// o id do cofre, CHECK da 050), `cofre_id`, `valor_enc` e `etag` por CAS; ou nada muda. O `id`,
    /// o sufixo e `rotacionado_em` ficam (o valor é o mesmo). A auditoria leva origem e destino,
    /// nunca o valor.
    pub async fn mover_chave_cofre(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        reauth_titular_ok: bool,
        cofre_hkdf: &Cofre,
        pedido: &PedidoMoverChave<'_>,
    ) -> Result<ChaveMetadados, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        let eh_admin = ctx.papel_conta.eh_administrador();
        let novo_etag = format!("\"chv-{}\"", gerar_token_csprng_hex(16)?);
        let agora_s = pedido.cas.agora_s;

        let (movida, plano) = tx_imediata!(&self.pool_nucleo, "mover_chave_cofre", async |conn| {
            let mut meta = ler_chave_meta_na_conexao(conn, pedido.cas.chave_id).await?;
            // A prova vale pelos dois lados; o lado de destino só se sabe com o cofre lido, mas a
            // recusa por permissão vem antes de qualquer 409/422 do plano.
            let destino_escopo_previo = ler_cofre_basico_na_conexao(conn, pedido.cofre_destino_id)
                .await?
                .map(|c| escopo_no_destino(&meta, &c).map(|(e, _)| e));
            let escopo_para_prova = match destino_escopo_previo {
                Some(Ok(e)) => e,
                // Destino inexistente ou incompatível: autoriza como chave sem titular (Nível 3),
                // a menos que a chave seja pessoal, e o plano dá o 404/422 de sempre.
                _ => meta.escopo,
            };
            autorizar_mover(ctx, &meta, escopo_para_prova, &pessoa_ok, reauth_titular_ok)?;
            let plano =
                planejar_mover_na_conexao(conn, &meta, pedido, &pessoa_ok, eh_admin).await?;

            let valor_enc: String =
                sqlx::query_scalar("SELECT valor_enc FROM chaves_cofre WHERE id = ?1")
                    .bind(&meta.id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("ler valor cifrado mover", e))?;
            let escopo_antigo = escopo_hkdf_chave(meta.escopo, &meta.dono_ou_app_id);
            let aberto = Zeroizing::new(
                cofre_hkdf
                    .abrir_no_escopo(&escopo_antigo, &valor_enc)
                    .ok_or_else(|| {
                        ErroC5::indisponivel(
                            "cofre.chave_mestra_indisponivel",
                            "Não foi possível abrir a chave no cofre de origem.",
                        )
                    })?,
            );
            let escopo_novo = escopo_hkdf_chave(plano.escopo_destino, &plano.dono_destino);
            let novo_enc = cofre_hkdf
                .cifrar_no_escopo(&escopo_novo, &aberto)
                .map_err(|_| {
                    ErroC5::indisponivel(
                        "cofre.chave_mestra_indisponivel",
                        "Chave mestra HKDF indisponível para cifrar segredo.",
                    )
                })?;
            drop(aberto);

            let upd = sqlx::query(
                "UPDATE chaves_cofre \
                    SET escopo = ?1, dono_ou_app_id = ?2, cofre_id = ?3, valor_enc = ?4, etag = ?5 \
                  WHERE id = ?6 AND etag = ?7",
            )
            .bind(plano.escopo_destino.as_str())
            .bind(&plano.dono_destino)
            .bind(&plano.cofre_destino_id)
            .bind(&novo_enc)
            .bind(&novo_etag)
            .bind(&meta.id)
            .bind(&meta.etag)
            .execute(&mut *conn)
            .await
            .map_err(|e| {
                let m = mapear_erro_sqlx("cas mover chave", e);
                if m.codigo == "banco.duplicado" {
                    ErroC5::conflito(
                        "chave.ja_existe",
                        "Já existe uma chave com este nome no cofre de destino.",
                    )
                } else {
                    m
                }
            })?;
            if upd.rows_affected() != 1 {
                return Err(ErroC5::conflito(
                    "chave.conflito_versao",
                    "A chave mudou desde que foi lida.",
                ));
            }
            meta.escopo = plano.escopo_destino;
            meta.dono_ou_app_id = plano.dono_destino.clone();
            meta.cofre_id = plano.cofre_destino_id.clone();
            meta.etag = novo_etag;
            Ok((meta, plano))
        })?;

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "chave".to_owned(),
                acao: "mover".to_owned(),
                pessoa: pessoa_ok,
                area_id: String::new(),
                alvo: movida.nome.clone(),
                motivo: String::new(),
                resultado: "movida".to_owned(),
                detalhes: json!({
                    "chave_id": movida.id,
                    "cofre_origem_id": plano.cofre_origem_id,
                    "cofre_destino_id": plano.cofre_destino_id,
                    "escopo_origem": plano.escopo_origem.as_str(),
                    "escopo_destino": plano.escopo_destino.as_str(),
                    "ampliou_acesso": plano.amplia_acesso,
                }),
                criado_em: agora_s,
            })
            .await?;

        Ok(movida)
    }

    /// Lista metadados seguros das chaves acessíveis (`GET /api/v1/conexoes/chaves`, `C5-41.3`):
    /// **nunca** devolve `valor_enc` nem valor em claro.
    pub async fn listar_chaves_visiveis(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
    ) -> Result<Vec<ChaveMetadados>, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Leitura, false, false)?;
        let eh_admin = ctx.papel_conta.eh_administrador();

        let linhas: Vec<LinhaChaveMetadados> = if eh_admin {
            sqlx::query_as(
                "SELECT id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, tipo, uso, \
                        alvos_json, area_id, campos_meta_json, sufixo_mascarado, servico, \
                        finalidade, expira_em, criado_por, criado_em, rotacionado_em, etag \
                   FROM chaves_cofre \
                  WHERE (escopo = 'pessoal' AND dono_ou_app_id = ?1) \
                     OR escopo IN ('restrito', 'time', 'app') \
                  ORDER BY nome ASC, escopo ASC, id ASC",
            )
            .bind(pessoa_atual)
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlx("listar_chaves_visiveis admin", e))?
        } else {
            sqlx::query_as(
                "SELECT k.id, k.nome, k.escopo, k.dono_ou_app_id, k.cofre_id, k.tipo_valor, \
                        k.tipo, k.uso, k.alvos_json, k.area_id, k.campos_meta_json, \
                        k.sufixo_mascarado, k.servico, k.finalidade, k.expira_em, k.criado_por, \
                        k.criado_em, k.rotacionado_em, k.etag \
                   FROM chaves_cofre k \
                  WHERE (k.escopo = 'pessoal' AND lower(k.dono_ou_app_id) = lower(?1)) \
                     OR (k.escopo = 'time' AND ( \
                            NOT EXISTS (SELECT 1 FROM cofres_acessos a WHERE a.cofre_id = k.cofre_id) \
                            OR EXISTS (SELECT 1 FROM cofres_acessos a WHERE a.cofre_id = k.cofre_id AND lower(a.pessoa) = lower(?1)) \
                        )) \
                     OR (k.escopo = 'restrito' AND EXISTS ( \
                            SELECT 1 FROM cofres_acessos a \
                             WHERE a.cofre_id = k.cofre_id AND lower(a.pessoa) = lower(?1))) \
                  ORDER BY k.nome ASC, k.escopo ASC, k.id ASC",
            )
            .bind(pessoa_atual)
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlx("listar_chaves_visiveis membro", e))?
        };

        linhas
            .into_iter()
            .map(LinhaChaveMetadados::tentar_converter)
            .collect()
    }

    /// Resolve chave por nome na ordem determinística de `C5-42.2`:
    /// `pessoal -> restritos (prioridade ASC, somente se autorizado) -> time`.
    /// Recusa `EscopoAcessoConta::SoApps` com `403` (`C5-46:L908`), devolve `404` quando uma chave
    /// restrita existir apenas expirada ou para `administrador`, e grava auditoria em `eventos.db`
    /// sem jamais persistir o valor.
    pub async fn resolver_chave_por_nome(
        &self,
        pessoa: &str,
        papel: PapelConta,
        escopo_acesso: EscopoAcessoConta,
        cofre_hkdf: &Cofre,
        nome: &str,
        agora_s: i64,
    ) -> Result<ChaveResolvida, ErroC5> {
        if escopo_acesso == EscopoAcessoConta::SoApps {
            let erro = ErroC5::proibido(
                "acesso.somente_apps",
                "Conta com escopo so_apps não pode resolver chaves via orq-chave (C5-46).",
            );
            let _ = self
                .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                    categoria: "chave".to_owned(),
                    acao: "resolver".to_owned(),
                    pessoa: pessoa.trim().to_owned(),
                    area_id: String::new(),
                    alvo: nome.trim().to_owned(),
                    motivo: erro.codigo.clone(),
                    resultado: "negada_403".to_owned(),
                    detalhes: json!({}),
                    criado_em: agora_s,
                })
                .await;
            return Err(erro);
        }
        let pessoa_ok = validar_identificador_simples(pessoa, "pessoa", 128)?;
        let nome_ok = validar_nome_chave(nome)?;
        let eh_admin = papel.eh_administrador();

        // 1. Pessoal
        let pessoal: Option<LinhaChaveResolucao> = sqlx::query_as(
            "SELECT id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc \
               FROM chaves_cofre \
              WHERE nome = ?1 AND escopo = 'pessoal' AND dono_ou_app_id = ?2 \
                AND (expira_em IS NULL OR expira_em > ?3) \
              LIMIT 1",
        )
        .bind(&nome_ok)
        .bind(&pessoa_ok)
        .bind(agora_s)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("resolver chave pessoal", e))?;

        // 2. Restritos autorizados por prioridade crescente
        let restrita: Option<LinhaChaveResolucao> = if pessoal.is_some() {
            None
        } else if eh_admin {
            sqlx::query_as(
                "SELECT k.id, k.nome, k.escopo, k.dono_ou_app_id, k.cofre_id, k.tipo_valor, k.valor_enc \
                   FROM chaves_cofre k \
                   JOIN cofres_externos c ON c.id = k.cofre_id \
                  WHERE k.nome = ?1 AND k.escopo = 'restrito' \
                    AND (k.expira_em IS NULL OR k.expira_em > ?2) \
                  ORDER BY c.prioridade ASC, c.id ASC \
                  LIMIT 1",
            )
            .bind(&nome_ok)
            .bind(agora_s)
            .fetch_optional(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlx("resolver chave restrita admin", e))?
        } else {
            sqlx::query_as(
                "SELECT k.id, k.nome, k.escopo, k.dono_ou_app_id, k.cofre_id, k.tipo_valor, k.valor_enc \
                   FROM chaves_cofre k \
                   JOIN cofres_externos c ON c.id = k.cofre_id \
                   JOIN cofres_acessos a ON a.cofre_id = c.id AND a.pessoa = ?2 \
                  WHERE k.nome = ?1 AND k.escopo = 'restrito' \
                    AND (k.expira_em IS NULL OR k.expira_em > ?3) \
                  ORDER BY c.prioridade ASC, c.id ASC \
                  LIMIT 1",
            )
            .bind(&nome_ok)
            .bind(&pessoa_ok)
            .bind(agora_s)
            .fetch_optional(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlx("resolver chave restrita membro", e))?
        };

        // 3. Time (`cofre_visivel_para_ator` para escopo `time`: admin, lista vazia, ou membro em `cofres_acessos`)
        let time_opt: Option<LinhaChaveResolucao> = if pessoal.is_some() || restrita.is_some() {
            None
        } else if eh_admin {
            sqlx::query_as(
                "SELECT k.id, k.nome, k.escopo, k.dono_ou_app_id, k.cofre_id, k.tipo_valor, k.valor_enc \
                   FROM chaves_cofre k \
                   JOIN cofres_externos c ON c.id = k.cofre_id \
                  WHERE k.nome = ?1 AND k.escopo = 'time' AND k.dono_ou_app_id = '_' \
                    AND (k.expira_em IS NULL OR k.expira_em > ?2) \
                  ORDER BY c.prioridade ASC, c.id ASC \
                  LIMIT 1",
            )
            .bind(&nome_ok)
            .bind(agora_s)
            .fetch_optional(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlx("resolver chave time admin", e))?
        } else {
            sqlx::query_as(
                "SELECT k.id, k.nome, k.escopo, k.dono_ou_app_id, k.cofre_id, k.tipo_valor, k.valor_enc \
                   FROM chaves_cofre k \
                   JOIN cofres_externos c ON c.id = k.cofre_id \
                  WHERE k.nome = ?1 AND k.escopo = 'time' AND k.dono_ou_app_id = '_' \
                    AND (k.expira_em IS NULL OR k.expira_em > ?3) \
                    AND ( \
                        NOT EXISTS (SELECT 1 FROM cofres_acessos a WHERE a.cofre_id = c.id) \
                        OR EXISTS (SELECT 1 FROM cofres_acessos a WHERE a.cofre_id = c.id AND lower(a.pessoa) = lower(?2)) \
                    ) \
                  ORDER BY c.prioridade ASC, c.id ASC \
                  LIMIT 1",
            )
            .bind(&nome_ok)
            .bind(&pessoa_ok)
            .bind(agora_s)
            .fetch_optional(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlx("resolver chave time membro", e))?
        };

        let escolhida = pessoal.or(restrita).or(time_opt);
        let Some(row) = escolhida else {
            // Se não-admin não resolveu, mas existe chave ativa (não expirada) em cofre restrito
            // (ou de time com lista de acesso restrita) sem permissão do ator, retorna 403 (`C5-42.3`
            // exit 3). Para administrador ou chave já expirada, retorna 404.
            let existe_restrita_bloqueada: Option<i64> = if eh_admin {
                None
            } else {
                sqlx::query_scalar(
                    "SELECT 1 FROM chaves_cofre k \
                      WHERE k.nome = ?1 \
                        AND (k.expira_em IS NULL OR k.expira_em > ?2) \
                        AND ( \
                            k.escopo = 'restrito' \
                            OR (k.escopo = 'time' \
                                AND EXISTS (SELECT 1 FROM cofres_acessos a WHERE a.cofre_id = k.cofre_id) \
                                AND NOT EXISTS (SELECT 1 FROM cofres_acessos a WHERE a.cofre_id = k.cofre_id AND lower(a.pessoa) = lower(?3))) \
                        ) \
                      LIMIT 1",
                )
                .bind(&nome_ok)
                .bind(agora_s)
                .bind(&pessoa_ok)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|e| mapear_erro_sqlx("verificar chave restrita", e))?
            };

            let (resultado_aud, erro) = if existe_restrita_bloqueada.is_some() {
                (
                    "negada_403",
                    ErroC5::proibido(
                        "chave.acesso_negado",
                        "Sem permissão para resolver chave em cofre restrito.",
                    ),
                )
            } else {
                (
                    "nao_encontrada_404",
                    ErroC5::nao_encontrado("chave.nao_encontrada", "Chave não encontrada."),
                )
            };

            let _ = self
                .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                    categoria: "chave".to_owned(),
                    acao: "resolver".to_owned(),
                    pessoa: pessoa_ok,
                    area_id: String::new(),
                    alvo: nome_ok,
                    motivo: erro.codigo.clone(),
                    resultado: resultado_aud.to_owned(),
                    detalhes: json!({}),
                    criado_em: agora_s,
                })
                .await;
            return Err(erro);
        };

        let escopo = EscopoChaveC5::parsear(&row.escopo)?;
        let tipo_valor = TipoValorChave::parsear(&row.tipo_valor)?;
        let escopo_cifra = escopo_hkdf_chave(escopo, &row.dono_ou_app_id);
        let Some(aberto) = cofre_hkdf.abrir_no_escopo(&escopo_cifra, &row.valor_enc) else {
            return Err(ErroC5::interno(
                "chave.decifragem_falhou",
                "Não foi possível decifrar o segredo no escopo autorizado.",
            ));
        };

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "chave".to_owned(),
                acao: "resolver".to_owned(),
                pessoa: pessoa_ok,
                area_id: String::new(),
                alvo: row.nome.clone(),
                motivo: String::new(),
                resultado: "resolvida".to_owned(),
                detalhes: json!({
                    "chave_id": row.id,
                    "cofre_id": row.cofre_id,
                    "escopo": escopo.as_str(),
                }),
                criado_em: agora_s,
            })
            .await?;

        Ok(ChaveResolvida {
            id: row.id,
            nome: row.nome,
            escopo,
            cofre_id: row.cofre_id,
            tipo_valor,
            valor_aberto: aberto,
        })
    }

    /// Cria um pedido seguro `pedir_chave` em `chaves_pedidos` com TTL de `24 h` (`C5-41.1`)
    /// e emite evento `chave.pedido` em `eventos_consumo` sem nunca carregar valores.
    pub async fn criar_pedido_chave(
        &self,
        pedido: &PedidoCriarChaveSolicitacao,
        agora_s: i64,
    ) -> Result<PedidoChaveMetadados, ErroC5> {
        self.criar_pedido_chave_com_declaracao(pedido, &DeclaracaoPedidoChave::default(), agora_s)
            .await
    }

    /// Cria um pedido seguro `pedir_chave` com declaração estruturada (`tipo`, `uso`, `alvos` e
    /// `campos` que a conversa espera receber, migração 124).
    pub async fn criar_pedido_chave_com_declaracao(
        &self,
        pedido: &PedidoCriarChaveSolicitacao,
        declaracao: &DeclaracaoPedidoChave,
        agora_s: i64,
    ) -> Result<PedidoChaveMetadados, ErroC5> {
        let pessoa_alvo = validar_identificador_simples(&pedido.pessoa_alvo, "pessoa_alvo", 128)?;
        let sessao_id = validar_identificador_simples(&pedido.sessao_id, "sessao_id", 128)?;
        let agente = validar_identificador_simples(&pedido.agente, "agente", 80)?;
        let nome = validar_nome_chave(&pedido.nome)?;
        let servico = validar_identificador_simples(&pedido.servico, "servico", 80)?;
        let pra = validar_identificador_simples(&pedido.pra, "pra", 240)?;
        let onde = match pedido
            .onde
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(o) => Some(validar_identificador_simples(o, "onde", 240)?),
            None => None,
        };
        let app_slug = match pedido
            .app_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(a) => {
                validar_id_area(a)?;
                Some(a.to_owned())
            }
            None => None,
        };

        if declaracao.tipo == TipoItemCofre::Senha && declaracao.uso == UsoItemCofre::Processo {
            return Err(ErroC5::invalido(
                "chave.senha_nao_vai_a_processo",
                "Senha de site não pode pedir uso processo.",
            ));
        }
        if declaracao.alvos.len() > MAX_ALVOS_ITEM_COFRE {
            return Err(ErroC5::invalido(
                "chave.alvos_excesso",
                format!("No máximo {MAX_ALVOS_ITEM_COFRE} alvos permitidos."),
            ));
        }
        let mut alvos = Vec::new();
        for a in &declaracao.alvos {
            let norm = normalizar_alvo_cofre(a)?;
            if !alvos.contains(&norm) {
                alvos.push(norm);
            }
        }
        alvos.sort();
        let campos_validos = validar_campos_declarados(&declaracao.campos)?;
        let campos = if campos_validos.is_empty() && declaracao.tipo == TipoItemCofre::Senha {
            campos_padrao_para_tipo(TipoItemCofre::Senha)
        } else {
            campos_validos
        };
        let alvos_json = serde_json::to_string(&alvos).unwrap_or_else(|_| "[]".to_owned());
        let campos_json = serde_json::to_string(&campos).unwrap_or_else(|_| "[]".to_owned());

        let id = format!("pch_{}", gerar_token_csprng_hex(16)?);
        let expira_em = agora_s.saturating_add(TTL_PEDIDO_CHAVE_S);

        let criado = PedidoChaveMetadados {
            id: id.clone(),
            pessoa_alvo: pessoa_alvo.clone(),
            sessao_id: sessao_id.clone(),
            agente: agente.clone(),
            nome: nome.clone(),
            servico: servico.clone(),
            pra: pra.clone(),
            onde: onde.clone(),
            app_slug: app_slug.clone(),
            tipo: declaracao.tipo,
            uso: declaracao.uso,
            alvos,
            campos,
            estado: EstadoPedidoChave::Pendente,
            criado_em: agora_s,
            expira_em,
            resolvido_em: None,
        };

        tx_imediata!(&self.pool_nucleo, "criar_pedido_chave", async |conn| {
            sqlx::query(
                "INSERT INTO chaves_pedidos \
                     (id, pessoa_alvo, sessao_id, agente, nome, servico, pra, onde, app_slug, \
                      tipo, uso, alvos_json, campos_json, estado, criado_em, expira_em, resolvido_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'pendente', ?14, ?15, NULL)",
            )
            .bind(&id)
            .bind(&pessoa_alvo)
            .bind(&sessao_id)
            .bind(&agente)
            .bind(&nome)
            .bind(&servico)
            .bind(&pra)
            .bind(&onde)
            .bind(&app_slug)
            .bind(declaracao.tipo.as_str())
            .bind(declaracao.uso.as_str())
            .bind(&alvos_json)
            .bind(&campos_json)
            .bind(agora_s)
            .bind(expira_em)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("inserir chaves_pedidos", e))?;

            let _ = enfileirar_evento_outbox_na_tx(
                conn,
                &NovoEventoConsumoC5 {
                    sessao_id: criado.sessao_id.clone(),
                    no_id: String::new(),
                    area_id: String::new(),
                    pessoa: criado.pessoa_alvo.clone(),
                    nome: "chave.pedido".to_owned(),
                    hora: String::new(),
                    envelope: json!({
                        "pedido_id": criado.id,
                        "nome": criado.nome,
                        "servico": criado.servico,
                        "tipo": criado.tipo.as_str(),
                        "estado": "pendente",
                    }),
                    criado_em: agora_s,
                },
            )
            .await?;

            Ok(())
        })?;

        Ok(criado)
    }

    /// Lista pedidos `pedir_chave` pendentes do próprio titular (`GET /chaves/pedidos`, `C5-41.3`).
    pub async fn listar_pedidos_chave_pendentes(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        agora_s: i64,
    ) -> Result<Vec<PedidoChaveMetadados>, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Leitura, false, false)?;
        let linhas: Vec<LinhaPedidoChave> = sqlx::query_as(
            "SELECT id, pessoa_alvo, sessao_id, agente, nome, servico, pra, onde, app_slug, \
                    tipo, uso, alvos_json, campos_json, estado, criado_em, expira_em, resolvido_em \
               FROM chaves_pedidos \
              WHERE pessoa_alvo = ?1 AND estado = 'pendente' \
                AND criado_em <= ?2 AND expira_em > ?2 \
              ORDER BY criado_em ASC, id ASC",
        )
        .bind(pessoa_atual)
        .bind(agora_s)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("listar_pedidos_chave_pendentes", e))?;

        linhas
            .into_iter()
            .map(LinhaPedidoChave::tentar_converter)
            .collect()
    }

    /// Responde atomicamente a um pedido `pedir_chave` em `BEGIN IMMEDIATE` com **CAS de uso único**
    /// (`estado = 'pendente' -> 'guardada'`):
    /// - Confere `pessoa_atual == pessoa_alvo` (`403` para outra pessoa);
    /// - Sem `app_slug`: exige reautenticação do titular (`C5-04.1.5`, permitido em aparelho `operacao`);
    /// - Com `app_slug`: exige Nível 3 administrativo (`administrador` + aparelho `admin` + `CM-27`);
    /// - Cifra `valor` via HKDF-v2, persiste em `chaves_cofre` e emite `chave.resolvida` **sem valor**.
    #[allow(clippy::too_many_arguments)]
    pub async fn guardar_pedido_chave_cas(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        reauth_titular_ok: bool,
        cofre_hkdf: &Cofre,
        pedido_id: &str,
        cofre_destino_id: &str,
        valor: &str,
        agora_s: i64,
    ) -> Result<(PedidoChaveMetadados, ChaveMetadados), ErroC5> {
        self.guardar_pedido_chave_completo_cas(
            ctx,
            pessoa_atual,
            reauth_titular_ok,
            cofre_hkdf,
            pedido_id,
            cofre_destino_id,
            valor,
            &OpcoesSalvarChaveExtras::default(),
            agora_s,
        )
        .await
    }

    /// Versão completa de [`Self::guardar_pedido_chave_cas`] que também aceita campos declarados
    /// (`campos_enc` / `campos_meta_json`) e aplica `tipo`, `uso` e `alvos` na mesma transação
    /// atômica (1 única passkey).
    #[allow(clippy::too_many_arguments)]
    pub async fn guardar_pedido_chave_completo_cas(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        reauth_titular_ok: bool,
        cofre_hkdf: &Cofre,
        pedido_id: &str,
        cofre_destino_id: &str,
        valor: &str,
        extras: &OpcoesSalvarChaveExtras,
        agora_s: i64,
    ) -> Result<(PedidoChaveMetadados, ChaveMetadados), ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let valor_principal = Zeroizing::new(escolher_valor_principal(valor, &extras.campos));
        validar_valor_segredo(&valor_principal)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;

        // Pré-checagem leve fora da transação de escrita: se o destino for `proton_pass` com
        // valor cru, cria o item no Proton Pass sem segurar lock SQLite.
        let pre_ped: Option<LinhaPedidoChave> = sqlx::query_as(
            "SELECT id, pessoa_alvo, sessao_id, agente, nome, servico, pra, onde, app_slug, \
                    tipo, uso, alvos_json, campos_json, estado, criado_em, expira_em, resolvido_em \
               FROM chaves_pedidos \
              WHERE id = ?1",
        )
        .bind(pedido_id)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("pre-ler pedido chave", e))?;

        let mut ref_proton_pedido: Option<ReferenciaProtonPass> = None;
        if let Some(row_pre) = pre_ped {
            let ped_pre = row_pre.tentar_converter()?;
            if igualdade_tempo_constante(ped_pre.pessoa_alvo.as_bytes(), pessoa_ok.as_bytes())
                && ped_pre.estado == EstadoPedidoChave::Pendente
                && agora_s >= ped_pre.criado_em
                && agora_s < ped_pre.expira_em
            {
                let eh_app = ped_pre.app_slug.is_some();
                if eh_app {
                    validar_autorizacao_mutacao_cofre_ou_chave(
                        ctx,
                        false,
                        None,
                        &pessoa_ok,
                        reauth_titular_ok,
                    )?;
                }
                let pre_cofre: Option<(String, String, Option<String>)> = sqlx::query_as(
                    "SELECT provedor, escopo, dono_pessoa FROM cofres_externos WHERE id = ?1",
                )
                .bind(cofre_destino_id)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|e| mapear_erro_sqlx("pre-ler cofre pedido", e))?;
                if let Some((prov_s, esc_s, dono_s)) = pre_cofre {
                    let esc_c = EscopoCofreC5::parsear(&esc_s)?;
                    let eh_pessoal = !eh_app && esc_c == EscopoCofreC5::Pessoal;
                    validar_autorizacao_mutacao_cofre_ou_chave(
                        ctx,
                        eh_pessoal,
                        eh_pessoal.then_some(ped_pre.pessoa_alvo.as_str()),
                        &pessoa_ok,
                        reauth_titular_ok,
                    )?;
                    if prov_s == "proton_pass" {
                        let permitido_cofre = if eh_app {
                            true
                        } else {
                            match esc_c {
                                EscopoCofreC5::Pessoal => {
                                    dono_s.as_deref() == Some(pessoa_ok.as_str())
                                }
                                EscopoCofreC5::Restrito | EscopoCofreC5::Time => true,
                            }
                        };
                        if permitido_cofre {
                            ref_proton_pedido = self
                                .preparar_valor_cofre_proton(
                                    cofre_hkdf,
                                    cofre_destino_id,
                                    &ped_pre.nome,
                                    &ped_pre.servico,
                                    &ped_pre.pra,
                                    &valor_principal,
                                )
                                .await?;
                        }
                    }
                }
            }
        }
        let valor_canonico_ped = ref_proton_pedido
            .as_ref()
            .map(ReferenciaProtonPass::canonica);
        let valor_efetivo_ped = valor_canonico_ped
            .as_deref()
            .unwrap_or(valor_principal.as_str());
        let sufixo_proton_ped = ref_proton_pedido
            .as_ref()
            .map(ReferenciaProtonPass::sufixo_mascarado);

        let (pedido_res, chave_res) = tx_imediata_desfecho!(
            &self.pool_nucleo,
            "guardar_pedido_chave_cas",
            '__tx_c5,
            async |conn| {
                let linha_ped: Option<LinhaPedidoChave> = match sqlx::query_as(
                    "SELECT id, pessoa_alvo, sessao_id, agente, nome, servico, pra, onde, app_slug, \
                            tipo, uso, alvos_json, campos_json, estado, criado_em, expira_em, resolvido_em \
                       FROM chaves_pedidos \
                      WHERE id = ?1",
                )
                .bind(pedido_id)
                .fetch_optional(&mut *conn)
                .await
                {
                    Ok(v) => v,
                    Err(e) => break '__tx_c5 DesfechoTx::Reverter(mapear_erro_sqlx("ler pedido chave", e)),
                };

                let Some(row_ped) = linha_ped else {
                    break '__tx_c5 DesfechoTx::Reverter(ErroC5::nao_encontrado(
                        "chave.pedido_nao_encontrado",
                        "Pedido de chave não encontrado.",
                    ));
                };
                let mut ped = match row_ped.tentar_converter() {
                    Ok(p) => p,
                    Err(e) => break '__tx_c5 DesfechoTx::Reverter(e),
                };

                if !igualdade_tempo_constante(ped.pessoa_alvo.as_bytes(), pessoa_ok.as_bytes()) {
                    break '__tx_c5 DesfechoTx::Reverter(ErroC5::proibido(
                        "chave.pedido_alheio",
                        "Apenas o titular alvo pode responder a este pedido de chave.",
                    ));
                }

                let eh_app = ped.app_slug.is_some();
                if eh_app
                    && let Err(e) = validar_autorizacao_mutacao_cofre_ou_chave(
                        ctx,
                        false,
                        None,
                        &pessoa_ok,
                        reauth_titular_ok,
                    )
                {
                    break '__tx_c5 DesfechoTx::Reverter(e);
                }

                match ped.estado {
                    EstadoPedidoChave::Guardada | EstadoPedidoChave::Recusada => {
                        break '__tx_c5 DesfechoTx::Reverter(ErroC5::conflito(
                            "chave.pedido_ja_resolvido",
                            "Pedido de chave já foi consumido anteriormente.",
                        ));
                    }
                    EstadoPedidoChave::Expirada => {
                        break '__tx_c5 DesfechoTx::Reverter(ErroC5::novo(
                            410,
                            "chave.pedido_expirado",
                            "Pedido de chave expirou (TTL de 24 horas).",
                            false,
                        ));
                    }
                    EstadoPedidoChave::Pendente => {}
                }

                // Fail-closed sob recuo de relógio ou alcance de `expira_em`.
                if agora_s < ped.criado_em || agora_s >= ped.expira_em {
                    let _ = sqlx::query(
                        "UPDATE chaves_pedidos SET estado = 'expirada' \
                          WHERE id = ?1 AND estado = 'pendente'",
                    )
                    .bind(pedido_id)
                    .execute(&mut *conn)
                    .await;
                    break '__tx_c5 DesfechoTx::ConfirmarComErro(ErroC5::novo(
                        410,
                        "chave.pedido_expirado",
                        "Pedido de chave expirou ou sofreu recuo de relógio.",
                        false,
                    ));
                }

                // `ped.tipo`/`ped.uso`/`ped.alvos` são sugestões da conversa para pré-preencher a
                // tela; só valem quando a pessoa confirma explicitamente em `extras` (amarrado na
                // passkey). Nunca eleva `uso` ou `alvos` silenciosamente a partir do pedido.
                let tipo_efetivo = extras.tipo.unwrap_or(TipoItemCofre::Api);
                let uso_efetivo = extras.uso.unwrap_or(UsoItemCofre::Intermediado);
                if tipo_efetivo == TipoItemCofre::Senha && uso_efetivo == UsoItemCofre::Processo {
                    break '__tx_c5 DesfechoTx::Reverter(ErroC5::invalido(
                        "chave.senha_nao_vai_a_processo",
                        "Senha de site só pode ser usada no navegador (uso = intermediado).",
                    ));
                }
                let raw_alvos: &[String] = extras.alvos.as_deref().unwrap_or(&[]);
                if raw_alvos.len() > MAX_ALVOS_ITEM_COFRE {
                    break '__tx_c5 DesfechoTx::Reverter(ErroC5::invalido(
                        "chave.alvos_excesso",
                        format!("No máximo {MAX_ALVOS_ITEM_COFRE} alvos permitidos."),
                    ));
                }
                let mut alvos_norm: Vec<String> = Vec::new();
                for a in raw_alvos {
                    match normalizar_alvo_cofre(a) {
                        Ok(n) => {
                            if !alvos_norm.contains(&n) {
                                alvos_norm.push(n);
                            }
                        }
                        Err(e) => break '__tx_c5 DesfechoTx::Reverter(e),
                    }
                }
                alvos_norm.sort();
                let alvos_json = serde_json::to_string(&alvos_norm).unwrap_or_else(|_| "[]".to_owned());

                let linha_cofre: Option<LinhaCofreExterno> = match sqlx::query_as(
                    "SELECT id, nome, provedor, escopo, dono_pessoa, prioridade, estado, \
                            cofres_visiveis_json, ultimo_teste_em, ultimo_erro_sanitizado, \
                            etag, criado_em, atualizado_em \
                       FROM cofres_externos \
                      WHERE id = ?1",
                )
                .bind(cofre_destino_id)
                .fetch_optional(&mut *conn)
                .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        break '__tx_c5 DesfechoTx::Reverter(mapear_erro_sqlx(
                            "ler cofre destino",
                            e,
                        ));
                    }
                };

                let Some(row_cofre) = linha_cofre else {
                    break '__tx_c5 DesfechoTx::Reverter(ErroC5::nao_encontrado(
                        "cofre.nao_encontrado",
                        "Cofre destino não encontrado.",
                    ));
                };
                let cofre_escopo = match EscopoCofreC5::parsear(&row_cofre.escopo) {
                    Ok(v) => v,
                    Err(e) => break '__tx_c5 DesfechoTx::Reverter(e),
                };
                let cofre_provedor = match ProvedorCofre::parsear(&row_cofre.provedor) {
                    Ok(v) => v,
                    Err(e) => break '__tx_c5 DesfechoTx::Reverter(e),
                };

                let eh_pessoal = !eh_app && cofre_escopo == EscopoCofreC5::Pessoal;
                if let Err(e) = validar_autorizacao_mutacao_cofre_ou_chave(
                    ctx,
                    eh_pessoal,
                    eh_pessoal.then_some(ped.pessoa_alvo.as_str()),
                    &pessoa_ok,
                    reauth_titular_ok,
                ) {
                    break '__tx_c5 DesfechoTx::Reverter(e);
                }

                let (escopo_chave, dono_ou_app_id) = if let Some(ref slug) = ped.app_slug {
                    (EscopoChaveC5::App, slug.clone())
                } else {
                    match cofre_escopo {
                        EscopoCofreC5::Pessoal => {
                            if row_cofre.dono_pessoa.as_deref() != Some(pessoa_ok.as_str()) {
                                break '__tx_c5 DesfechoTx::Reverter(ErroC5::proibido(
                                    "cofre.acesso_negado",
                                    "Cofre pessoal informado pertence a outro titular.",
                                ));
                            }
                            (EscopoChaveC5::Pessoal, pessoa_ok.clone())
                        }
                        EscopoCofreC5::Restrito => {
                            if let Err(e) = validar_autorizacao_c5(
                                ctx,
                                TipoOperacaoC5::Nivel3Administrativa,
                                false,
                                false,
                            ) {
                                break '__tx_c5 DesfechoTx::Reverter(e);
                            }
                            (EscopoChaveC5::Restrito, row_cofre.id.clone())
                        }
                        EscopoCofreC5::Time => {
                            if let Err(e) = validar_autorizacao_c5(
                                ctx,
                                TipoOperacaoC5::Nivel3Administrativa,
                                false,
                                false,
                            ) {
                                break '__tx_c5 DesfechoTx::Reverter(e);
                            }
                            (EscopoChaveC5::Time, "_".to_owned())
                        }
                    }
                };

                let (tipo_valor, valor_para_cifrar_tx, sufixo_mascarado) =
                    if cofre_provedor == ProvedorCofre::LocalHkdf {
                        (
                            TipoValorChave::SecretoLocal,
                            valor_principal.as_str(),
                            calcular_sufixo_mascarado(&valor_principal),
                        )
                    } else if cofre_provedor == ProvedorCofre::ProtonPass {
                        let ref_suf = match sufixo_proton_ped.as_deref() {
                            Some(s) => s.to_owned(),
                            None => match ReferenciaProtonPass::parsear(valor_principal.trim()) {
                                Ok(r) => r.sufixo_mascarado(),
                                Err(e) => break '__tx_c5 DesfechoTx::Reverter(e),
                            },
                        };
                        (
                            TipoValorChave::ReferenciaExterna,
                            valor_efetivo_ped,
                            ref_suf,
                        )
                    } else {
                        (
                            TipoValorChave::ReferenciaExterna,
                            valor_principal.as_str(),
                            calcular_sufixo_mascarado(&valor_principal),
                        )
                    };
                let escopo_cifra = escopo_hkdf_chave(escopo_chave, &dono_ou_app_id);
                let valor_enc = match cofre_hkdf.cifrar_no_escopo(&escopo_cifra, valor_para_cifrar_tx) {
                    Ok(c) => c,
                    Err(_) => {
                        break '__tx_c5 DesfechoTx::Reverter(ErroC5::indisponivel(
                            "cofre.chave_mestra_indisponivel",
                            "Chave mestra HKDF indisponível para cifrar segredo.",
                        ));
                    }
                };
                let defs_campos = if !extras.definicoes_campos.is_empty() {
                    extras.definicoes_campos.clone()
                } else if !ped.campos.is_empty() {
                    ped.campos.clone()
                } else {
                    campos_padrao_para_tipo(tipo_efetivo)
                };
                let (campos_enc, campos_meta_json, _) = match preparar_campos_cifrados(
                    cofre_hkdf,
                    &escopo_cifra,
                    cofre_provedor,
                    &extras.campos,
                    &defs_campos,
                ) {
                    Ok(v) => v,
                    Err(e) => break '__tx_c5 DesfechoTx::Reverter(e),
                };
                let chave_etag = match gerar_token_csprng_hex(16) {
                    Ok(h) => format!("\"chv-{h}\""),
                    Err(e) => break '__tx_c5 DesfechoTx::Reverter(e),
                };

                // CAS de uso único no pedido: apenas 1 chamada vence a corrida!
                let upd_ped = match sqlx::query(
                    "UPDATE chaves_pedidos \
                        SET estado = 'guardada', resolvido_em = ?1 \
                      WHERE id = ?2 AND estado = 'pendente'",
                )
                .bind(agora_s)
                .bind(pedido_id)
                .execute(&mut *conn)
                .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        break '__tx_c5 DesfechoTx::Reverter(mapear_erro_sqlx(
                            "cas pedido chave",
                            e,
                        ));
                    }
                };

                if upd_ped.rows_affected() != 1 {
                    break '__tx_c5 DesfechoTx::Reverter(ErroC5::conflito(
                        "chave.pedido_ja_resolvido",
                        "Pedido de chave já foi consumido concorrentemente.",
                    ));
                }

                let chave_existente_id: Option<String> = match sqlx::query_scalar(
                    "SELECT id FROM chaves_cofre \
                      WHERE nome = ?1 AND escopo = ?2 AND dono_ou_app_id = ?3",
                )
                .bind(&ped.nome)
                .bind(escopo_chave.as_str())
                .bind(&dono_ou_app_id)
                .fetch_optional(&mut *conn)
                .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        break '__tx_c5 DesfechoTx::Reverter(mapear_erro_sqlx(
                            "checar chave existente",
                            e,
                        ));
                    }
                };

                let chave_id = if let Some(id_ex) = chave_existente_id {
                    if let Err(e) = sqlx::query(
                        "UPDATE chaves_cofre \
                            SET cofre_id = ?1, tipo_valor = ?2, valor_enc = ?3, \
                                sufixo_mascarado = ?4, servico = ?5, finalidade = ?6, \
                                expira_em = NULL, rotacionado_em = ?7, etag = ?8, \
                                tipo = ?9, uso = ?10, alvos_json = ?11, \
                                campos_enc = ?12, campos_meta_json = ?13 \
                          WHERE id = ?14",
                    )
                    .bind(cofre_destino_id)
                    .bind(tipo_valor.as_str())
                    .bind(&valor_enc)
                    .bind(&sufixo_mascarado)
                    .bind(&ped.servico)
                    .bind(&ped.pra)
                    .bind(agora_s)
                    .bind(&chave_etag)
                    .bind(tipo_efetivo.as_str())
                    .bind(uso_efetivo.as_str())
                    .bind(&alvos_json)
                    .bind(&campos_enc)
                    .bind(&campos_meta_json)
                    .bind(&id_ex)
                    .execute(&mut *conn)
                    .await
                    {
                        break '__tx_c5 DesfechoTx::Reverter(mapear_erro_sqlx(
                            "rotacionar chave pedido",
                            e,
                        ));
                    }
                    id_ex
                } else {
                    let novo_id = match gerar_token_csprng_hex(16) {
                        Ok(h) => format!("chv_{h}"),
                        Err(e) => break '__tx_c5 DesfechoTx::Reverter(e),
                    };
                    if let Err(e) = sqlx::query(
                        "INSERT INTO chaves_cofre \
                         (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc, \
                          sufixo_mascarado, servico, finalidade, expira_em, criado_por, criado_em, \
                          rotacionado_em, etag, tipo, uso, alvos_json, campos_enc, campos_meta_json) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11, ?12, ?12, ?13, \
                                 ?14, ?15, ?16, ?17, ?18)",
                    )
                    .bind(&novo_id)
                    .bind(&ped.nome)
                    .bind(escopo_chave.as_str())
                    .bind(&dono_ou_app_id)
                    .bind(cofre_destino_id)
                    .bind(tipo_valor.as_str())
                    .bind(&valor_enc)
                    .bind(&sufixo_mascarado)
                    .bind(&ped.servico)
                    .bind(&ped.pra)
                    .bind(&pessoa_ok)
                    .bind(agora_s)
                    .bind(&chave_etag)
                    .bind(tipo_efetivo.as_str())
                    .bind(uso_efetivo.as_str())
                    .bind(&alvos_json)
                    .bind(&campos_enc)
                    .bind(&campos_meta_json)
                    .execute(&mut *conn)
                    .await
                    {
                        break '__tx_c5 DesfechoTx::Reverter(mapear_erro_sqlx("inserir chave pedido", e));
                    }
                    novo_id
                };

                let linha_chave: LinhaChaveMetadados = match sqlx::query_as(
                    "SELECT id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, tipo, uso, \
                            alvos_json, area_id, campos_meta_json, sufixo_mascarado, servico, \
                            finalidade, expira_em, criado_por, criado_em, rotacionado_em, etag \
                       FROM chaves_cofre \
                      WHERE id = ?1",
                )
                .bind(&chave_id)
                .fetch_one(&mut *conn)
                .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        break '__tx_c5 DesfechoTx::Reverter(mapear_erro_sqlx(
                            "reler chave guardada",
                            e,
                        ));
                    }
                };
                let chave_meta = match linha_chave.tentar_converter() {
                    Ok(c) => c,
                    Err(e) => break '__tx_c5 DesfechoTx::Reverter(e),
                };

                ped.estado = EstadoPedidoChave::Guardada;
                ped.resolvido_em = Some(agora_s);

                if let Err(e) = enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: ped.sessao_id.clone(),
                        no_id: String::new(),
                        area_id: String::new(),
                        pessoa: ped.pessoa_alvo.clone(),
                        nome: "chave.resolvida".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "pedido_id": ped.id,
                            "nome": ped.nome,
                            "servico": ped.servico,
                            "estado": "guardada",
                        }),
                        criado_em: agora_s,
                    },
                )
                .await
                {
                    break '__tx_c5 DesfechoTx::Reverter(e);
                }

                DesfechoTx::Confirmar((ped, chave_meta))
            },
        )?;

        let _ = self
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "chave".to_owned(),
                acao: "guardar_pedido".to_owned(),
                pessoa: pessoa_atual.to_owned(),
                area_id: String::new(),
                alvo: pedido_res.nome.clone(),
                motivo: pedido_res.id.clone(),
                resultado: "guardada".to_owned(),
                detalhes: json!({
                    "chave_id": chave_res.id,
                    "cofre_id": chave_res.cofre_id,
                    "escopo": chave_res.escopo.as_str(),
                }),
                criado_em: agora_s,
            })
            .await?;

        Ok((pedido_res, chave_res))
    }

    /// Dispensa/recusa atomicamente um pedido `pedir_chave` em `BEGIN IMMEDIATE` com **CAS de uso único**
    /// (`estado = 'pendente' -> 'recusada'`, `C5-41`), enfileirando `chave.resolvida` em `eventos_outbox`
    /// na mesma transação.
    pub async fn dispensar_pedido_chave_cas(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        pedido_id: &str,
        agora_s: i64,
    ) -> Result<PedidoChaveMetadados, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;

        let pedido_res = tx_imediata_desfecho!(
            &self.pool_nucleo,
            "dispensar_pedido_chave_cas",
            '__tx_c5,
            async |conn| {
                let linha_ped: Option<LinhaPedidoChave> = match sqlx::query_as(
                    "SELECT id, pessoa_alvo, sessao_id, agente, nome, servico, pra, onde, app_slug, \
                            tipo, uso, alvos_json, campos_json, estado, criado_em, expira_em, resolvido_em \
                       FROM chaves_pedidos \
                      WHERE id = ?1",
                )
                .bind(pedido_id)
                .fetch_optional(&mut *conn)
                .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        break '__tx_c5 DesfechoTx::Reverter(mapear_erro_sqlx("ler pedido dispensar", e));
                    }
                };

                let Some(row_ped) = linha_ped else {
                    break '__tx_c5 DesfechoTx::Reverter(ErroC5::nao_encontrado(
                        "chave.pedido_nao_encontrado",
                        "Pedido de chave não encontrado.",
                    ));
                };
                let mut ped = match row_ped.tentar_converter() {
                    Ok(p) => p,
                    Err(e) => break '__tx_c5 DesfechoTx::Reverter(e),
                };
                if !igualdade_tempo_constante(ped.pessoa_alvo.as_bytes(), pessoa_ok.as_bytes()) {
                    break '__tx_c5 DesfechoTx::Reverter(ErroC5::proibido(
                        "chave.pedido_alheio",
                        "Apenas o titular alvo pode dispensar este pedido de chave.",
                    ));
                }
                match ped.estado {
                    EstadoPedidoChave::Guardada | EstadoPedidoChave::Recusada => {
                        break '__tx_c5 DesfechoTx::Reverter(ErroC5::conflito(
                            "chave.pedido_ja_resolvido",
                            "Pedido de chave já foi consumido anteriormente.",
                        ));
                    }
                    EstadoPedidoChave::Expirada => {
                        break '__tx_c5 DesfechoTx::Reverter(ErroC5::novo(
                            410,
                            "chave.pedido_expirado",
                            "Pedido de chave já expirou.",
                            false,
                        ));
                    }
                    EstadoPedidoChave::Pendente => {}
                }
                if agora_s < ped.criado_em || agora_s >= ped.expira_em {
                    let _ = sqlx::query(
                        "UPDATE chaves_pedidos SET estado = 'expirada' \
                          WHERE id = ?1 AND estado = 'pendente'",
                    )
                    .bind(pedido_id)
                    .execute(&mut *conn)
                    .await;
                    break '__tx_c5 DesfechoTx::ConfirmarComErro(ErroC5::novo(
                        410,
                        "chave.pedido_expirado",
                        "Pedido de chave expirou ou sofreu recuo de relógio.",
                        false,
                    ));
                }

                let upd = match sqlx::query(
                    "UPDATE chaves_pedidos \
                        SET estado = 'recusada', resolvido_em = ?1 \
                      WHERE id = ?2 AND estado = 'pendente'",
                )
                .bind(agora_s)
                .bind(pedido_id)
                .execute(&mut *conn)
                .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        break '__tx_c5 DesfechoTx::Reverter(mapear_erro_sqlx(
                            "cas dispensar pedido",
                            e,
                        ));
                    }
                };
                if upd.rows_affected() != 1 {
                    break '__tx_c5 DesfechoTx::Reverter(ErroC5::conflito(
                        "chave.pedido_ja_resolvido",
                        "Pedido de chave já foi consumido concorrentemente.",
                    ));
                }

                ped.estado = EstadoPedidoChave::Recusada;
                ped.resolvido_em = Some(agora_s);

                if let Err(e) = enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: ped.sessao_id.clone(),
                        no_id: String::new(),
                        area_id: String::new(),
                        pessoa: ped.pessoa_alvo.clone(),
                        nome: "chave.resolvida".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "pedido_id": ped.id,
                            "nome": ped.nome,
                            "servico": ped.servico,
                            "estado": "recusada",
                        }),
                        criado_em: agora_s,
                    },
                )
                .await
                {
                    break '__tx_c5 DesfechoTx::Reverter(e);
                }

                DesfechoTx::Confirmar(ped)
            },
        )?;

        Ok(pedido_res)
    }

    /// Expira pedidos `chaves_pedidos` pendentes cujo TTL de `24 h` venceu (`expira_em <= agora_s`)
    /// em transação `BEGIN IMMEDIATE` (com PRAGMAs), sem expirar pedidos recém-criados de terceiros.
    pub async fn expirar_pedidos_chave(&self, agora_s: i64) -> Result<u64, ErroC5> {
        tx_imediata!(&self.pool_nucleo, "expirar_pedidos_chave", async |conn| {
            let res = sqlx::query(
                "UPDATE chaves_pedidos \
                    SET estado = 'expirada' \
                  WHERE estado = 'pendente' AND expira_em <= ?1",
            )
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("expirar_pedidos_chave", e))?;
            Ok(res.rows_affected())
        })
    }

    // ---------------------------------------------------------------------
    // 8. Auditoria append-only e `eventos_consumo` em `eventos.db` (§8.2)
    // ---------------------------------------------------------------------

    /// Registra tentativa bloqueada em caminho trancado `C5-07.3` em `eventos.db`
    /// (`pessoa`, `area_id`, `caminho_rel` e `motivo` — **estritamente sem conteúdo de arquivo**).
    pub async fn registrar_auditoria_caminho_trancado(
        &self,
        pessoa: &str,
        area_id: &str,
        caminho_rel: &str,
        motivo: &str,
        agora_s: i64,
    ) -> Result<i64, ErroC5> {
        let pessoa_ok = validar_identificador_simples(pessoa, "pessoa", 128)?;
        validar_id_area(area_id)?;
        let caminho_ok = validar_identificador_simples(caminho_rel, "caminho_rel", 1_024)?;
        let motivo_ok = validar_identificador_simples(motivo, "motivo", 240)?;

        self.registrar_auditoria_c5(&EntradaAuditoriaC5 {
            categoria: "caminho_trancado".to_owned(),
            acao: "acesso_bloqueado".to_owned(),
            pessoa: pessoa_ok,
            area_id: area_id.to_owned(),
            alvo: caminho_ok,
            motivo: motivo_ok,
            resultado: "bloqueado_403".to_owned(),
            detalhes: json!({ "regra": "C5-07.3" }),
            criado_em: agora_s,
        })
        .await
    }

    /// Grava registro append-only em `auditoria_c5` (`eventos.db`), recusando qualquer payload
    /// que contenha chaves de segredo, conteúdo bruto ou teclas de terminal.
    pub async fn registrar_auditoria_c5(
        &self,
        entrada: &EntradaAuditoriaC5,
    ) -> Result<i64, ErroC5> {
        if json_contem_campo_sensivel(&entrada.detalhes) {
            return Err(ErroC5::invalido(
                "auditoria.campo_sensivel_proibido",
                "Auditoria do Caderno 5 proíbe persistir segredos, conteúdo bruto ou teclas.",
            ));
        }
        let detalhes_json = serde_json::to_string(&entrada.detalhes).map_err(|_| {
            ErroC5::interno(
                "auditoria.serializacao_detalhes",
                "Falha ao serializar detalhes de auditoria.",
            )
        })?;

        tx_imediata!(&self.pool_eventos, "registrar_auditoria_c5", async |conn| {
            let id: i64 = sqlx::query_scalar(
                    "INSERT INTO auditoria_c5 \
                     (categoria, acao, pessoa, area_id, alvo, motivo, resultado, detalhes_json, criado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                     RETURNING id",
                )
                .bind(&entrada.categoria)
                .bind(&entrada.acao)
                .bind(&entrada.pessoa)
                .bind(&entrada.area_id)
                .bind(&entrada.alvo)
                .bind(&entrada.motivo)
                .bind(&entrada.resultado)
                .bind(&detalhes_json)
                .bind(entrada.criado_em)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("inserir auditoria_c5", e))?;
            Ok(id)
        },)
    }

    /// Purga a trilha `auditoria_c5` com `365` dias ou mais (`S-38`), em lote de até `lote` linhas
    /// (`1..=5000`) por chamada, pelo índice `idx_auditoria_c5_criado`; quem agenda chama de novo
    /// enquanto o retorno for igual ao lote. O corte é o menor entre `agora_s` e o relógio do banco,
    /// então nunca esbarra no gatilho `trg_auditoria_c5_imutavel_del`, que barra linha mais nova.
    pub async fn purgar_auditoria_c5_antiga(&self, agora_s: i64, lote: u32) -> Result<u64, ErroC5> {
        let lote_i64 = i64::from(lote.clamp(1, LOTE_MAX_PURGA_AUDITORIA_C5));
        tx_imediata!(
            &self.pool_eventos,
            "purgar_auditoria_c5_antiga",
            async |conn| {
                let res = sqlx::query(
                    "DELETE FROM auditoria_c5                       WHERE id IN (                             SELECT id FROM auditoria_c5                              WHERE criado_em <= MIN(?1, CAST(strftime('%s', 'now') AS INTEGER)) - ?2                              ORDER BY criado_em                              LIMIT ?3)",
                )
                .bind(agora_s)
                .bind(RETENCAO_AUDITORIA_C5_S)
                .bind(lote_i64)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("purgar_auditoria_c5_antiga", e))?;
                Ok(res.rows_affected())
            },
        )
    }

    /// Consulta registros recentes de `auditoria_c5` (`eventos.db`) com filtro opcional.
    pub async fn listar_auditoria_c5(
        &self,
        categoria: Option<&str>,
        area_id: Option<&str>,
        limite: usize,
    ) -> Result<Vec<RegistroAuditoriaC5Persistido>, ErroC5> {
        let lim_i64 = i64::try_from(limite.clamp(1, 500)).unwrap_or(500);
        let linhas: Vec<RegistroAuditoriaC5Persistido> = sqlx::query_as(
            "SELECT id, categoria, acao, pessoa, area_id, alvo, motivo, resultado, detalhes_json, criado_em \
               FROM auditoria_c5 \
              WHERE (?1 IS NULL OR categoria = ?1) \
                AND (?2 IS NULL OR area_id = ?2) \
              ORDER BY id DESC \
              LIMIT ?3",
        )
        .bind(categoria)
        .bind(area_id)
        .bind(lim_i64)
        .fetch_all(&self.pool_eventos)
        .await
        .map_err(|e| mapear_erro_sqlx("listar_auditoria_c5", e))?;
        Ok(linhas)
    }

    /// Enfileira um evento de domínio do Caderno 5 em `nucleo.db::eventos_outbox` (`CM-2.4`,
    /// fonte única de `seq_global`), recusando estritamente eventos efêmeros `tela.abrir_arquivo` /
    /// `tela.abrir_pasta` (`C5-17.3`) e qualquer chave sensível no envelope JSON. Nunca grava
    /// diretamente em `eventos.db::eventos_consumo` (projeção ocorre via `drenar_eventos_outbox`
    /// ou pelo dreno `drenar_outbox_async` do servidor).
    pub async fn registrar_evento_consumo_c5(
        &self,
        evento: &NovoEventoConsumoC5,
    ) -> Result<i64, ErroC5> {
        tx_imediata!(
            &self.pool_nucleo,
            "registrar_evento_consumo_c5",
            async |conn| enfileirar_evento_outbox_na_tx(conn, evento).await,
        )
    }

    /// Lista eventos pendentes (`copiado_em IS NULL`) em `nucleo.db::eventos_outbox` ordenados
    /// por `seq_global ASC`.
    pub async fn listar_eventos_outbox_pendentes(
        &self,
        limite: usize,
    ) -> Result<Vec<EventoOutboxC5Persistido>, ErroC5> {
        let lim_i64 = i64::try_from(limite.clamp(1, 500)).unwrap_or(500);
        let linhas: Vec<EventoOutboxC5Persistido> = sqlx::query_as(
            "SELECT seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, \
                    envelope_json, criado_em, copiado_em \
               FROM eventos_outbox \
              WHERE copiado_em IS NULL \
              ORDER BY seq_global ASC \
              LIMIT ?1",
        )
        .bind(lim_i64)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("listar_eventos_outbox_pendentes", e))?;
        Ok(linhas)
    }

    /// Drena eventos pendentes de `nucleo.db::eventos_outbox` para `eventos.db::eventos_consumo`
    /// preservando `seq_global` 1:1 com `ON CONFLICT(seq_global) DO NOTHING` (idempotente e
    /// compatível com `CM-2.4` / `drenar_outbox_async`), marcando `copiado_em` e podando copiados
    /// antigos (`> 60 s`).
    pub async fn drenar_eventos_outbox(&self, agora_s: i64) -> Result<u64, ErroC5> {
        const LOTE: i64 = 256;
        let mut total_copiados = 0u64;

        loop {
            let lote: Vec<EventoOutboxC5Persistido> = sqlx::query_as(
                "SELECT seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, \
                        envelope_json, criado_em, copiado_em \
                   FROM eventos_outbox \
                  WHERE copiado_em IS NULL \
                  ORDER BY seq_global ASC \
                  LIMIT ?1",
            )
            .bind(LOTE)
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlx("drenar_eventos_outbox ler", e))?;

            if lote.is_empty() {
                break;
            }
            let tamanho_lote = lote.len();
            let seqs_lote: Vec<i64> = lote.iter().map(|ev| ev.seq_global).collect();

            let inseridos_lote = tx_imediata!(
                &self.pool_eventos,
                "drenar_eventos_outbox_inserir",
                async |conn| {
                    let mut inseridos = 0u64;
                    for ev in &lote {
                        let tam_bytes =
                            u64_para_i64(ev.envelope_json.len() as u64, "tamanho_bytes")?;
                        let res = sqlx::query(
                            "INSERT INTO eventos_consumo \
                             (seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, \
                              envelope_json, tamanho_bytes, criado_em) \
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
                             ON CONFLICT(seq_global) DO NOTHING",
                        )
                        .bind(ev.seq_global)
                        .bind(ev.evento_id)
                        .bind(&ev.sessao_id)
                        .bind(&ev.no_id)
                        .bind(&ev.area_id)
                        .bind(&ev.pessoa)
                        .bind(&ev.nome)
                        .bind(&ev.hora)
                        .bind(&ev.envelope_json)
                        .bind(tam_bytes)
                        .bind(ev.criado_em)
                        .execute(&mut *conn)
                        .await
                        .map_err(|e| mapear_erro_sqlx("drenar_eventos_outbox inserir", e))?;
                        inseridos = inseridos.saturating_add(res.rows_affected());
                    }
                    Ok(inseridos)
                },
            )?;

            tx_imediata!(
                &self.pool_nucleo,
                "drenar_eventos_outbox_marcar",
                async |conn| {
                    for seq in &seqs_lote {
                        sqlx::query(
                            "UPDATE eventos_outbox \
                                SET copiado_em = ?1 \
                              WHERE seq_global = ?2 AND copiado_em IS NULL",
                        )
                        .bind(agora_s)
                        .bind(*seq)
                        .execute(&mut *conn)
                        .await
                        .map_err(|e| mapear_erro_sqlx("drenar_eventos_outbox marcar", e))?;
                    }
                    let corte_poda = agora_s.saturating_sub(60);
                    sqlx::query(
                        "DELETE FROM eventos_outbox \
                          WHERE copiado_em IS NOT NULL AND copiado_em < ?1",
                    )
                    .bind(corte_poda)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("drenar_eventos_outbox podar", e))?;
                    Ok(())
                },
            )?;

            total_copiados = total_copiados.saturating_add(inseridos_lote);
            if (tamanho_lote as i64) < LOTE {
                break;
            }
        }

        Ok(total_copiados)
    }

    /// Lista eventos persistidos em `eventos_consumo` (`eventos.db`) com filtro opcional.
    pub async fn listar_eventos_consumo_c5(
        &self,
        area_id: Option<&str>,
        nome: Option<&str>,
        limite: usize,
    ) -> Result<Vec<EventoConsumoC5Persistido>, ErroC5> {
        let lim_i64 = i64::try_from(limite.clamp(1, 500)).unwrap_or(500);
        let linhas: Vec<EventoConsumoC5Persistido> = sqlx::query_as(
            "SELECT seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, \
                    envelope_json, tamanho_bytes, criado_em \
               FROM eventos_consumo \
              WHERE (?1 IS NULL OR area_id = ?1) \
                AND (?2 IS NULL OR nome = ?2) \
              ORDER BY seq_global ASC \
              LIMIT ?3",
        )
        .bind(area_id)
        .bind(nome)
        .bind(lim_i64)
        .fetch_all(&self.pool_eventos)
        .await
        .map_err(|e| mapear_erro_sqlx("listar_eventos_consumo_c5", e))?;
        Ok(linhas)
    }

    /// Verifica `PRAGMA integrity_check == "ok"` e `PRAGMA foreign_key_check` vazio em ambos os
    /// bancos do split (`nucleo.db` e `eventos.db`).
    pub async fn verificar_integridade_bancos(&self) -> Result<(), ErroC5> {
        for (rotulo, pool) in [
            ("nucleo.db", &self.pool_nucleo),
            ("eventos.db", &self.pool_eventos),
        ] {
            let ic: String = sqlx::query_scalar("PRAGMA integrity_check")
                .fetch_one(pool)
                .await
                .map_err(|e| mapear_erro_sqlx(rotulo, e))?;
            if ic != "ok" {
                return Err(ErroC5::interno(
                    "banco.integridade_falhou",
                    format!("{rotulo}: PRAGMA integrity_check retornou '{ic}'."),
                ));
            }
            let fks: Vec<(String, Option<i64>, String, i64)> =
                sqlx::query_as("PRAGMA foreign_key_check")
                    .fetch_all(pool)
                    .await
                    .map_err(|e| mapear_erro_sqlx(rotulo, e))?;
            if !fks.is_empty() {
                return Err(ErroC5::interno(
                    "banco.fk_corrompida",
                    format!(
                        "{rotulo}: PRAGMA foreign_key_check encontrou {} violação(ões).",
                        fks.len()
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// Helper para validar rapidamente contexto de aparelho/conta no cofre pessoal (usado na camada
/// de aplicação e testes sem duplicar `EscopoAcessoConta`/`EscopoAparelho`).
pub fn contexto_pessoal_operacao_valido() -> ContextoAutorizacaoC5 {
    ContextoAutorizacaoC5 {
        autenticado: true,
        cookie_legado_ou_auxiliar: false,
        parametro_proibido_na_query: false,
        autenticado_por_cookie: false,
        origem_nativa_com_cookie: false,
        origem_valida: true,
        fetch_site: crate::c5::arquivos_e_previas::FetchSite::SameOrigin,
        tipo_ator: TipoAtor::Pessoa,
        papel_conta: PapelConta::Membro,
        escopo_acesso: EscopoAcessoConta::Completo,
        escopo_aparelho: EscopoAparelho::Operacao,
        nivel3_confirmado: false,
        papel_area: Some(PapelArea::Operador),
        area_arquivada: false,
        autorizado_no_s22: true,
    }
}

// =========================================================================
// Prompts prontos customizados e ativações por escopo (`C5-34.4`, `prompts_prontos`, migração 052)
// =========================================================================

#[derive(Debug)]
struct LinhaPromptPronto {
    id: String,
    slug: String,
    escopo: String,
    origem: String,
    area_id: Option<String>,
    pessoa: Option<String>,
    categoria: String,
    nome: String,
    resumo: String,
    corpo: String,
    variaveis_json: String,
    ligado: i64,
    etag: String,
    criado_por: String,
    criado_em: i64,
    atualizado_em: i64,
}
impl_from_row_sqlite!(LinhaPromptPronto {
    id,
    slug,
    escopo,
    origem,
    area_id,
    pessoa,
    categoria,
    nome,
    resumo,
    corpo,
    variaveis_json,
    ligado,
    etag,
    criado_por,
    criado_em,
    atualizado_em,
});

const COLUNAS_PROMPT_PRONTO: &str = "id, slug, escopo, origem, area_id, pessoa, categoria, nome, \
     resumo, corpo, variaveis_json, ligado, etag, criado_por, criado_em, atualizado_em";

impl LinhaPromptPronto {
    fn tentar_converter(self) -> Result<PromptPronto, ErroC5> {
        let corrompido = || {
            ErroC5::interno(
                "prompts.linha_corrompida",
                "Linha de prompts_prontos fora da forma esperada.",
            )
        };
        let escopo = EscopoPrompt::de_str(&self.escopo).ok_or_else(corrompido)?;
        let origem = OrigemPrompt::de_str(&self.origem).ok_or_else(corrompido)?;
        let variaveis: Vec<String> =
            serde_json::from_str(&self.variaveis_json).map_err(|_| corrompido())?;
        Ok(PromptPronto {
            id: self.id,
            slug: self.slug,
            escopo,
            origem,
            area_id: self.area_id,
            pessoa: self.pessoa,
            categoria: self.categoria,
            nome: self.nome,
            resumo: self.resumo,
            corpo: self.corpo,
            variaveis,
            ligado: self.ligado != 0,
            etag: self.etag,
            criado_por: self.criado_por,
            criado_em: self.criado_em,
            atualizado_em: self.atualizado_em,
        })
    }
}

fn mapear_erro_prompt(contexto: &str, e: sqlx::Error) -> ErroC5 {
    let mapeado = mapear_erro_sqlx(contexto, e);
    if mapeado.codigo == "banco.duplicado" {
        ErroC5::conflito(
            "prompts.slug_duplicado",
            "Já existe um prompt com este slug neste escopo.",
        )
    } else {
        mapeado
    }
}

fn serializar_variaveis_prompt(variaveis: &[String]) -> Result<String, ErroC5> {
    serde_json::to_string(variaveis).map_err(|_| {
        ErroC5::interno(
            "prompts.serializacao_variaveis",
            "Falha ao serializar as variáveis do prompt.",
        )
    })
}

/// Confere, dentro da transação, se o ator enxerga o prompt: `pessoal` só o titular, `equipe` só
/// quem tem acesso à área. Qualquer recusa vira o mesmo `404` (sem oráculo).
async fn prompt_visivel_na_tx(
    conn: &mut SqliteConnection,
    ctx: &ContextoAutorizacaoC5,
    pessoa_atual: &str,
    prompt: &PromptPronto,
) -> Result<(), ErroC5> {
    match prompt.escopo {
        EscopoPrompt::Pessoal => {
            let dono = prompt.pessoa.as_deref().unwrap_or("");
            if igualdade_tempo_constante(dono.as_bytes(), pessoa_atual.as_bytes()) {
                Ok(())
            } else {
                Err(erro_prompt_nao_encontrado())
            }
        }
        EscopoPrompt::Equipe => {
            let area = prompt.area_id.as_deref().unwrap_or("");
            verificar_acesso_area_na_tx(conn, ctx, pessoa_atual, area, false)
                .await
                .map(|_| ())
                .map_err(|_| erro_prompt_nao_encontrado())
        }
    }
}

/// Carrega um prompt pelo id e aplica as travas de escrita: `404` sem oráculo se o ator não o
/// enxerga, `403` se é de equipe e o ator não é administrador, e a área em escrita (arquivada → `403`).
async fn carregar_prompt_para_escrita_na_tx(
    conn: &mut SqliteConnection,
    ctx: &ContextoAutorizacaoC5,
    pessoa_atual: &str,
    id: &str,
) -> Result<PromptPronto, ErroC5> {
    let linha: Option<LinhaPromptPronto> = sqlx::query_as(&format!(
        "SELECT {COLUNAS_PROMPT_PRONTO} FROM prompts_prontos WHERE id = ?1"
    ))
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| mapear_erro_prompt("ler prompts_prontos", e))?;
    let Some(linha) = linha else {
        return Err(erro_prompt_nao_encontrado());
    };
    let atual = linha.tentar_converter()?;
    prompt_visivel_na_tx(conn, ctx, pessoa_atual, &atual).await?;
    if atual.escopo == EscopoPrompt::Equipe {
        let area = atual.area_id.clone().unwrap_or_default();
        let papel = verificar_acesso_area_na_tx(conn, ctx, pessoa_atual, &area, true).await?;
        let mut ctx_real = ctx.clone();
        ctx_real.papel_area = Some(papel);
        autorizar_escrita_prompt(&ctx_real, EscopoPrompt::Equipe)?;
    }
    Ok(atual)
}

impl RepositorioC5 {
    /// Lista os prompts customizados visíveis ao ator (`GET /api/v1/prompts`, `C5-34.4`): os
    /// `pessoal` do próprio titular e, com `area_id`, os `equipe` daquela área (acesso real conferido
    /// em `areas` + `areas_membros` + `politica_acesso`). Os 17 embarcados (`fabrica`) não vêm do
    /// banco e ficam para a camada que junta o catálogo.
    pub async fn listar_prompts_prontos(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        filtro: &FiltroPrompts,
    ) -> Result<Vec<PromptPronto>, ErroC5> {
        let area = filtro.area_id.as_deref();
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Leitura, area.is_some(), false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        if let Some(a) = area {
            validar_id_area(a)?;
        }
        let categoria = match filtro.categoria.as_deref() {
            Some(c) => Some(validar_categoria_prompt(c)?),
            None => None,
        };
        let escopo = filtro.escopo.map(EscopoPrompt::como_str);

        let linhas: Vec<LinhaPromptPronto> =
            tx_imediata!(&self.pool_nucleo, "listar_prompts_prontos", async |conn| {
                if let Some(a) = area {
                    let _ = verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, a, false).await?;
                }
                sqlx::query_as(&format!(
                    "SELECT {COLUNAS_PROMPT_PRONTO} FROM prompts_prontos \
                      WHERE ((escopo = 'pessoal' AND pessoa = ?1) \
                             OR (escopo = 'equipe' AND ?2 IS NOT NULL AND area_id = ?2)) \
                        AND (?3 IS NULL OR escopo = ?3) \
                        AND (?4 IS NULL OR categoria = ?4) \
                      ORDER BY escopo, slug, id"
                ))
                .bind(&pessoa_ok)
                .bind(area)
                .bind(escopo)
                .bind(categoria.as_deref())
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_prompt("listar prompts_prontos", e))
            })?;

        let q = filtro.q.as_deref().unwrap_or("");
        let mut saida = Vec::with_capacity(linhas.len());
        for linha in linhas {
            let p = linha.tentar_converter()?;
            if prompt_casa_busca(&p, q) {
                saida.push(p);
            }
        }
        Ok(saida)
    }

    /// Cria um prompt customizado (`POST /api/v1/prompts`, `C5-34.4`) em `BEGIN IMMEDIATE`:
    /// `pessoal` grava o ator como titular; `equipe` exige `area_id`, acesso de escrita real à área e
    /// conta `administrador`. Slug repetido no mesmo escopo → `409 prompts.slug_duplicado`. A
    /// `Idempotency-Key` é da camada HTTP (`idempotencia_http`).
    pub async fn criar_prompt_pronto(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        pedido: &PedidoCriarPrompt,
        agora_s: i64,
    ) -> Result<PromptPronto, ErroC5> {
        autorizar_escrita_prompt(ctx, pedido.escopo)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        let (area_id, pessoa) = match pedido.escopo {
            EscopoPrompt::Pessoal => {
                if pedido.area_id.is_some() {
                    return Err(ErroC5::invalido(
                        "prompts.area_indevida",
                        "Prompt pessoal não leva area_id.",
                    ));
                }
                (None, Some(pessoa_ok.clone()))
            }
            EscopoPrompt::Equipe => {
                let Some(a) = pedido.area_id.as_deref() else {
                    return Err(ErroC5::invalido(
                        "prompts.area_obrigatoria",
                        "Prompt de equipe exige area_id.",
                    ));
                };
                validar_id_area(a)?;
                (Some(a.to_owned()), None)
            }
        };
        let slug = validar_slug_prompt(&pedido.slug)?;
        let campos = validar_campos_prompt(
            &pedido.nome,
            pedido.resumo.as_deref(),
            &pedido.categoria,
            &pedido.corpo,
            pedido.variaveis.as_deref(),
        )?;
        let origem = pedido.origem.unwrap_or(OrigemPrompt::Customizado);
        let variaveis_json = serializar_variaveis_prompt(&campos.variaveis)?;
        let id = format!(
            "{PREFIXO_ID_PROMPT}{}",
            gerar_token_csprng_hex(BYTES_ID_PROMPT)?
        );
        let etag = gerar_token_csprng_hex(16)?;

        let prompt = tx_imediata!(&self.pool_nucleo, "criar_prompt_pronto", async |conn| {
            if let Some(a) = area_id.as_deref() {
                let papel = verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, a, true).await?;
                let mut ctx_real = ctx.clone();
                ctx_real.papel_area = Some(papel);
                autorizar_escrita_prompt(&ctx_real, EscopoPrompt::Equipe)?;
            }
            sqlx::query(
                "INSERT INTO prompts_prontos \
                 (id, slug, escopo, origem, area_id, pessoa, categoria, nome, resumo, corpo, \
                  variaveis_json, ligado, etag, criado_por, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, ?12, ?13, ?14, ?14)",
            )
            .bind(&id)
            .bind(&slug)
            .bind(pedido.escopo.como_str())
            .bind(origem.como_str())
            .bind(area_id.as_deref())
            .bind(pessoa.as_deref())
            .bind(&campos.categoria)
            .bind(&campos.nome)
            .bind(&campos.resumo)
            .bind(&campos.corpo)
            .bind(&variaveis_json)
            .bind(&etag)
            .bind(&pessoa_ok)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_prompt("inserir prompts_prontos", e))?;
            Ok(PromptPronto {
                id: id.clone(),
                slug: slug.clone(),
                escopo: pedido.escopo,
                origem,
                area_id: area_id.clone(),
                pessoa: pessoa.clone(),
                categoria: campos.categoria.clone(),
                nome: campos.nome.clone(),
                resumo: campos.resumo.clone(),
                corpo: campos.corpo.clone(),
                variaveis: campos.variaveis.clone(),
                ligado: true,
                etag: etag.clone(),
                criado_por: pessoa_ok.clone(),
                criado_em: agora_s,
                atualizado_em: agora_s,
            })
        })?;

        self.auditar_prompt("prompt.criar", &pessoa_ok, &prompt, agora_s)
            .await?;
        Ok(prompt)
    }

    /// Atualiza um prompt customizado (`PATCH /api/v1/prompts/{id}`): `403` em prompt de fábrica,
    /// `404` sem oráculo fora do acesso, `403` em equipe sem `administrador`, e CAS por `etag_base`
    /// (`409 prompts.conflito_versao` em divergência, inclusive concorrente).
    pub async fn atualizar_prompt_pronto(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        id: &str,
        pedido: &PedidoAtualizarPrompt,
        agora_s: i64,
    ) -> Result<PromptPronto, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        conferir_id_prompt_para_escrita(id)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        let novo_etag = gerar_token_csprng_hex(16)?;

        let prompt = tx_imediata!(&self.pool_nucleo, "atualizar_prompt_pronto", async |conn| {
            let atual = carregar_prompt_para_escrita_na_tx(conn, ctx, &pessoa_ok, id).await?;
            if !igualdade_tempo_constante(atual.etag.as_bytes(), pedido.etag_base.as_bytes()) {
                return Err(ErroC5::conflito(
                    "prompts.conflito_versao",
                    "O prompt mudou desde a última leitura (etag_base divergente).",
                ));
            }
            let campos = validar_campos_prompt(
                pedido.nome.as_deref().unwrap_or(&atual.nome),
                Some(pedido.resumo.as_deref().unwrap_or(&atual.resumo)),
                pedido.categoria.as_deref().unwrap_or(&atual.categoria),
                pedido.corpo.as_deref().unwrap_or(&atual.corpo),
                Some(pedido.variaveis.as_deref().unwrap_or(&atual.variaveis)),
            )?;
            let ligado = pedido.ligado.unwrap_or(atual.ligado);
            let variaveis_json = serializar_variaveis_prompt(&campos.variaveis)?;
            let upd = sqlx::query(
                "UPDATE prompts_prontos \
                    SET nome = ?1, resumo = ?2, categoria = ?3, corpo = ?4, variaveis_json = ?5, \
                        ligado = ?6, etag = ?7, atualizado_em = ?8 \
                  WHERE id = ?9 AND etag = ?10",
            )
            .bind(&campos.nome)
            .bind(&campos.resumo)
            .bind(&campos.categoria)
            .bind(&campos.corpo)
            .bind(&variaveis_json)
            .bind(i64::from(ligado))
            .bind(&novo_etag)
            .bind(agora_s)
            .bind(id)
            .bind(&atual.etag)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_prompt("atualizar prompts_prontos", e))?;
            if upd.rows_affected() != 1 {
                return Err(ErroC5::conflito(
                    "prompts.conflito_versao",
                    "O prompt mudou desde a última leitura (etag_base divergente).",
                ));
            }
            Ok(PromptPronto {
                nome: campos.nome,
                resumo: campos.resumo,
                categoria: campos.categoria,
                corpo: campos.corpo,
                variaveis: campos.variaveis,
                ligado,
                etag: novo_etag.clone(),
                atualizado_em: agora_s,
                ..atual
            })
        })?;

        self.auditar_prompt("prompt.atualizar", &pessoa_ok, &prompt, agora_s)
            .await?;
        Ok(prompt)
    }

    /// Remove um prompt customizado (`DELETE /api/v1/prompts/{id}`), com as mesmas travas do
    /// `PATCH`; `etag_base`, quando vier, também é conferido (`409` em divergência).
    pub async fn remover_prompt_pronto(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        id: &str,
        etag_base: Option<&str>,
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        conferir_id_prompt_para_escrita(id)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;

        let removido = tx_imediata!(&self.pool_nucleo, "remover_prompt_pronto", async |conn| {
            let atual = carregar_prompt_para_escrita_na_tx(conn, ctx, &pessoa_ok, id).await?;
            if let Some(etag) = etag_base
                && !igualdade_tempo_constante(atual.etag.as_bytes(), etag.as_bytes())
            {
                return Err(ErroC5::conflito(
                    "prompts.conflito_versao",
                    "O prompt mudou desde a última leitura (etag_base divergente).",
                ));
            }
            let del = sqlx::query("DELETE FROM prompts_prontos WHERE id = ?1 AND etag = ?2")
                .bind(id)
                .bind(&atual.etag)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_prompt("remover prompts_prontos", e))?;
            if del.rows_affected() != 1 {
                return Err(ErroC5::conflito(
                    "prompts.conflito_versao",
                    "O prompt mudou desde a última leitura (etag_base divergente).",
                ));
            }
            Ok(atual)
        })?;

        self.auditar_prompt("prompt.remover", &pessoa_ok, &removido, agora_s)
            .await
    }

    /// Trilha `auditoria_c5` da criação, edição e remoção de prompt, sem o corpo (`C5-44`), na
    /// categoria própria `prompt` (`C5-34.4`; `CHECK` da `006-auditoria-c5-retencao.sql`).
    async fn auditar_prompt(
        &self,
        acao: &str,
        pessoa: &str,
        prompt: &PromptPronto,
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        self.registrar_auditoria_c5(&EntradaAuditoriaC5 {
            categoria: CATEGORIA_AUDITORIA_PROMPT.to_owned(),
            acao: acao.to_owned(),
            pessoa: pessoa.to_owned(),
            area_id: prompt.area_id.clone().unwrap_or_default(),
            alvo: prompt.id.clone(),
            motivo: String::new(),
            resultado: "ok".to_owned(),
            detalhes: json!({
                "slug": prompt.slug,
                "escopo": prompt.escopo.como_str(),
                "origem": prompt.origem.como_str(),
                "categoria": prompt.categoria,
            }),
            criado_em: agora_s,
        })
        .await
        .map(|_| ())
    }
}

#[path = "ideias_repo.rs"]
mod ideias_repo;

pub use ideias_repo::ResultadoProporIdeiasMcp;
