//! Camada de persistência SQLite tipada (`sqlx`) do Caderno 11 (`N4f` · v1.5 · §10 `C11-40`):
//! `nucleo.db` + `eventos.db` (sem `redb`, sem `INSERT OR REPLACE`, exclusivamente `try_get`).
//!
//! Reúne:
//! - DDL canônico idempotente (`2×`) para [`DDL_NUCLEO_C11`] (`13` tabelas `rede_*`, `7` índices,
//!   `42` gatilhos, sementes) e [`DDL_EVENTOS_C11`] (`4` tabelas `rede_*`, `3` índices + pré-requisitos
//!   `registro` e `eventos_consumo_meta`), compatível com `abrir_conjunto_bancos` (`v49`+`v3`);
//! - macro local `impl_from_row_sqlite!` gerando `sqlx::FromRow` exclusivamente via `sqlx::Row::try_get`;
//! - macro local `tx_imediata!` garantindo `BEGIN IMMEDIATE` `Send`-safe sob `tokio::spawn` com
//!   `COMMIT` em `Ok` e `ROLLBACK` limpo em `Err` ou cancelamento;
//! - [`RepositorioC11`] acoplando os domínios puros de `firewall_e_emergencia`, `bloqueios_e_escudos`
//!   e `banda_e_contagem` à persistência real em SQLite com CAS atômico, proteção contra recuo de
//!   relógio, proteção contra overflow aritmético e auditoria sanitizada em `eventos.db` (zero tokens
//!   crus de confirmação, sem colidir `seq_global` de `eventos_consumo` / outbox `CM-2.4`).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};

use crate::c11::banda_e_contagem::{
    AcaoCota, AcaoCotaItem, AlvoLimiteTipo, AmostraBalde, COLETA_INTERVALO_MAX_S,
    COLETA_INTERVALO_MIN_S, ClasseBanda, ConfigClasseBanda, ConfigCotaMensal,
    ContextoAlvosInterativos, DiffExposicao, DirecaoCota, EntidadeInterfaceNo, EntradaLimiteItem,
    EstadoRedeNo, GraoUsoRede, ItemExposicao, JANELA_USO_DIA_MAX_S, JANELA_USO_HORA_MAX_S,
    JANELA_USO_MINUTO_MAX_S, LIMPEZA_LOTE_MAX_LINHAS, MapaDonosEntidades, MarcoInterfaceWan,
    PICO_PISO_MAX_KBIT, PICO_PISO_MIN_KBIT, SerieUsoRede, SituacaoExposicao, TipoEntidadeRede,
    alinhar_balde_utc, aplicar_cardinalidade_balde, calcular_diff_exposicao, filtrar_uso_para_ator,
    validar_boot_id, validar_config_banda_e_classes, validar_estado_rede_no,
    validar_janela_consulta_uso, validar_limite_item,
};
use crate::c11::bloqueios_e_escudos::{
    BLOQUEIOS_MAXIMO_ATIVOS, BloqueioAtivoRef, CamadaBloqueio, ConfigEscudoL4, ConfigEscudoL7,
    ContextoValidacaoBloqueio, EntradaNovoBloqueio, IndiceBloqueiosL7, ModoEscudo, OrigemBloqueio,
    OrigemDinamicaProtegida, eh_bloqueio_amplo, validar_nova_protecao, validar_novo_bloqueio,
};
use crate::c11::firewall_e_emergencia::{
    AcaoPorta, AcaoReconciliacaoAlteracao, AlteracaoDuasFases, BloqueioAmploDocumento,
    CamadaBloqueioPolitica, ClasseBandaDocumento, ConjuntosProvaKernel,
    DOCUMENTO_POLITICA_MAX_BYTES, DocumentoPoliticaAjudante, EntradaRegraPorta,
    EstadoAlteracaoRede, EstadoVigiaAjudante, FaixaFecharAtiva, GanchoPorta, LimiteBandaDocumento,
    ModoEscudoDocumento, ModoGestaoFirewall, MotivoPolitica, MotorRegraPorta, PRAZO_REVERSAO_MAX_S,
    PRAZO_REVERSAO_MIN_S, PlanoMudancaEmergencia, ProtocoloPorta, RegraPortaDocumento,
    RegraPortaValidada, ResultadoConfirmacaoAlteracao, TipoAlteracaoRede,
    abrir_alteracao_duas_fases, reconciliar_alteracao_pos_religada,
    remocao_regra_porta_exige_duas_fases, validar_confirmacao_alteracao,
    validar_mudanca_emergencia, validar_regra_porta,
};
use crate::c11::{
    AtorRede, CidrCanonico, ContextoCadeiaC804, ERRO_ALTERACAO_EM_ANDAMENTO,
    ERRO_ALTERACAO_VENCIDA, ERRO_BLOQUEIO_AMPLO_SEM_ALTERACAO, ERRO_BLOQUEIO_COBRE_PROTEGIDO,
    ERRO_BLOQUEIO_FAIXA_RESERVADA, ERRO_BLOQUEIOS_MAXIMO, ERRO_CONFLITO,
    ERRO_EMERGENCIA_COBERTA_POR_FECHAR, ERRO_ENTRADA_INVALIDA, ERRO_EXIGE_DUAS_FASES,
    ERRO_GARANTIAS_ACIMA_DE_100, ERRO_INTERATIVO_ABAIXO_DO_PISO, ERRO_ITEM_INTERATIVO,
    ERRO_JANELA_INVALIDA, ERRO_LIMITES_MAXIMO, ERRO_NAO_AUTENTICADO, ERRO_ORIGEM_INVALIDA,
    ERRO_PORTA_PROIBIDA, ERRO_PORTA_SO_ORIGEM_RESTRITA, ERRO_PROTEGIDOS_MAXIMO,
    ERRO_REQUER_ADMINISTRADOR, ERRO_REQUER_NIVEL3, ERRO_SOMENTE_APPS, ERRO_USAR_FLUXO_EMERGENCIA,
    ErroC11, EscopoFaixaReservada, FamiliaIp, OperacaoHttpRede, ProvaNivel3Rede, TokenConfirmacao,
    autorizar_operacao_http, contem_controle, sha256_hex, validar_hash_sha256_hex,
    validar_interface_rede,
};

/// Teto legado de linhas lidas por consulta de agregação em `eventos.db` (zero varredura ilimitada).
pub const MAX_LINHAS_CONSULTA_USO: i64 = 50_000;

/// Teto de segurança para séries temporais já filtradas em `consultar_uso_rede` (cobre integralmente
/// janelas válidas como `48 h × 100` entidades/min = `288.100` pontos; acima disso recusa com
/// `rede.janela_invalida` em vez de truncar silenciosamente).
pub const MAX_LINHAS_SERIES_CONSULTA_USO: i64 = 300_000;

/// Máximo de versões de política retornadas em `GET /api/v1/config/rede/politica` (`C11-38`).
pub const MAX_VERSOES_POLITICA_LISTA: u32 = 50;

/// Eventos canônicos de rede aceitos no outbox `CM-2.4` (`C11-39.1`).
pub const EVENTOS_REDE_CANONICOS: &[&str] = &[
    "rede.alteracao",
    "rede.bloqueio",
    "rede.cota",
    "rede.pico",
    "rede.exposicao",
    "rede.deriva",
];

// ── DDL canônico idempotente (`CADERNO-11` v1.5 §10 `C11-40`) ───────────────────────────────

/// DDL canônico idempotente do Caderno 11 v1.5 para `nucleo.db` (`§10.1.A` + `§10.1.B`).
///
/// Compatível tanto em execução isolada quanto aplicado sobre `v49` (`abrir_conjunto_bancos`):
/// - `CREATE ... IF NOT EXISTS` exclusivamente;
/// - sementes exclusivamente via `ON CONFLICT(...) DO NOTHING` (zero `INSERT OR REPLACE`);
/// - `13` tabelas `rede_*` (`12` de `C11-40` + `rede_escudo_resumos_emitidos`), `7` índices
///   nomeados (`6` de `C11-40` + `idx_rede_bloqueios_origem_criado`) e `42` gatilhos normativos.
pub const DDL_NUCLEO_C11: &str = r#"
-- 10.1.A Pré-requisitos mínimos, só para execução isolada (donos canônicos: CADERNO-3 v1.1 / v49)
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
-- Forma oficial de `auth_desafios` (dono: 049-banco-unico.sql); copiada verbatim do esquema oficial.
CREATE TABLE IF NOT EXISTS auth_desafios (
    id                      TEXT PRIMARY KEY CHECK (length(id) >= 32),
    tipo                    TEXT NOT NULL CHECK (tipo IN (
                                'pre_2fa_web',
                                'pre_2fa_primeira_entrada',
                                'webauthn_registro',
                                'webauthn_login',
                                'admin_nivel3',
                                'titular_reauth'
                            )),
    pessoa                  TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    aparelho_origem_id      TEXT,
    sessao_web_hash         TEXT,
    origem_http             TEXT NOT NULL DEFAULT '',
    ip_prefixo              TEXT NOT NULL DEFAULT '',
    acao_codigo             TEXT,
    acao_hash_sha256        TEXT CHECK (acao_hash_sha256 IS NULL OR length(acao_hash_sha256) = 64),
    resumo_canonico_json    TEXT NOT NULL DEFAULT '{}',
    estado_webauthn_enc     TEXT CHECK (estado_webauthn_enc IS NULL OR estado_webauthn_enc LIKE 'v2:%'),
    tentativas              INTEGER NOT NULL DEFAULT 0 CHECK (tentativas BETWEEN 0 AND 5),
    estado                  TEXT NOT NULL DEFAULT 'aberto'
                            CHECK (estado IN ('aberto', 'consumido', 'queimado', 'expirado')),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 300),
    CHECK (tipo NOT IN ('admin_nivel3', 'titular_reauth', 'webauthn_registro', 'webauthn_login')
           OR expira_em <= criado_em + 120),
    CHECK (tipo NOT IN ('admin_nivel3', 'titular_reauth')
           OR (pessoa IS NOT NULL AND acao_codigo IS NOT NULL AND acao_hash_sha256 IS NOT NULL)),
    CHECK (tipo NOT IN ('pre_2fa_web', 'webauthn_registro') OR pessoa IS NOT NULL),
    CHECK (estado != 'consumido' OR consumido_em IS NOT NULL)
);
-- Forma oficial de `ajudante_operacoes` (dono: 049-banco-unico.sql); copiada verbatim do esquema oficial.
CREATE TABLE IF NOT EXISTS ajudante_operacoes (
    id_operacao                 TEXT PRIMARY KEY CHECK (length(id_operacao) BETWEEN 16 AND 128),
    origem_autorizacao          TEXT NOT NULL DEFAULT 'nivel3_direto'
                                CHECK (origem_autorizacao IN (
                                    'nivel3_direto',
                                    'convite',
                                    'vigia_saude_warp',
                                    'admin_sessao',
                                    'vigia_rede'
                                )),
    convite_id                  TEXT REFERENCES auth_convites(id) ON DELETE RESTRICT,
    acao                        TEXT NOT NULL CHECK (acao IN (
                                    'usuario_criar',
                                    'usuario_suspender',
                                    'usuario_reativar',
                                    'area_criar_ou_arquivar',
                                    'area_aplicar_acessos',
                                    'app_unidade_gerir',
                                    'pacote_instalar_allowlist',
                                    'atualizacao_aplicar_assinada',
                                    'isolamento_conferir',
                                    'proxy_warp_iniciar',
                                    'proxy_warp_parar',
                                    'proxy_warp_reiniciar',
                                    'proxy_warp_recadastrar',
                                    'navegador_runtime_instalar',
                                    'navegador_runtime_atualizar',
                                    'receita_aplicar',
                                    'borda_endereco_gerir',
                                    'rede_politica',
                                    'rede_bloqueio_delta',
                                    'rede_bloqueio_auto',
                                    'rede_unidades_contadas',
                                    'rede_confirmar',
                                    'rede_reverter',
                                    'rede_ler'
                                )),
    solicitante_pessoa          TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    desafio_n3_id               TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    desafio_n3_hash             TEXT CHECK (desafio_n3_hash IS NULL OR length(desafio_n3_hash) = 64),
    alvo                        TEXT NOT NULL CHECK (length(alvo) BETWEEN 1 AND 128),
    parametros_sanitizados_json TEXT NOT NULL DEFAULT '{}',
    estado                      TEXT NOT NULL DEFAULT 'pendente'
                                CHECK (estado IN ('pendente', 'executando', 'concluida', 'recusada', 'falhou')),
    codigo_erro                 TEXT,
    resumo_sanitizado           TEXT NOT NULL DEFAULT '',
    duracao_ms                  INTEGER CHECK (duracao_ms IS NULL OR duracao_ms >= 0),
    criado_em                   INTEGER NOT NULL,
    concluido_em                INTEGER,
    CHECK (origem_autorizacao != 'convite'
           OR (convite_id IS NOT NULL AND acao IN ('usuario_criar', 'area_aplicar_acessos'))),
    CHECK (origem_autorizacao != 'vigia_saude_warp'
           OR acao IN ('proxy_warp_reiniciar', 'proxy_warp_recadastrar')),
    CHECK (origem_autorizacao != 'vigia_rede'
           OR acao = 'rede_bloqueio_auto'),
    CHECK (origem_autorizacao != 'admin_sessao'
           OR acao IN ('rede_politica', 'rede_bloqueio_delta', 'rede_confirmar', 'rede_reverter', 'rede_ler')),
    CHECK ((solicitante_pessoa IS NULL) = (origem_autorizacao IN ('vigia_rede', 'vigia_saude_warp'))),
    CHECK (desafio_n3_hash IS NOT NULL OR origem_autorizacao IN ('admin_sessao', 'vigia_rede', 'vigia_saude_warp'))
);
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
CREATE INDEX IF NOT EXISTS idx_eventos_outbox_pendente
    ON eventos_outbox(seq_global) WHERE copiado_em IS NULL;
CREATE INDEX IF NOT EXISTS idx_eventos_outbox_copiado
    ON eventos_outbox(copiado_em) WHERE copiado_em IS NOT NULL;
CREATE TABLE IF NOT EXISTS servico_auditoria_outbox (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    email               TEXT NOT NULL,
    via                 TEXT NOT NULL,
    acao                TEXT NOT NULL,
    alvo                TEXT NOT NULL DEFAULT '',
    detalhe             TEXT NOT NULL,
    em                  INTEGER NOT NULL,
    copiado_em          INTEGER
);
CREATE INDEX IF NOT EXISTS idx_servico_aud_outbox_pend ON servico_auditoria_outbox(id) WHERE copiado_em IS NULL;

-- 10.1.B Tabelas, índices, gatilhos e sementes do CADERNO-11 v1.5

-- 1. Configuração (linha única)
CREATE TABLE IF NOT EXISTS rede_config (
    id                       INTEGER PRIMARY KEY CHECK (id = 1),
    contagem_ligada          INTEGER NOT NULL DEFAULT 1 CHECK (contagem_ligada IN (0, 1)),
    intervalo_coleta_s       INTEGER NOT NULL DEFAULT 10 CHECK (intervalo_coleta_s BETWEEN 5 AND 60),
    interface_wan            TEXT NOT NULL DEFAULT ''
                             CHECK (length(interface_wan) <= 15 AND interface_wan NOT GLOB '*[^a-zA-Z0-9._-]*'),
    gestao_firewall          TEXT NOT NULL DEFAULT 'somente_leitura'
                             CHECK (gestao_firewall IN ('somente_leitura', 'ufw', 'nft_proprio')),
    porta_emergencia         INTEGER NOT NULL DEFAULT 22 CHECK (porta_emergencia BETWEEN 1 AND 65535),
    emergencia_origens_json  TEXT NOT NULL DEFAULT '["qualquer"]'
                             CHECK (json_valid(emergencia_origens_json)
                                    AND json_type(emergencia_origens_json) = 'array'
                                    AND json_array_length(emergencia_origens_json) BETWEEN 1 AND 16
                                    AND (json_array_length(emergencia_origens_json) = 1
                                         OR instr(emergencia_origens_json, '"qualquer"') = 0)),
    prazo_reversao_s         INTEGER NOT NULL DEFAULT 90 CHECK (prazo_reversao_s BETWEEN 30 AND 180),
    banda_ligada             INTEGER NOT NULL DEFAULT 0 CHECK (banda_ligada IN (0, 1)),
    link_subida_kbit         INTEGER CHECK (link_subida_kbit IS NULL OR link_subida_kbit BETWEEN 10000 AND 100000000),
    link_descida_kbit        INTEGER CHECK (link_descida_kbit IS NULL OR link_descida_kbit BETWEEN 10000 AND 100000000),
    escudo_l7                TEXT NOT NULL DEFAULT 'desligado' CHECK (escudo_l7 IN ('desligado', 'observar', 'ligado')),
    escudo_l7_por_min        INTEGER NOT NULL DEFAULT 1200 CHECK (escudo_l7_por_min BETWEEN 60 AND 60000),
    escudo_l7_por_hora       INTEGER NOT NULL DEFAULT 20000 CHECK (escudo_l7_por_hora BETWEEN 600 AND 1000000),
    escudo_l4                TEXT NOT NULL DEFAULT 'desligado' CHECK (escudo_l4 IN ('desligado', 'observar', 'ligado')),
    escudo_l4_novas_por_min  INTEGER NOT NULL DEFAULT 30 CHECK (escudo_l4_novas_por_min BETWEEN 5 AND 6000),
    cota_mensal_bytes        INTEGER CHECK (cota_mensal_bytes IS NULL OR cota_mensal_bytes >= 1073741824),
    cota_direcao             TEXT NOT NULL DEFAULT 'saida' CHECK (cota_direcao IN ('saida', 'entrada', 'soma')),
    cota_dia_inicio          INTEGER NOT NULL DEFAULT 1 CHECK (cota_dia_inicio BETWEEN 1 AND 28),
    cota_fuso                TEXT NOT NULL DEFAULT 'UTC' CHECK (length(cota_fuso) BETWEEN 1 AND 64),
    cota_acao                TEXT NOT NULL DEFAULT 'avisar' CHECK (cota_acao IN ('avisar', 'limitar_pesado')),
    cota_limitar_kbit        INTEGER NOT NULL DEFAULT 10000 CHECK (cota_limitar_kbit BETWEEN 1000 AND 100000000),
    pico_piso_kbit           INTEGER NOT NULL DEFAULT 50000 CHECK (pico_piso_kbit BETWEEN 1000 AND 100000000),
    politica_versao          INTEGER NOT NULL DEFAULT 0 CHECK (politica_versao >= 0),
    etag                     TEXT NOT NULL DEFAULT '',
    atualizado_em            INTEGER NOT NULL,
    CHECK (banda_ligada = 0 OR (link_subida_kbit IS NOT NULL AND link_descida_kbit IS NOT NULL)),
    CHECK (cota_acao = 'avisar' OR banda_ligada = 1),
    CHECK ((gestao_firewall = 'somente_leitura' AND banda_ligada = 0) OR interface_wan != ''),
    CHECK (escudo_l7_por_hora >= escudo_l7_por_min)
);
INSERT INTO rede_config (id, atualizado_em) VALUES (1, 0) ON CONFLICT(id) DO NOTHING;

-- 2. Versões da política (imutáveis, crescentes)
CREATE TABLE IF NOT EXISTS rede_politica_versoes (
    versao          INTEGER PRIMARY KEY CHECK (versao >= 1),
    hash_sha256     TEXT NOT NULL UNIQUE
                    CHECK (length(hash_sha256) = 64 AND hash_sha256 NOT GLOB '*[^0-9a-f]*'),
    documento_json  TEXT NOT NULL
                    CHECK (json_valid(documento_json) AND length(CAST(documento_json AS BLOB)) <= 262144),
    motivo          TEXT NOT NULL CHECK (motivo IN ('gestao', 'portas', 'emergencia', 'banda_raiz', 'banda_itens',
                                                    'bloqueio_amplo', 'exposicao', 'unidades', 'receita_firewall')),
    criado_por      TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    criado_em       INTEGER NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_rede_politica_crescente
BEFORE INSERT ON rede_politica_versoes
WHEN NEW.versao <= COALESCE((SELECT MAX(versao) FROM rede_politica_versoes), 0)
BEGIN
    SELECT RAISE(ABORT, 'rede.versao_nao_crescente');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_politica_imutavel
BEFORE UPDATE ON rede_politica_versoes
BEGIN
    SELECT RAISE(ABORT, 'rede.politica_imutavel');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_politica_aplicada_fica
BEFORE DELETE ON rede_politica_versoes
WHEN OLD.versao = (SELECT politica_versao FROM rede_config WHERE id = 1)
BEGIN
    SELECT RAISE(ABORT, 'rede.politica_aplicada');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_config_versao_existe
BEFORE UPDATE OF politica_versao ON rede_config
WHEN NEW.politica_versao != 0
 AND NOT EXISTS (SELECT 1 FROM rede_politica_versoes WHERE versao = NEW.politica_versao)
BEGIN
    SELECT RAISE(ABORT, 'rede.versao_inexistente');
END;

-- 3. Alterações em duas fases (no máximo uma aberta)
CREATE TABLE IF NOT EXISTS rede_alteracoes (
    id                      TEXT PRIMARY KEY CHECK (length(id) BETWEEN 16 AND 64),
    tipo                    TEXT NOT NULL CHECK (tipo IN ('gestao', 'portas', 'emergencia', 'banda_raiz',
                                                          'bloqueio_amplo', 'receita_firewall')),
    versao_anterior         INTEGER NOT NULL CHECK (versao_anterior >= 0),
    versao_nova             INTEGER NOT NULL REFERENCES rede_politica_versoes(versao) ON DELETE RESTRICT,
    estado                  TEXT NOT NULL DEFAULT 'aguardando_confirmacao'
                            CHECK (estado IN ('aguardando_confirmacao', 'confirmada', 'revertida_timeout',
                                              'cancelada', 'falhou')),
    token_confirmacao_hash  TEXT NOT NULL UNIQUE CHECK (length(token_confirmacao_hash) = 64),
    exige_prova_ssh         INTEGER NOT NULL DEFAULT 0 CHECK (exige_prova_ssh IN (0, 1)),
    prova_ok                INTEGER NOT NULL DEFAULT 0 CHECK (prova_ok IN (0, 1)),
    prova_origem            TEXT CHECK (prova_origem IS NULL OR length(prova_origem) BETWEEN 2 AND 45),
    aplicacao_ok            INTEGER NOT NULL DEFAULT 0 CHECK (aplicacao_ok IN (0, 1)),
    ajudante_operacao_id    TEXT REFERENCES ajudante_operacoes(id_operacao) ON DELETE SET NULL,
    solicitante_pessoa      TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    desafio_n3_id           TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    desafio_n3_hash         TEXT NOT NULL CHECK (length(desafio_n3_hash) = 64),
    aplicada_em             INTEGER NOT NULL,
    confirma_ate            INTEGER NOT NULL,
    concluida_em            INTEGER,
    erro_sanitizado         TEXT NOT NULL DEFAULT '' CHECK (length(CAST(erro_sanitizado AS BLOB)) <= 400),
    CHECK (confirma_ate >= aplicada_em + 30 AND confirma_ate <= aplicada_em + 180),
    CHECK (versao_nova > versao_anterior),
    CHECK (tipo NOT IN ('emergencia', 'gestao', 'receita_firewall') OR exige_prova_ssh = 1),
    CHECK (prova_ok = 0 OR (exige_prova_ssh = 1 AND prova_origem IS NOT NULL)),
    CHECK (estado != 'confirmada' OR exige_prova_ssh = 0 OR prova_ok = 1),
    CHECK (estado != 'confirmada' OR aplicacao_ok = 1),
    CHECK ((estado = 'aguardando_confirmacao') = (concluida_em IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_rede_alteracoes_aplicada ON rede_alteracoes(aplicada_em DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_rede_alteracoes_uma_aberta
    ON rede_alteracoes(estado) WHERE estado = 'aguardando_confirmacao';

CREATE TRIGGER IF NOT EXISTS trg_rede_alteracoes_so_admin
BEFORE INSERT ON rede_alteracoes
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.solicitante_pessoa AND papel = 'administrador'
       AND escopo_acesso = 'completo' AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'rede.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_alteracoes_imutaveis
BEFORE UPDATE OF id, tipo, versao_anterior, versao_nova, token_confirmacao_hash, exige_prova_ssh,
                 solicitante_pessoa, desafio_n3_hash, aplicada_em, confirma_ate
ON rede_alteracoes
WHEN NEW.id IS NOT OLD.id OR NEW.tipo IS NOT OLD.tipo
  OR NEW.versao_anterior IS NOT OLD.versao_anterior OR NEW.versao_nova IS NOT OLD.versao_nova
  OR NEW.token_confirmacao_hash IS NOT OLD.token_confirmacao_hash
  OR NEW.exige_prova_ssh IS NOT OLD.exige_prova_ssh
  OR NEW.solicitante_pessoa IS NOT OLD.solicitante_pessoa OR NEW.desafio_n3_hash IS NOT OLD.desafio_n3_hash
  OR NEW.aplicada_em IS NOT OLD.aplicada_em OR NEW.confirma_ate IS NOT OLD.confirma_ate
BEGIN
    SELECT RAISE(ABORT, 'rede.alteracao_campos_imutaveis');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_alteracoes_terminal
BEFORE UPDATE OF estado, prova_ok, prova_origem, aplicacao_ok, concluida_em, erro_sanitizado ON rede_alteracoes
WHEN OLD.estado != 'aguardando_confirmacao'
BEGIN
    SELECT RAISE(ABORT, 'rede.alteracao_terminal');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_alteracoes_aplicacao_nao_volta
BEFORE UPDATE OF aplicacao_ok ON rede_alteracoes
WHEN OLD.aplicacao_ok = 1 AND NEW.aplicacao_ok = 0
BEGIN
    SELECT RAISE(ABORT, 'rede.aplicacao_ja_registrada');
END;

-- 4. Portas: lista embutida de portas restritas e regras do núcleo
CREATE TABLE IF NOT EXISTS rede_portas_restritas (
    porta_inicio  INTEGER NOT NULL CHECK (porta_inicio BETWEEN 1 AND 65535),
    porta_fim     INTEGER NOT NULL CHECK (porta_fim BETWEEN 1 AND 65535),
    nivel         TEXT NOT NULL CHECK (nivel IN ('nunca', 'so_origem_restrita')),
    rotulo        TEXT NOT NULL CHECK (length(rotulo) BETWEEN 1 AND 80),
    PRIMARY KEY (porta_inicio, porta_fim),
    CHECK (porta_fim >= porta_inicio)
);
INSERT INTO rede_portas_restritas (porta_inicio, porta_fim, nivel, rotulo) VALUES
    (2375, 2375, 'nunca', 'API de contêiner sem TLS'),
    (4243, 4243, 'nunca', 'API de contêiner sem TLS, porta alternativa'),
    (2379, 2380, 'nunca', 'etcd'),
    (10250, 10250, 'nunca', 'kubelet'),
    (10255, 10255, 'nunca', 'kubelet somente leitura'),
    (111, 111, 'so_origem_restrita', 'rpcbind'),
    (445, 445, 'so_origem_restrita', 'compartilhamento de arquivos SMB'),
    (873, 873, 'so_origem_restrita', 'rsync'),
    (2049, 2049, 'so_origem_restrita', 'NFS'),
    (2181, 2181, 'so_origem_restrita', 'ZooKeeper'),
    (5900, 5900, 'so_origem_restrita', 'tela remota VNC'),
    (8088, 8088, 'so_origem_restrita', 'YARN'),
    (8983, 8983, 'so_origem_restrita', 'Solr'),
    (9092, 9092, 'so_origem_restrita', 'Kafka'),
    (1433, 1433, 'so_origem_restrita', 'SQL Server'),
    (1521, 1521, 'so_origem_restrita', 'Oracle Database'),
    (2376, 2376, 'so_origem_restrita', 'API de contêiner com TLS'),
    (3306, 3306, 'so_origem_restrita', 'MySQL e MariaDB'),
    (5432, 5432, 'so_origem_restrita', 'PostgreSQL'),
    (5601, 5601, 'so_origem_restrita', 'painel de busca e análise'),
    (5984, 5984, 'so_origem_restrita', 'CouchDB'),
    (6379, 6379, 'so_origem_restrita', 'Redis'),
    (6443, 6443, 'so_origem_restrita', 'API de orquestrador de contêineres'),
    (7000, 7001, 'so_origem_restrita', 'Cassandra entre nós'),
    (8086, 8086, 'so_origem_restrita', 'InfluxDB'),
    (8200, 8200, 'so_origem_restrita', 'cofre de segredos'),
    (8500, 8500, 'so_origem_restrita', 'Consul'),
    (9042, 9042, 'so_origem_restrita', 'Cassandra'),
    (9090, 9090, 'so_origem_restrita', 'Prometheus'),
    (9200, 9200, 'so_origem_restrita', 'Elasticsearch e OpenSearch'),
    (9300, 9300, 'so_origem_restrita', 'Elasticsearch e OpenSearch entre nós'),
    (11211, 11211, 'so_origem_restrita', 'Memcached'),
    (15672, 15672, 'so_origem_restrita', 'painel de fila de mensagens'),
    (26257, 26257, 'so_origem_restrita', 'CockroachDB'),
    (27017, 27019, 'so_origem_restrita', 'MongoDB')
ON CONFLICT(porta_inicio, porta_fim) DO NOTHING;

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_restritas_sem_upd
BEFORE UPDATE ON rede_portas_restritas
BEGIN
    SELECT RAISE(ABORT, 'rede.lista_embutida');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_restritas_sem_del
BEFORE DELETE ON rede_portas_restritas
BEGIN
    SELECT RAISE(ABORT, 'rede.lista_embutida');
END;

CREATE TABLE IF NOT EXISTS rede_portas (
    id               TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    acao             TEXT NOT NULL CHECK (acao IN ('abrir', 'fechar')),
    gancho           TEXT NOT NULL DEFAULT 'entrada' CHECK (gancho IN ('entrada', 'antes_do_nat')),
    proto            TEXT NOT NULL CHECK (proto IN ('tcp', 'udp')),
    porta_inicio     INTEGER NOT NULL CHECK (porta_inicio BETWEEN 1 AND 65535),
    porta_fim        INTEGER NOT NULL CHECK (porta_fim BETWEEN 1 AND 65535),
    origens_json     TEXT NOT NULL
                     CHECK (json_valid(origens_json) AND json_type(origens_json) = 'array'
                            AND json_array_length(origens_json) <= 16),
    origem_qualquer  INTEGER NOT NULL CHECK (origem_qualquer IN (0, 1)),
    motor            TEXT NOT NULL CHECK (motor IN ('ufw', 'nft_proprio', 'tabela_propria')),
    comentario       TEXT NOT NULL DEFAULT '' CHECK (length(comentario) <= 80 AND comentario NOT GLOB '*[^ -~]*'),
    estado           TEXT NOT NULL DEFAULT 'pendente' CHECK (estado IN ('pendente', 'ativa', 'removida')),
    alteracao_id     TEXT REFERENCES rede_alteracoes(id) ON DELETE SET NULL,
    criado_por       TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    desafio_n3_hash  TEXT NOT NULL CHECK (length(desafio_n3_hash) = 64),
    criado_em        INTEGER NOT NULL,
    removida_em      INTEGER,
    CHECK (porta_fim >= porta_inicio AND porta_fim - porta_inicio < 100),
    CHECK ((origem_qualquer = 1) = (json_array_length(origens_json) = 1
                                    AND json_extract(origens_json, '$[0]') = 'qualquer')),
    CHECK (json_array_length(origens_json) = 1 OR instr(origens_json, '"qualquer"') = 0),
    CHECK (acao = 'abrir' OR origem_qualquer = 0),
    CHECK (acao = 'fechar' OR json_array_length(origens_json) >= 1),
    CHECK ((acao = 'abrir') = (motor IN ('ufw', 'nft_proprio'))),
    CHECK (gancho = 'entrada' OR acao = 'fechar'),
    CHECK ((estado = 'removida') = (removida_em IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_rede_portas_estado ON rede_portas(estado, proto, porta_inicio);

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_so_admin
BEFORE INSERT ON rede_portas
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.criado_por AND papel = 'administrador'
       AND escopo_acesso = 'completo' AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'rede.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_origens_validas
BEFORE INSERT ON rede_portas
WHEN NEW.origem_qualquer = 0 AND EXISTS (
    SELECT 1 FROM json_each(NEW.origens_json)
     WHERE type != 'text'
        OR value = 'qualquer'
        OR instr(value, '/') = 0
        OR substr(value, instr(value, '/') + 1) = ''
        OR substr(value, instr(value, '/') + 1) GLOB '*[^0-9]*'
        OR CAST(substr(value, instr(value, '/') + 1) AS INTEGER) = 0
        OR (instr(value, ':') = 0 AND CAST(substr(value, instr(value, '/') + 1) AS INTEGER) > 32)
        OR (instr(value, ':') > 0 AND CAST(substr(value, instr(value, '/') + 1) AS INTEGER) > 128)
)
BEGIN
    SELECT RAISE(ABORT, 'rede.origem_invalida');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_proibidas
BEFORE INSERT ON rede_portas
WHEN NEW.acao = 'abrir' AND EXISTS (
    SELECT 1 FROM rede_portas_restritas r
     WHERE r.nivel = 'nunca' AND NEW.porta_inicio <= r.porta_fim AND NEW.porta_fim >= r.porta_inicio
)
BEGIN
    SELECT RAISE(ABORT, 'rede.porta_proibida');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_so_origem_restrita
BEFORE INSERT ON rede_portas
WHEN NEW.acao = 'abrir'
 AND (NEW.origem_qualquer = 1
      OR EXISTS (
          SELECT 1 FROM json_each(NEW.origens_json)
           WHERE type = 'text' AND instr(value, '/') > 0
             AND substr(value, instr(value, '/') + 1) != ''
             AND substr(value, instr(value, '/') + 1) NOT GLOB '*[^0-9]*'
             AND ((instr(value, ':') = 0 AND CAST(substr(value, instr(value, '/') + 1) AS INTEGER) < 8)
               OR (instr(value, ':') > 0 AND CAST(substr(value, instr(value, '/') + 1) AS INTEGER) < 32))
      ))
 AND EXISTS (
    SELECT 1 FROM rede_portas_restritas r
     WHERE r.nivel = 'so_origem_restrita' AND NEW.porta_inicio <= r.porta_fim AND NEW.porta_fim >= r.porta_inicio
)
BEGIN
    SELECT RAISE(ABORT, 'rede.porta_so_origem_restrita');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_emergencia
BEFORE INSERT ON rede_portas
WHEN NEW.acao = 'fechar' AND NEW.proto = 'tcp' AND EXISTS (
    SELECT 1 FROM rede_config c
     WHERE c.id = 1 AND c.porta_emergencia BETWEEN NEW.porta_inicio AND NEW.porta_fim
)
BEGIN
    SELECT RAISE(ABORT, 'rede.usar_fluxo_emergencia');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_imutaveis
BEFORE UPDATE OF id, acao, gancho, proto, porta_inicio, porta_fim, origens_json, origem_qualquer,
                 motor, comentario, criado_por, desafio_n3_hash, criado_em
ON rede_portas
WHEN NEW.id IS NOT OLD.id OR NEW.acao IS NOT OLD.acao OR NEW.gancho IS NOT OLD.gancho
  OR NEW.proto IS NOT OLD.proto OR NEW.porta_inicio IS NOT OLD.porta_inicio OR NEW.porta_fim IS NOT OLD.porta_fim
  OR NEW.origens_json IS NOT OLD.origens_json OR NEW.origem_qualquer IS NOT OLD.origem_qualquer
  OR NEW.motor IS NOT OLD.motor OR NEW.comentario IS NOT OLD.comentario OR NEW.criado_por IS NOT OLD.criado_por
  OR NEW.desafio_n3_hash IS NOT OLD.desafio_n3_hash OR NEW.criado_em IS NOT OLD.criado_em
BEGIN
    SELECT RAISE(ABORT, 'rede.porta_campos_imutaveis');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_portas_removida_terminal
BEFORE UPDATE OF estado, removida_em ON rede_portas
WHEN OLD.estado = 'removida'
BEGIN
    SELECT RAISE(ABORT, 'rede.porta_removida');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_config_emergencia_coberta
BEFORE UPDATE OF porta_emergencia ON rede_config
WHEN EXISTS (
    SELECT 1 FROM rede_portas p
     WHERE p.acao = 'fechar' AND p.proto = 'tcp' AND p.estado != 'removida'
       AND NEW.porta_emergencia BETWEEN p.porta_inicio AND p.porta_fim
)
BEGIN
    SELECT RAISE(ABORT, 'rede.emergencia_coberta_por_fechar');
END;

-- 5. Faixas reservadas (lista embutida), proteções e bloqueios
CREATE TABLE IF NOT EXISTS rede_faixas_reservadas (
    familia     INTEGER NOT NULL CHECK (familia IN (4, 6)),
    inicio_hex  TEXT NOT NULL,
    fim_hex     TEXT NOT NULL,
    escopo      TEXT NOT NULL CHECK (escopo IN ('sempre', 'auto_e_sem_n3')),
    rotulo      TEXT NOT NULL CHECK (length(rotulo) BETWEEN 1 AND 80),
    PRIMARY KEY (familia, inicio_hex),
    CHECK ((familia = 4 AND length(inicio_hex) = 8 AND length(fim_hex) = 8)
        OR (familia = 6 AND length(inicio_hex) = 32 AND length(fim_hex) = 32)),
    CHECK (inicio_hex <= fim_hex AND inicio_hex NOT GLOB '*[^0-9a-f]*' AND fim_hex NOT GLOB '*[^0-9a-f]*')
);
INSERT INTO rede_faixas_reservadas (familia, inicio_hex, fim_hex, escopo, rotulo) VALUES
    (4, '00000000', '00ffffff', 'sempre', '0.0.0.0/8'),
    (4, '7f000000', '7fffffff', 'sempre', '127.0.0.0/8, laço'),
    (4, 'a9fe0000', 'a9feffff', 'sempre', '169.254.0.0/16, link local'),
    (4, 'e0000000', 'ffffffff', 'sempre', '224.0.0.0/3, multicast e reservado'),
    (4, '0a000000', '0affffff', 'auto_e_sem_n3', '10.0.0.0/8'),
    (4, '64400000', '647fffff', 'auto_e_sem_n3', '100.64.0.0/10'),
    (4, 'ac100000', 'ac1fffff', 'auto_e_sem_n3', '172.16.0.0/12'),
    (4, 'c0a80000', 'c0a8ffff', 'auto_e_sem_n3', '192.168.0.0/16'),
    (6, '00000000000000000000000000000000', '00000000000000000000000000000001', 'sempre', '::/127'),
    (6, '00000000000000000000ffff00000000', '00000000000000000000ffffffffffff', 'sempre', '::ffff:0:0/96, IPv4 mapeado'),
    (6, 'fe800000000000000000000000000000', 'febfffffffffffffffffffffffffffff', 'sempre', 'fe80::/10, link local'),
    (6, 'ff000000000000000000000000000000', 'ffffffffffffffffffffffffffffffff', 'sempre', 'ff00::/8, multicast'),
    (6, 'fc000000000000000000000000000000', 'fdffffffffffffffffffffffffffffff', 'auto_e_sem_n3', 'fc00::/7')
ON CONFLICT(familia, inicio_hex) DO NOTHING;

CREATE TRIGGER IF NOT EXISTS trg_rede_faixas_reservadas_sem_upd
BEFORE UPDATE ON rede_faixas_reservadas
BEGIN
    SELECT RAISE(ABORT, 'rede.lista_embutida');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_faixas_reservadas_sem_del
BEFORE DELETE ON rede_faixas_reservadas
BEGIN
    SELECT RAISE(ABORT, 'rede.lista_embutida');
END;

CREATE TABLE IF NOT EXISTS rede_protegidos (
    id          TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    cidr        TEXT NOT NULL CHECK (length(cidr) BETWEEN 3 AND 43),
    familia     INTEGER NOT NULL CHECK (familia IN (4, 6)),
    prefixo     INTEGER NOT NULL,
    inicio_hex  TEXT NOT NULL,
    fim_hex     TEXT NOT NULL,
    motivo      TEXT NOT NULL CHECK (length(motivo) BETWEEN 1 AND 120),
    criado_por  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    criado_em   INTEGER NOT NULL,
    UNIQUE (familia, inicio_hex, fim_hex),
    CHECK ((familia = 4 AND prefixo BETWEEN 8 AND 32 AND length(inicio_hex) = 8 AND length(fim_hex) = 8)
        OR (familia = 6 AND prefixo BETWEEN 16 AND 128 AND length(inicio_hex) = 32 AND length(fim_hex) = 32)),
    CHECK (inicio_hex <= fim_hex AND inicio_hex NOT GLOB '*[^0-9a-f]*' AND fim_hex NOT GLOB '*[^0-9a-f]*')
);

CREATE TRIGGER IF NOT EXISTS trg_rede_protegidos_so_admin
BEFORE INSERT ON rede_protegidos
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.criado_por AND papel = 'administrador'
       AND escopo_acesso = 'completo' AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'rede.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_protegidos_teto
BEFORE INSERT ON rede_protegidos
WHEN (SELECT COUNT(*) FROM rede_protegidos) >= 1024
BEGIN
    SELECT RAISE(ABORT, 'rede.protegidos_maximo');
END;

CREATE TABLE IF NOT EXISTS rede_bloqueios (
    id               TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    cidr             TEXT NOT NULL CHECK (length(cidr) BETWEEN 3 AND 43),
    familia          INTEGER NOT NULL CHECK (familia IN (4, 6)),
    prefixo          INTEGER NOT NULL,
    inicio_hex       TEXT NOT NULL,
    fim_hex          TEXT NOT NULL,
    camada           TEXT NOT NULL CHECK (camada IN ('l4', 'l7', 'ambas')),
    origem           TEXT NOT NULL CHECK (origem IN ('manual', 'auto_l4', 'auto_l7')),
    motivo           TEXT NOT NULL CHECK (length(motivo) BETWEEN 1 AND 200),
    criado_por       TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    desafio_n3_hash  TEXT CHECK (desafio_n3_hash IS NULL OR length(desafio_n3_hash) = 64),
    criado_em        INTEGER NOT NULL,
    expira_em        INTEGER,
    removido_em      INTEGER,
    removido_por     TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    alteracao_id     TEXT REFERENCES rede_alteracoes(id) ON DELETE SET NULL,
    CHECK ((familia = 4 AND prefixo BETWEEN 8 AND 32 AND length(inicio_hex) = 8 AND length(fim_hex) = 8)
        OR (familia = 6 AND prefixo BETWEEN 16 AND 128 AND length(inicio_hex) = 32 AND length(fim_hex) = 32)),
    CHECK (inicio_hex <= fim_hex AND inicio_hex NOT GLOB '*[^0-9a-f]*' AND fim_hex NOT GLOB '*[^0-9a-f]*'),
    CHECK ((origem = 'manual') = (criado_por IS NOT NULL)),
    CHECK (origem = 'manual' OR (desafio_n3_hash IS NULL AND expira_em IS NOT NULL
                                 AND expira_em <= criado_em + 86400
                                 AND ((familia = 4 AND prefixo = 32) OR (familia = 6 AND prefixo >= 64)))),
    CHECK (origem != 'auto_l4' OR camada = 'l4'),
    CHECK (origem != 'auto_l7' OR camada = 'l7'),
    CHECK (expira_em IS NULL OR expira_em > criado_em),
    CHECK (expira_em IS NOT NULL OR desafio_n3_hash IS NOT NULL),
    CHECK (expira_em IS NULL OR expira_em <= criado_em + 31536000),
    CHECK (desafio_n3_hash IS NOT NULL OR origem != 'manual'
           OR ((familia = 4 AND prefixo >= 24) OR (familia = 6 AND prefixo >= 48))),
    CHECK (desafio_n3_hash IS NOT NULL OR origem != 'manual' OR expira_em <= criado_em + 604800),
    CHECK (removido_por IS NULL OR removido_em IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_rede_bloqueios_ativo_unico
    ON rede_bloqueios(familia, inicio_hex, fim_hex, camada) WHERE removido_em IS NULL;
CREATE INDEX IF NOT EXISTS idx_rede_bloqueios_expira ON rede_bloqueios(expira_em) WHERE removido_em IS NULL;
CREATE INDEX IF NOT EXISTS idx_rede_bloqueios_alteracao ON rede_bloqueios(alteracao_id) WHERE alteracao_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_rede_bloqueios_origem_criado
    ON rede_bloqueios(origem, criado_em) WHERE origem IN ('auto_l4', 'auto_l7');

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_amplo_na_alteracao
BEFORE INSERT ON rede_bloqueios
WHEN ((NEW.familia = 4 AND NEW.prefixo < 24) OR (NEW.familia = 6 AND NEW.prefixo < 48))
 AND NOT EXISTS (
    SELECT 1 FROM rede_alteracoes a
     WHERE a.id = NEW.alteracao_id AND a.tipo = 'bloqueio_amplo' AND a.estado = 'aguardando_confirmacao'
)
BEGIN
    SELECT RAISE(ABORT, 'rede.bloqueio_amplo_sem_alteracao');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_manual_admin
BEFORE INSERT ON rede_bloqueios
WHEN NEW.origem = 'manual' AND NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.criado_por AND papel = 'administrador'
       AND escopo_acesso = 'completo' AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'rede.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_reservada
BEFORE INSERT ON rede_bloqueios
WHEN EXISTS (
    SELECT 1 FROM rede_faixas_reservadas r
     WHERE r.familia = NEW.familia
       AND NEW.inicio_hex <= r.fim_hex AND NEW.fim_hex >= r.inicio_hex
       AND (r.escopo = 'sempre' OR NEW.origem != 'manual' OR NEW.desafio_n3_hash IS NULL)
)
BEGIN
    SELECT RAISE(ABORT, 'rede.bloqueio_faixa_reservada');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_protegido
BEFORE INSERT ON rede_bloqueios
WHEN EXISTS (
    SELECT 1 FROM rede_protegidos p
     WHERE p.familia = NEW.familia AND NEW.inicio_hex <= p.fim_hex AND NEW.fim_hex >= p.inicio_hex
)
BEGIN
    SELECT RAISE(ABORT, 'rede.bloqueio_cobre_protegido');
END;

-- Teto de entradas ativas por contador mantido na escrita (sem COUNT a cada inserção)
CREATE TABLE IF NOT EXISTS rede_contadores (
    nome   TEXT PRIMARY KEY CHECK (nome IN ('bloqueios_ativos')),
    valor  INTEGER NOT NULL CHECK (valor >= 0)
);
INSERT INTO rede_contadores (nome, valor) VALUES ('bloqueios_ativos', 0) ON CONFLICT(nome) DO NOTHING;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_teto
BEFORE INSERT ON rede_bloqueios
WHEN NEW.removido_em IS NULL
 AND (SELECT valor FROM rede_contadores WHERE nome = 'bloqueios_ativos') >= 65536
BEGIN
    SELECT RAISE(ABORT, 'rede.bloqueios_maximo');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_conta_ins
AFTER INSERT ON rede_bloqueios
WHEN NEW.removido_em IS NULL
BEGIN
    UPDATE rede_contadores SET valor = valor + 1 WHERE nome = 'bloqueios_ativos';
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_conta_fim
AFTER UPDATE OF removido_em ON rede_bloqueios
WHEN OLD.removido_em IS NULL AND NEW.removido_em IS NOT NULL
BEGIN
    UPDATE rede_contadores SET valor = valor - 1 WHERE nome = 'bloqueios_ativos';
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_imutaveis
BEFORE UPDATE OF id, cidr, familia, prefixo, inicio_hex, fim_hex, camada, origem, motivo,
                 criado_por, desafio_n3_hash, criado_em
ON rede_bloqueios
WHEN NEW.id IS NOT OLD.id OR NEW.cidr IS NOT OLD.cidr OR NEW.familia IS NOT OLD.familia
  OR NEW.prefixo IS NOT OLD.prefixo OR NEW.inicio_hex IS NOT OLD.inicio_hex OR NEW.fim_hex IS NOT OLD.fim_hex
  OR NEW.camada IS NOT OLD.camada OR NEW.origem IS NOT OLD.origem OR NEW.motivo IS NOT OLD.motivo
  OR NEW.criado_por IS NOT OLD.criado_por OR NEW.desafio_n3_hash IS NOT OLD.desafio_n3_hash
  OR NEW.criado_em IS NOT OLD.criado_em
BEGIN
    SELECT RAISE(ABORT, 'rede.bloqueio_campos_imutaveis');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_encerrado
BEFORE UPDATE OF expira_em, removido_em, removido_por ON rede_bloqueios
WHEN OLD.removido_em IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'rede.bloqueio_encerrado');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_bloqueios_ativo_nao_apaga
BEFORE DELETE ON rede_bloqueios
WHEN OLD.removido_em IS NULL
BEGIN
    SELECT RAISE(ABORT, 'rede.bloqueio_ativo_nao_apaga');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_protegidos_encerra_bloqueios
AFTER INSERT ON rede_protegidos
BEGIN
    UPDATE rede_bloqueios
       SET removido_em = NEW.criado_em, removido_por = NEW.criado_por
     WHERE removido_em IS NULL AND familia = NEW.familia
       AND inicio_hex <= NEW.fim_hex AND fim_hex >= NEW.inicio_hex;
END;

-- 6. Banda: classes fixas e limites por item
CREATE TABLE IF NOT EXISTS rede_classes (
    classe         TEXT PRIMARY KEY CHECK (classe IN ('interativo', 'servicos', 'agentes', 'pesado', 'outros')),
    garantia_pct   INTEGER NOT NULL CHECK (garantia_pct BETWEEN 1 AND 90),
    teto_pct       INTEGER NOT NULL CHECK (teto_pct BETWEEN 5 AND 100),
    prioridade     INTEGER NOT NULL CHECK (prioridade BETWEEN 0 AND 7),
    atualizado_em  INTEGER NOT NULL,
    CHECK (teto_pct >= garantia_pct),
    CHECK (classe != 'interativo' OR (garantia_pct >= 10 AND teto_pct = 100 AND prioridade = 0)),
    CHECK (classe = 'interativo' OR prioridade >= 1)
);
INSERT INTO rede_classes (classe, garantia_pct, teto_pct, prioridade, atualizado_em) VALUES
    ('interativo', 20, 100, 0, 0),
    ('servicos',   30, 100, 2, 0),
    ('agentes',    25, 100, 3, 0),
    ('outros',     15, 100, 4, 0),
    ('pesado',     10,  60, 6, 0)
ON CONFLICT(classe) DO NOTHING;

CREATE TRIGGER IF NOT EXISTS trg_rede_classes_soma
AFTER UPDATE OF garantia_pct ON rede_classes
WHEN (SELECT SUM(garantia_pct) FROM rede_classes) > 100
BEGIN
    SELECT RAISE(ABORT, 'rede.garantias_acima_de_100');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_config_interativo_piso
BEFORE UPDATE OF banda_ligada, link_subida_kbit, link_descida_kbit ON rede_config
WHEN NEW.banda_ligada = 1 AND EXISTS (
    SELECT 1 FROM rede_classes
     WHERE classe = 'interativo'
       AND (NEW.link_subida_kbit * garantia_pct < 200000
         OR NEW.link_descida_kbit * garantia_pct < 200000)
)
BEGIN
    SELECT RAISE(ABORT, 'rede.interativo_abaixo_do_piso');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_classes_interativo_piso
AFTER UPDATE OF garantia_pct ON rede_classes
WHEN NEW.classe = 'interativo' AND EXISTS (
    SELECT 1 FROM rede_config
     WHERE id = 1 AND banda_ligada = 1
       AND (link_subida_kbit * NEW.garantia_pct < 200000
         OR link_descida_kbit * NEW.garantia_pct < 200000)
)
BEGIN
    SELECT RAISE(ABORT, 'rede.interativo_abaixo_do_piso');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_classes_fixas
BEFORE DELETE ON rede_classes
BEGIN
    SELECT RAISE(ABORT, 'rede.classe_fixa');
END;

CREATE TABLE IF NOT EXISTS rede_limites (
    id                 TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    alvo_tipo          TEXT NOT NULL CHECK (alvo_tipo IN ('app', 'publicado', 'conteiner', 'unidade', 'pessoa', 'porta_local')),
    alvo_ref           TEXT NOT NULL CHECK (length(alvo_ref) BETWEEN 1 AND 128 AND alvo_ref NOT GLOB '*[^a-zA-Z0-9@._:-]*'),
    classe             TEXT NOT NULL REFERENCES rede_classes(classe) ON DELETE RESTRICT,
    teto_saida_kbit    INTEGER CHECK (teto_saida_kbit IS NULL OR teto_saida_kbit BETWEEN 256 AND 100000000),
    teto_entrada_kbit  INTEGER CHECK (teto_entrada_kbit IS NULL OR teto_entrada_kbit BETWEEN 256 AND 100000000),
    cota_mensal_bytes  INTEGER CHECK (cota_mensal_bytes IS NULL OR cota_mensal_bytes >= 104857600),
    cota_acao          TEXT NOT NULL DEFAULT 'avisar' CHECK (cota_acao IN ('avisar', 'limitar')),
    cota_limitar_kbit  INTEGER CHECK (cota_limitar_kbit IS NULL OR cota_limitar_kbit BETWEEN 256 AND 100000000),
    criado_por         TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    criado_em          INTEGER NOT NULL,
    atualizado_em      INTEGER NOT NULL,
    UNIQUE (alvo_tipo, alvo_ref),
    CHECK (classe != 'interativo'),
    CHECK (cota_acao = 'avisar' OR (cota_mensal_bytes IS NOT NULL AND cota_limitar_kbit IS NOT NULL)),
    CHECK (alvo_tipo != 'porta_local'
           OR ((alvo_ref GLOB 'tcp:[1-9]*' OR alvo_ref GLOB 'udp:[1-9]*')
               AND substr(alvo_ref, 5) NOT GLOB '*[^0-9]*'
               AND CAST(substr(alvo_ref, 5) AS INTEGER) BETWEEN 1 AND 65535))
);

CREATE TRIGGER IF NOT EXISTS trg_rede_limites_so_admin
BEFORE INSERT ON rede_limites
WHEN NOT EXISTS (
    SELECT 1 FROM auth_contas
     WHERE pessoa = NEW.criado_por AND papel = 'administrador'
       AND escopo_acesso = 'completo' AND estado = 'ativa'
)
BEGIN
    SELECT RAISE(ABORT, 'rede.requer_administrador');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_limites_teto
BEFORE INSERT ON rede_limites
WHEN (SELECT COUNT(*) FROM rede_limites) >= 64
BEGIN
    SELECT RAISE(ABORT, 'rede.limites_maximo');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_limites_emergencia
BEFORE INSERT ON rede_limites
WHEN NEW.alvo_tipo = 'porta_local' AND substr(NEW.alvo_ref, 1, 4) = 'tcp:'
 AND CAST(substr(NEW.alvo_ref, 5) AS INTEGER) = (SELECT porta_emergencia FROM rede_config WHERE id = 1)
BEGIN
    SELECT RAISE(ABORT, 'rede.item_interativo');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_limites_emergencia_upd
BEFORE UPDATE OF alvo_tipo, alvo_ref ON rede_limites
WHEN NEW.alvo_tipo = 'porta_local' AND substr(NEW.alvo_ref, 1, 4) = 'tcp:'
 AND CAST(substr(NEW.alvo_ref, 5) AS INTEGER) = (SELECT porta_emergencia FROM rede_config WHERE id = 1)
BEGIN
    SELECT RAISE(ABORT, 'rede.item_interativo');
END;

CREATE TRIGGER IF NOT EXISTS trg_rede_config_emergencia_em_limites
BEFORE UPDATE OF porta_emergencia ON rede_config
WHEN EXISTS (
    SELECT 1 FROM rede_limites l
     WHERE l.alvo_tipo = 'porta_local' AND substr(l.alvo_ref, 1, 4) = 'tcp:'
       AND CAST(substr(l.alvo_ref, 5) AS INTEGER) = NEW.porta_emergencia
)
BEGIN
    SELECT RAISE(ABORT, 'rede.item_interativo');
END;

-- 7. Marco da interface WAN (total do mês exato entre religadas do servico)
CREATE TABLE IF NOT EXISTS rede_marcos_interface (
    interface   TEXT PRIMARY KEY
                CHECK (length(interface) BETWEEN 1 AND 15 AND interface NOT GLOB '*[^a-zA-Z0-9._-]*'),
    boot_id     TEXT NOT NULL CHECK (length(boot_id) = 36),
    rx_bytes    INTEGER NOT NULL CHECK (rx_bytes >= 0),
    tx_bytes    INTEGER NOT NULL CHECK (tx_bytes >= 0),
    gravado_em  INTEGER NOT NULL
);

-- 8. Controle atômico de emissão dos resumos diários do escudo (`C11-26`)
CREATE TABLE IF NOT EXISTS rede_escudo_resumos_emitidos (
    dia_utc            INTEGER NOT NULL CHECK (dia_utc >= 0 AND dia_utc % 86400 = 0),
    origem             TEXT NOT NULL CHECK (origem IN ('auto_l4', 'auto_l7')),
    total_bloqueios    INTEGER NOT NULL CHECK (total_bloqueios >= 0),
    origens_distintas  INTEGER NOT NULL CHECK (origens_distintas >= 0),
    emitido_em         INTEGER NOT NULL,
    PRIMARY KEY (dia_utc, origem)
);
"#;

/// DDL canônico idempotente do Caderno 11 v1.5 para `eventos.db` (`§10.2` + pré-requisito `registro`).
///
/// Compatível tanto em execução isolada quanto aplicado sobre `v3` (`abrir_conjunto_bancos`), sem
/// tocar em `eventos_consumo` nem disputar `seq_global` do outbox `CM-2.4`.
pub const DDL_EVENTOS_C11: &str = r#"
-- Pré-requisito mínimo para auditoria S-38 e deduplicação de outbox em execução isolada
-- (idênticos a 001-esquema-eventos.sql e 003-eventos-consumo.sql)
CREATE TABLE IF NOT EXISTS registro (
    id       INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    email    TEXT NOT NULL,
    via      TEXT NOT NULL,
    acao     TEXT NOT NULL,
    alvo     TEXT DEFAULT '' NOT NULL,
    detalhe  TEXT DEFAULT '' NOT NULL,
    em       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS registro_em ON registro (em);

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

-- 10.2 Amostras de tráfego e histórico de exposição
CREATE TABLE IF NOT EXISTS rede_amostras_minuto (
    inicio         INTEGER NOT NULL CHECK (inicio >= 0 AND inicio % 60 = 0),
    entidade_tipo  TEXT NOT NULL CHECK (entidade_tipo IN ('interface', 'unidade', 'app', 'publicado',
                                                          'conteiner', 'pessoa', 'classe', 'outros')),
    entidade_ref   TEXT NOT NULL CHECK (length(entidade_ref) BETWEEN 1 AND 160),
    bytes_entrada  INTEGER NOT NULL DEFAULT 0 CHECK (bytes_entrada >= 0),
    bytes_saida    INTEGER NOT NULL DEFAULT 0 CHECK (bytes_saida >= 0),
    inclui_laco    INTEGER NOT NULL DEFAULT 0 CHECK (inclui_laco IN (0, 1)),
    PRIMARY KEY (inicio, entidade_tipo, entidade_ref)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS rede_amostras_hora (
    inicio         INTEGER NOT NULL CHECK (inicio >= 0 AND inicio % 3600 = 0),
    entidade_tipo  TEXT NOT NULL CHECK (entidade_tipo IN ('interface', 'unidade', 'app', 'publicado',
                                                          'conteiner', 'pessoa', 'classe', 'outros')),
    entidade_ref   TEXT NOT NULL CHECK (length(entidade_ref) BETWEEN 1 AND 160),
    bytes_entrada  INTEGER NOT NULL DEFAULT 0 CHECK (bytes_entrada >= 0),
    bytes_saida    INTEGER NOT NULL DEFAULT 0 CHECK (bytes_saida >= 0),
    inclui_laco    INTEGER NOT NULL DEFAULT 0 CHECK (inclui_laco IN (0, 1)),
    PRIMARY KEY (inicio, entidade_tipo, entidade_ref)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_rede_amostras_hora_entidade ON rede_amostras_hora(entidade_tipo, entidade_ref, inicio);

CREATE TABLE IF NOT EXISTS rede_amostras_dia (
    inicio         INTEGER NOT NULL CHECK (inicio >= 0 AND inicio % 86400 = 0),
    entidade_tipo  TEXT NOT NULL CHECK (entidade_tipo IN ('interface', 'unidade', 'app', 'publicado',
                                                          'conteiner', 'pessoa', 'classe', 'outros')),
    entidade_ref   TEXT NOT NULL CHECK (length(entidade_ref) BETWEEN 1 AND 160),
    bytes_entrada  INTEGER NOT NULL DEFAULT 0 CHECK (bytes_entrada >= 0),
    bytes_saida    INTEGER NOT NULL DEFAULT 0 CHECK (bytes_saida >= 0),
    inclui_laco    INTEGER NOT NULL DEFAULT 0 CHECK (inclui_laco IN (0, 1)),
    PRIMARY KEY (inicio, entidade_tipo, entidade_ref)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_rede_amostras_dia_entidade ON rede_amostras_dia(entidade_tipo, entidade_ref, inicio);

CREATE TABLE IF NOT EXISTS rede_exposicao_hist (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    verificado_em  INTEGER NOT NULL,
    item_chave     TEXT NOT NULL CHECK (length(item_chave) BETWEEN 3 AND 200),
    situacao       TEXT NOT NULL CHECK (situacao IN ('exposto', 'exposto_por_conteiner', 'filtrado', 'so_laco')),
    novo           INTEGER NOT NULL CHECK (novo IN (0, 1))
);
CREATE INDEX IF NOT EXISTS idx_rede_exposicao_hist_quando ON rede_exposicao_hist(verificado_em);
"#;

// ── Macros obrigatórias: `impl_from_row_sqlite!` e `tx_imediata!` ───────────────────────────

/// Implementa `sqlx::FromRow<'r, sqlx::sqlite::SqliteRow>` sem depender da feature `derive`
/// do `sqlx`, usando exclusivamente `sqlx::Row::try_get`.
macro_rules! impl_from_row_sqlite {
    (
        $tipo:ident {
            $( $campo:ident : $coluna:literal $( => $conv:expr )? ),+ $(,)?
        }
    ) => {
        impl<'r> sqlx::FromRow<'r, sqlx::sqlite::SqliteRow> for $tipo {
            fn from_row(row: &'r sqlx::sqlite::SqliteRow) -> Result<Self, sqlx::Error> {
                Ok(Self {
                    $(
                        $campo: impl_from_row_sqlite!(@campo row, $coluna $( => $conv )?),
                    )+
                })
            }
        }
    };
    (@campo $row:ident, $coluna:literal) => {
        sqlx::Row::try_get($row, $coluna)?
    };
    (@campo $row:ident, $coluna:literal => $conv:expr) => {{
        let bruto = sqlx::Row::try_get($row, $coluna)?;
        ($conv)(bruto).map_err(|msg: String| sqlx::Error::ColumnDecode {
            index: $coluna.to_owned(),
            source: Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)),
        })?
    }};
}

/// Guarda RAII para `tx_imediata!` contra vazamento de transação sob cancelamento/drop
/// (`sqlx-sqlite 0.8.6` pode suspender após `BEGIN IMMEDIATE` antes de concluir `Transaction` ou
/// durante `COMMIT`/`ROLLBACK`): se a futura for descartada antes da conclusão limpa com
/// `!is_in_transaction`, `Drop` chama `close_on_drop()` para descartar a conexão (com rollback
/// automático pelo SQLite ao fechar) sem jamais devolvê-la em transação aberta ao pool.
struct GuardaTxImediata {
    conn: Option<sqlx::pool::PoolConnection<sqlx::Sqlite>>,
    limpa: bool,
}

impl GuardaTxImediata {
    const fn nova(conn: sqlx::pool::PoolConnection<sqlx::Sqlite>) -> Self {
        Self {
            conn: Some(conn),
            limpa: false,
        }
    }

    fn conn_mut(&mut self) -> Result<&mut sqlx::sqlite::SqliteConnection, ErroC11> {
        self.conn.as_deref_mut().ok_or_else(|| {
            ErroC11::nova(
                500,
                "rede.erro_interno",
                "Conexão SQLite ausente na guarda de transação.",
                true,
                Some("C11-40"),
            )
        })
    }

    fn marcar_limpa_se_fora_de_transacao(&mut self) {
        if let Some(conn) = self.conn.as_deref()
            && !sqlx::Connection::is_in_transaction(conn)
        {
            self.limpa = true;
        }
    }
}

impl Drop for GuardaTxImediata {
    fn drop(&mut self) {
        if let Some(mut conn) = self.conn.take()
            && (!self.limpa || sqlx::Connection::is_in_transaction(&*conn))
        {
            conn.close_on_drop();
        }
    }
}

/// Executa bloco assíncrono sob transação exclusiva `BEGIN IMMEDIATE`, `Send`-safe sob
/// `tokio::spawn` (sem `AsyncFnOnce` HRTB), com `COMMIT` em `Ok`, `ROLLBACK` limpo em `Err` e
/// guarda RAII [`GuardaTxImediata`] contra cancelamento/drop em qualquer ponto `.await`.
macro_rules! tx_imediata {
    ($pool:expr, |$conn:ident| $corpo:expr) => {{
        let __pool_conn = ($pool)
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("acquire_tx", e))?;
        let mut __guarda = GuardaTxImediata::nova(__pool_conn);
        let (__res_final, __tx_limpa): (Result<_, ErroC11>, bool) = {
            let mut __tx = sqlx::Connection::begin_with(__guarda.conn_mut()?, "BEGIN IMMEDIATE")
                .await
                .map_err(|e| mapear_erro_sqlite("begin_immediate", e))?;
            let __res: Result<_, ErroC11> = async {
                let $conn: &mut sqlx::sqlite::SqliteConnection = &mut *__tx;
                $corpo
            }
            .await;
            match __res {
                Ok(__valor) => match __tx.commit().await {
                    Ok(()) => (Ok(__valor), true),
                    Err(__e) => (Err(mapear_erro_sqlite("commit", __e)), false),
                },
                Err(__erro) => {
                    let __rb_ok = __tx.rollback().await.is_ok();
                    (Err(__erro), __rb_ok)
                }
            }
        };
        if __tx_limpa {
            __guarda.marcar_limpa_se_fora_de_transacao();
        }
        __res_final
    }};
}

// ── Conversores de coluna e mapeamento de erros SQLite ──────────────────────────────────────

fn conv_bool(v: i64) -> Result<bool, String> {
    match v {
        0 => Ok(false),
        1 => Ok(true),
        outro => Err(format!("booleano SQLite inválido: {outro}")),
    }
}

fn conv_u8(v: i64) -> Result<u8, String> {
    u8::try_from(v).map_err(|_| format!("valor fora de u8: {v}"))
}

fn conv_u16(v: i64) -> Result<u16, String> {
    u16::try_from(v).map_err(|_| format!("valor fora de u16: {v}"))
}

fn conv_u32(v: i64) -> Result<u32, String> {
    u32::try_from(v).map_err(|_| format!("valor fora de u32: {v}"))
}

fn conv_u64(v: i64) -> Result<u64, String> {
    u64::try_from(v).map_err(|_| format!("valor negativo para u64: {v}"))
}

fn conv_opt_u64(v: Option<i64>) -> Result<Option<u64>, String> {
    v.map(conv_u64).transpose()
}

fn conv_vec_string_json(v: String) -> Result<Vec<String>, String> {
    serde_json::from_str::<Vec<String>>(&v).map_err(|e| format!("JSON array inválido: {e}"))
}

fn conv_familia(v: i64) -> Result<FamiliaIp, String> {
    match v {
        4 => Ok(FamiliaIp::Ipv4),
        6 => Ok(FamiliaIp::Ipv6),
        outro => Err(format!("família IP inválida: {outro}")),
    }
}

fn conv_gestao_firewall(s: String) -> Result<ModoGestaoFirewall, String> {
    match s.as_str() {
        "somente_leitura" => Ok(ModoGestaoFirewall::SomenteLeitura),
        "ufw" => Ok(ModoGestaoFirewall::Ufw),
        "nft_proprio" => Ok(ModoGestaoFirewall::NftProprio),
        _ => Err(format!("gestao_firewall inválido: {s}")),
    }
}

const fn gestao_firewall_str(m: ModoGestaoFirewall) -> &'static str {
    match m {
        ModoGestaoFirewall::SomenteLeitura => "somente_leitura",
        ModoGestaoFirewall::Ufw => "ufw",
        ModoGestaoFirewall::NftProprio => "nft_proprio",
    }
}

fn conv_modo_escudo(s: String) -> Result<ModoEscudo, String> {
    match s.as_str() {
        "desligado" => Ok(ModoEscudo::Desligado),
        "observar" => Ok(ModoEscudo::Observar),
        "ligado" => Ok(ModoEscudo::Ligado),
        _ => Err(format!("modo escudo inválido: {s}")),
    }
}

const fn modo_escudo_str(m: ModoEscudo) -> &'static str {
    match m {
        ModoEscudo::Desligado => "desligado",
        ModoEscudo::Observar => "observar",
        ModoEscudo::Ligado => "ligado",
    }
}

const fn modo_escudo_para_doc(m: ModoEscudo) -> ModoEscudoDocumento {
    match m {
        ModoEscudo::Desligado => ModoEscudoDocumento::Desligado,
        ModoEscudo::Observar => ModoEscudoDocumento::Observar,
        ModoEscudo::Ligado => ModoEscudoDocumento::Ligado,
    }
}

fn conv_direcao_cota(s: String) -> Result<DirecaoCota, String> {
    match s.as_str() {
        "saida" => Ok(DirecaoCota::Saida),
        "entrada" => Ok(DirecaoCota::Entrada),
        "soma" => Ok(DirecaoCota::Soma),
        _ => Err(format!("cota_direcao inválido: {s}")),
    }
}

const fn direcao_cota_str(d: DirecaoCota) -> &'static str {
    match d {
        DirecaoCota::Saida => "saida",
        DirecaoCota::Entrada => "entrada",
        DirecaoCota::Soma => "soma",
    }
}

fn conv_acao_cota(s: String) -> Result<AcaoCota, String> {
    match s.as_str() {
        "avisar" => Ok(AcaoCota::Avisar),
        "limitar_pesado" => Ok(AcaoCota::LimitarPesado),
        _ => Err(format!("cota_acao inválido: {s}")),
    }
}

const fn acao_cota_str(a: AcaoCota) -> &'static str {
    match a {
        AcaoCota::Avisar => "avisar",
        AcaoCota::LimitarPesado => "limitar_pesado",
    }
}

fn conv_motivo_politica(s: String) -> Result<MotivoPolitica, String> {
    match s.as_str() {
        "gestao" => Ok(MotivoPolitica::Gestao),
        "portas" => Ok(MotivoPolitica::Portas),
        "emergencia" => Ok(MotivoPolitica::Emergencia),
        "banda_raiz" => Ok(MotivoPolitica::BandaRaiz),
        "banda_itens" => Ok(MotivoPolitica::BandaItens),
        "bloqueio_amplo" => Ok(MotivoPolitica::BloqueioAmplo),
        "exposicao" => Ok(MotivoPolitica::Exposicao),
        "unidades" => Ok(MotivoPolitica::Unidades),
        "receita_firewall" => Ok(MotivoPolitica::ReceitaFirewall),
        _ => Err(format!("motivo de política inválido: {s}")),
    }
}

const fn motivo_politica_str(m: MotivoPolitica) -> &'static str {
    match m {
        MotivoPolitica::Gestao => "gestao",
        MotivoPolitica::Portas => "portas",
        MotivoPolitica::Emergencia => "emergencia",
        MotivoPolitica::BandaRaiz => "banda_raiz",
        MotivoPolitica::BandaItens => "banda_itens",
        MotivoPolitica::BloqueioAmplo => "bloqueio_amplo",
        MotivoPolitica::Exposicao => "exposicao",
        MotivoPolitica::Unidades => "unidades",
        MotivoPolitica::ReceitaFirewall => "receita_firewall",
    }
}

fn conv_tipo_alteracao(s: String) -> Result<TipoAlteracaoRede, String> {
    match s.as_str() {
        "gestao" => Ok(TipoAlteracaoRede::Gestao),
        "portas" => Ok(TipoAlteracaoRede::Portas),
        "emergencia" => Ok(TipoAlteracaoRede::Emergencia),
        "banda_raiz" => Ok(TipoAlteracaoRede::BandaRaiz),
        "bloqueio_amplo" => Ok(TipoAlteracaoRede::BloqueioAmplo),
        "receita_firewall" => Ok(TipoAlteracaoRede::ReceitaFirewall),
        _ => Err(format!("tipo de alteração inválido: {s}")),
    }
}

const fn tipo_alteracao_str(t: TipoAlteracaoRede) -> &'static str {
    match t {
        TipoAlteracaoRede::Gestao => "gestao",
        TipoAlteracaoRede::Portas => "portas",
        TipoAlteracaoRede::Emergencia => "emergencia",
        TipoAlteracaoRede::BandaRaiz => "banda_raiz",
        TipoAlteracaoRede::BloqueioAmplo => "bloqueio_amplo",
        TipoAlteracaoRede::ReceitaFirewall => "receita_firewall",
    }
}

fn conv_estado_alteracao(s: String) -> Result<EstadoAlteracaoRede, String> {
    match s.as_str() {
        "aguardando_confirmacao" => Ok(EstadoAlteracaoRede::AguardandoConfirmacao),
        "confirmada" => Ok(EstadoAlteracaoRede::Confirmada),
        "revertida_timeout" => Ok(EstadoAlteracaoRede::RevertidaTimeout),
        "cancelada" => Ok(EstadoAlteracaoRede::Cancelada),
        "falhou" => Ok(EstadoAlteracaoRede::Falhou),
        _ => Err(format!("estado de alteração inválido: {s}")),
    }
}

fn conv_acao_porta(s: String) -> Result<AcaoPorta, String> {
    match s.as_str() {
        "abrir" => Ok(AcaoPorta::Abrir),
        "fechar" => Ok(AcaoPorta::Fechar),
        _ => Err(format!("ação de porta inválida: {s}")),
    }
}

const fn acao_porta_str(a: AcaoPorta) -> &'static str {
    match a {
        AcaoPorta::Abrir => "abrir",
        AcaoPorta::Fechar => "fechar",
    }
}

fn conv_gancho_porta(s: String) -> Result<GanchoPorta, String> {
    match s.as_str() {
        "entrada" => Ok(GanchoPorta::Entrada),
        "antes_do_nat" => Ok(GanchoPorta::AntesDoNat),
        _ => Err(format!("gancho de porta inválido: {s}")),
    }
}

const fn gancho_porta_str(g: GanchoPorta) -> &'static str {
    match g {
        GanchoPorta::Entrada => "entrada",
        GanchoPorta::AntesDoNat => "antes_do_nat",
    }
}

fn conv_proto_porta(s: String) -> Result<ProtocoloPorta, String> {
    match s.as_str() {
        "tcp" => Ok(ProtocoloPorta::Tcp),
        "udp" => Ok(ProtocoloPorta::Udp),
        _ => Err(format!("protocolo de porta inválido: {s}")),
    }
}

const fn proto_porta_str(p: ProtocoloPorta) -> &'static str {
    match p {
        ProtocoloPorta::Tcp => "tcp",
        ProtocoloPorta::Udp => "udp",
    }
}

fn conv_motor_porta(s: String) -> Result<MotorRegraPorta, String> {
    match s.as_str() {
        "ufw" => Ok(MotorRegraPorta::Ufw),
        "nft_proprio" => Ok(MotorRegraPorta::NftProprio),
        "tabela_propria" => Ok(MotorRegraPorta::TabelaPropria),
        _ => Err(format!("motor de porta inválido: {s}")),
    }
}

const fn motor_porta_str(m: MotorRegraPorta) -> &'static str {
    match m {
        MotorRegraPorta::Ufw => "ufw",
        MotorRegraPorta::NftProprio => "nft_proprio",
        MotorRegraPorta::TabelaPropria => "tabela_propria",
    }
}

/// Estado persistido de uma regra em `rede_portas` (`C11-40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoRegraPorta {
    Pendente,
    Ativa,
    Removida,
}

fn conv_estado_porta(s: String) -> Result<EstadoRegraPorta, String> {
    match s.as_str() {
        "pendente" => Ok(EstadoRegraPorta::Pendente),
        "ativa" => Ok(EstadoRegraPorta::Ativa),
        "removida" => Ok(EstadoRegraPorta::Removida),
        _ => Err(format!("estado de porta inválido: {s}")),
    }
}

fn conv_escopo_faixa(s: String) -> Result<EscopoFaixaReservada, String> {
    match s.as_str() {
        "sempre" => Ok(EscopoFaixaReservada::Sempre),
        "auto_e_sem_n3" => Ok(EscopoFaixaReservada::Privada),
        _ => Err(format!("escopo de faixa reservada inválido: {s}")),
    }
}

fn conv_camada_bloqueio(s: String) -> Result<CamadaBloqueio, String> {
    match s.as_str() {
        "l4" => Ok(CamadaBloqueio::L4),
        "l7" => Ok(CamadaBloqueio::L7),
        "ambas" => Ok(CamadaBloqueio::Ambas),
        _ => Err(format!("camada de bloqueio inválida: {s}")),
    }
}

const fn camada_bloqueio_str(c: CamadaBloqueio) -> &'static str {
    match c {
        CamadaBloqueio::L4 => "l4",
        CamadaBloqueio::L7 => "l7",
        CamadaBloqueio::Ambas => "ambas",
    }
}

const fn camada_para_politica(c: CamadaBloqueio) -> CamadaBloqueioPolitica {
    match c {
        CamadaBloqueio::L4 => CamadaBloqueioPolitica::L4,
        CamadaBloqueio::L7 => CamadaBloqueioPolitica::L7,
        CamadaBloqueio::Ambas => CamadaBloqueioPolitica::Ambas,
    }
}

fn conv_origem_bloqueio(s: String) -> Result<OrigemBloqueio, String> {
    match s.as_str() {
        "manual" => Ok(OrigemBloqueio::Manual),
        "auto_l4" => Ok(OrigemBloqueio::AutoL4),
        "auto_l7" => Ok(OrigemBloqueio::AutoL7),
        _ => Err(format!("origem de bloqueio inválida: {s}")),
    }
}

const fn origem_bloqueio_str(o: OrigemBloqueio) -> &'static str {
    match o {
        OrigemBloqueio::Manual => "manual",
        OrigemBloqueio::AutoL4 => "auto_l4",
        OrigemBloqueio::AutoL7 => "auto_l7",
    }
}

fn conv_classe_banda(s: String) -> Result<ClasseBanda, String> {
    match s.as_str() {
        "interativo" => Ok(ClasseBanda::Interativo),
        "servicos" => Ok(ClasseBanda::Servicos),
        "agentes" => Ok(ClasseBanda::Agentes),
        "pesado" => Ok(ClasseBanda::Pesado),
        "outros" => Ok(ClasseBanda::Outros),
        _ => Err(format!("classe de banda inválida: {s}")),
    }
}

const fn classe_banda_str(c: ClasseBanda) -> &'static str {
    match c {
        ClasseBanda::Interativo => "interativo",
        ClasseBanda::Servicos => "servicos",
        ClasseBanda::Agentes => "agentes",
        ClasseBanda::Pesado => "pesado",
        ClasseBanda::Outros => "outros",
    }
}

fn conv_alvo_limite(s: String) -> Result<AlvoLimiteTipo, String> {
    match s.as_str() {
        "app" => Ok(AlvoLimiteTipo::App),
        "publicado" => Ok(AlvoLimiteTipo::Publicado),
        "conteiner" => Ok(AlvoLimiteTipo::Conteiner),
        "unidade" => Ok(AlvoLimiteTipo::Unidade),
        "pessoa" => Ok(AlvoLimiteTipo::Pessoa),
        "porta_local" => Ok(AlvoLimiteTipo::PortaLocal),
        _ => Err(format!("alvo_tipo inválido: {s}")),
    }
}

const fn alvo_limite_str(a: AlvoLimiteTipo) -> &'static str {
    match a {
        AlvoLimiteTipo::App => "app",
        AlvoLimiteTipo::Publicado => "publicado",
        AlvoLimiteTipo::Conteiner => "conteiner",
        AlvoLimiteTipo::Unidade => "unidade",
        AlvoLimiteTipo::Pessoa => "pessoa",
        AlvoLimiteTipo::PortaLocal => "porta_local",
    }
}

fn conv_acao_cota_item(s: String) -> Result<AcaoCotaItem, String> {
    match s.as_str() {
        "avisar" => Ok(AcaoCotaItem::Avisar),
        "limitar" => Ok(AcaoCotaItem::Limitar),
        _ => Err(format!("cota_acao de item inválido: {s}")),
    }
}

const fn acao_cota_item_str(a: AcaoCotaItem) -> &'static str {
    match a {
        AcaoCotaItem::Avisar => "avisar",
        AcaoCotaItem::Limitar => "limitar",
    }
}

fn conv_tipo_entidade(s: String) -> Result<TipoEntidadeRede, String> {
    match s.as_str() {
        "interface" => Ok(TipoEntidadeRede::Interface),
        "unidade" => Ok(TipoEntidadeRede::Unidade),
        "app" => Ok(TipoEntidadeRede::App),
        "publicado" => Ok(TipoEntidadeRede::Publicado),
        "conteiner" => Ok(TipoEntidadeRede::Conteiner),
        "pessoa" => Ok(TipoEntidadeRede::Pessoa),
        "classe" => Ok(TipoEntidadeRede::Classe),
        "outros" => Ok(TipoEntidadeRede::Outros),
        _ => Err(format!("entidade_tipo inválido: {s}")),
    }
}

const fn tipo_entidade_str(t: TipoEntidadeRede) -> &'static str {
    match t {
        TipoEntidadeRede::Interface => "interface",
        TipoEntidadeRede::Unidade => "unidade",
        TipoEntidadeRede::App => "app",
        TipoEntidadeRede::Publicado => "publicado",
        TipoEntidadeRede::Conteiner => "conteiner",
        TipoEntidadeRede::Pessoa => "pessoa",
        TipoEntidadeRede::Classe => "classe",
        TipoEntidadeRede::Outros => "outros",
    }
}

fn conv_situacao_exposicao(s: String) -> Result<SituacaoExposicao, String> {
    match s.as_str() {
        "exposto" => Ok(SituacaoExposicao::Exposto),
        "exposto_por_conteiner" => Ok(SituacaoExposicao::ExpostoPorConteiner),
        "filtrado" => Ok(SituacaoExposicao::Filtrado),
        "so_laco" => Ok(SituacaoExposicao::SoLaco),
        _ => Err(format!("situacao de exposição inválida: {s}")),
    }
}

const fn situacao_exposicao_str(s: SituacaoExposicao) -> &'static str {
    match s {
        SituacaoExposicao::Exposto => "exposto",
        SituacaoExposicao::ExpostoPorConteiner => "exposto_por_conteiner",
        SituacaoExposicao::Filtrado => "filtrado",
        SituacaoExposicao::SoLaco => "so_laco",
    }
}

fn u64_para_i64_estrito(valor: u64, campo: &str) -> Result<i64, ErroC11> {
    i64::try_from(valor).map_err(|_| {
        ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            format!("Campo {campo} excede limite inteiro SQLite (i64::MAX)."),
        )
        .com_regra("C11-40")
    })
}

fn u64_para_i64_saturado(valor: u64) -> i64 {
    i64::try_from(valor).unwrap_or(i64::MAX)
}

fn truncar_utf8_bytes(texto: &str, max_bytes: usize) -> String {
    let limpo: String = texto
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if limpo.len() <= max_bytes {
        return limpo;
    }
    let mut fim = max_bytes;
    while fim > 0 && !limpo.is_char_boundary(fim) {
        fim -= 1;
    }
    limpo[..fim].to_owned()
}

/// Traduz erros SQLite (incluindo os `42` gatilhos `RAISE(ABORT, 'rede.*')` e índices únicos)
/// para o envelope tipado [`ErroC11`] (`S-44`).
fn mapear_erro_sqlite(contexto: &str, err: sqlx::Error) -> ErroC11 {
    if let sqlx::Error::Database(db_err) = &err {
        let msg = db_err.message();
        let mapeado = [
            ("rede.requer_administrador", 403, ERRO_REQUER_ADMINISTRADOR),
            ("rede.porta_proibida", 403, ERRO_PORTA_PROIBIDA),
            (
                "rede.porta_so_origem_restrita",
                409,
                ERRO_PORTA_SO_ORIGEM_RESTRITA,
            ),
            (
                "rede.usar_fluxo_emergencia",
                409,
                ERRO_USAR_FLUXO_EMERGENCIA,
            ),
            (
                "rede.emergencia_coberta_por_fechar",
                409,
                ERRO_EMERGENCIA_COBERTA_POR_FECHAR,
            ),
            ("rede.origem_invalida", 400, ERRO_ORIGEM_INVALIDA),
            (
                "rede.bloqueio_faixa_reservada",
                409,
                ERRO_BLOQUEIO_FAIXA_RESERVADA,
            ),
            (
                "rede.bloqueio_cobre_protegido",
                409,
                ERRO_BLOQUEIO_COBRE_PROTEGIDO,
            ),
            (
                "rede.bloqueio_amplo_sem_alteracao",
                409,
                ERRO_BLOQUEIO_AMPLO_SEM_ALTERACAO,
            ),
            ("rede.bloqueios_maximo", 409, ERRO_BLOQUEIOS_MAXIMO),
            ("rede.protegidos_maximo", 409, ERRO_PROTEGIDOS_MAXIMO),
            (
                "rede.garantias_acima_de_100",
                400,
                ERRO_GARANTIAS_ACIMA_DE_100,
            ),
            (
                "rede.interativo_abaixo_do_piso",
                409,
                ERRO_INTERATIVO_ABAIXO_DO_PISO,
            ),
            ("rede.item_interativo", 409, ERRO_ITEM_INTERATIVO),
            ("rede.limites_maximo", 409, ERRO_LIMITES_MAXIMO),
        ];
        for (padrao, status, codigo) in mapeado {
            if msg.contains(padrao) {
                return ErroC11::nova(status, codigo, msg.to_owned(), false, Some("C11-40"));
            }
        }
        if msg.contains("UNIQUE constraint failed: rede_alteracoes.estado") {
            return ErroC11::conflito(
                ERRO_ALTERACAO_EM_ANDAMENTO,
                "Já existe uma alteração de rede aguardando confirmação.",
            )
            .com_regra("C11-19.1");
        }
        if let Some(pos) = msg.find("rede.") {
            let codigo: String = msg[pos..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_')
                .collect();
            if !codigo.is_empty() {
                return ErroC11::conflito(codigo, msg.to_owned()).com_regra("C11-40");
            }
        }
        if msg.contains("UNIQUE constraint failed") || msg.contains("FOREIGN KEY constraint failed")
        {
            return ErroC11::conflito(ERRO_CONFLITO, format!("{contexto}: {msg}"))
                .com_regra("C11-40");
        }
        if msg.contains("CHECK constraint failed") {
            return ErroC11::entrada_invalida(ERRO_ENTRADA_INVALIDA, format!("{contexto}: {msg}"))
                .com_regra("C11-40");
        }
    }
    ErroC11::nova(
        500,
        "rede.erro_interno",
        format!("Erro SQLite em {contexto}: {err}"),
        true,
        Some("C11-40"),
    )
}

// ── Abertura de pool e aplicação idempotente de esquema (`C11-02`, `C11-40`) ───────────────

/// Abre um `SqlitePool` configurado conforme `C11-02.1`: `WAL`, `busy_timeout = 15s`,
/// `foreign_keys = ON` e `recursive_triggers = ON`.
pub async fn abrir_pool_sqlite_c11(
    caminho: &Path,
    max_conexoes: u32,
) -> Result<SqlitePool, ErroC11> {
    let opcoes = SqliteConnectOptions::new()
        .filename(caminho)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(15))
        .foreign_keys(true)
        .pragma("recursive_triggers", "ON");
    SqlitePoolOptions::new()
        .max_connections(max_conexoes.max(1))
        .after_release(|conn, _| {
            Box::pin(async move { Ok(!sqlx::Connection::is_in_transaction(conn)) })
        })
        .connect_with(opcoes)
        .await
        .map_err(|e| mapear_erro_sqlite("abrir_pool_sqlite_c11", e))
}

/// Recusa o DDL embutido em banco oficial (`PRAGMA user_version != 0` ou tabela sentinela do
/// caminho oficial presente, ver `nucleo_fundacao::esquema::motivo_banco_oficial`): o esquema oficial vem só
/// das migrações versionadas da fundação (`nucleo_fundacao::esquema`). O DDL embutido serve
/// apenas ao caminho de teste isolado (banco vazio).
async fn recusar_ddl_embutido_em_banco_oficial(
    pool: &SqlitePool,
    contexto: &str,
) -> Result<(), ErroC11> {
    let motivo = nucleo_fundacao::esquema::motivo_banco_oficial(pool)
        .await
        .map_err(|e| {
            ErroC11::conflito("esquema.versao_ilegivel", e.to_string()).com_regra("C11-40")
        })?;
    if let Some(motivo) = motivo {
        return Err(ErroC11::conflito(
            "esquema.oficial_sem_ddl_embutido",
            format!(
                "{contexto}: banco do esquema oficial ({motivo}); DDL embutido só vale para teste isolado."
            ),
        )
        .com_regra("C11-40"));
    }
    Ok(())
}

/// Aplica [`DDL_NUCLEO_C11`] de forma atômica e idempotente (`2×`) em `nucleo.db`.
pub async fn aplicar_esquema_nucleo_c11(pool: &SqlitePool) -> Result<(), ErroC11> {
    recusar_ddl_embutido_em_banco_oficial(pool, "aplicar_esquema_nucleo_c11").await?;
    tx_imediata!(pool, |conn| {
        sqlx::raw_sql(DDL_NUCLEO_C11)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("aplicar_esquema_nucleo_c11", e))?;
        Ok(())
    })
}

/// Aplica [`DDL_EVENTOS_C11`] de forma atômica e idempotente (`2×`) em `eventos.db`.
pub async fn aplicar_esquema_eventos_c11(pool: &SqlitePool) -> Result<(), ErroC11> {
    recusar_ddl_embutido_em_banco_oficial(pool, "aplicar_esquema_eventos_c11").await?;
    tx_imediata!(pool, |conn| {
        sqlx::raw_sql(DDL_EVENTOS_C11)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("aplicar_esquema_eventos_c11", e))?;
        Ok(())
    })
}

/// Confere `PRAGMA integrity_check == "ok"` e `PRAGMA foreign_key_check` vazio (`TC11-34`).
pub async fn verificar_integridade_sqlite(pool: &SqlitePool) -> Result<(), ErroC11> {
    let linha = sqlx::query("PRAGMA integrity_check")
        .fetch_one(pool)
        .await
        .map_err(|e| mapear_erro_sqlite("integrity_check", e))?;
    let estado: String =
        sqlx::Row::try_get(&linha, 0).map_err(|e| mapear_erro_sqlite("integrity_check.col0", e))?;
    if estado != "ok" {
        return Err(ErroC11::nova(
            500,
            "rede.integridade_falhou",
            format!("PRAGMA integrity_check retornou '{estado}'."),
            false,
            Some("C11-40"),
        ));
    }

    let fk_violacoes = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(pool)
        .await
        .map_err(|e| mapear_erro_sqlite("foreign_key_check", e))?;
    if !fk_violacoes.is_empty() {
        return Err(ErroC11::nova(
            500,
            "rede.integridade_fk_falhou",
            format!(
                "PRAGMA foreign_key_check retornou {} violação(ões).",
                fk_violacoes.len()
            ),
            false,
            Some("C11-40"),
        ));
    }
    Ok(())
}

// ── Registros tipados (`impl_from_row_sqlite!`, 100% `snake_case`) ──────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaConfigRede {
    pub id: i64,
    pub contagem_ligada: bool,
    pub intervalo_coleta_s: u16,
    pub interface_wan: String,
    pub gestao_firewall: ModoGestaoFirewall,
    pub porta_emergencia: u16,
    pub emergencia_origens: Vec<String>,
    pub prazo_reversao_s: u16,
    pub banda_ligada: bool,
    pub link_subida_kbit: Option<u64>,
    pub link_descida_kbit: Option<u64>,
    pub escudo_l7: ModoEscudo,
    pub escudo_l7_por_min: u32,
    pub escudo_l7_por_hora: u32,
    pub escudo_l4: ModoEscudo,
    pub escudo_l4_novas_por_min: u32,
    pub cota_mensal_bytes: Option<u64>,
    pub cota_direcao: DirecaoCota,
    pub cota_dia_inicio: u8,
    pub cota_fuso: String,
    pub cota_acao: AcaoCota,
    pub cota_limitar_kbit: u64,
    pub pico_piso_kbit: u64,
    pub politica_versao: u64,
    pub etag: String,
    pub atualizado_em: i64,
}

impl_from_row_sqlite!(LinhaConfigRede {
    id: "id",
    contagem_ligada: "contagem_ligada" => conv_bool,
    intervalo_coleta_s: "intervalo_coleta_s" => conv_u16,
    interface_wan: "interface_wan",
    gestao_firewall: "gestao_firewall" => conv_gestao_firewall,
    porta_emergencia: "porta_emergencia" => conv_u16,
    emergencia_origens: "emergencia_origens_json" => conv_vec_string_json,
    prazo_reversao_s: "prazo_reversao_s" => conv_u16,
    banda_ligada: "banda_ligada" => conv_bool,
    link_subida_kbit: "link_subida_kbit" => conv_opt_u64,
    link_descida_kbit: "link_descida_kbit" => conv_opt_u64,
    escudo_l7: "escudo_l7" => conv_modo_escudo,
    escudo_l7_por_min: "escudo_l7_por_min" => conv_u32,
    escudo_l7_por_hora: "escudo_l7_por_hora" => conv_u32,
    escudo_l4: "escudo_l4" => conv_modo_escudo,
    escudo_l4_novas_por_min: "escudo_l4_novas_por_min" => conv_u32,
    cota_mensal_bytes: "cota_mensal_bytes" => conv_opt_u64,
    cota_direcao: "cota_direcao" => conv_direcao_cota,
    cota_dia_inicio: "cota_dia_inicio" => conv_u8,
    cota_fuso: "cota_fuso",
    cota_acao: "cota_acao" => conv_acao_cota,
    cota_limitar_kbit: "cota_limitar_kbit" => conv_u64,
    pico_piso_kbit: "pico_piso_kbit" => conv_u64,
    politica_versao: "politica_versao" => conv_u64,
    etag: "etag",
    atualizado_em: "atualizado_em",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaPoliticaVersao {
    pub versao: u64,
    pub hash_sha256: String,
    pub documento_json: String,
    pub motivo: MotivoPolitica,
    pub criado_por: String,
    pub criado_em: i64,
}

impl_from_row_sqlite!(LinhaPoliticaVersao {
    versao: "versao" => conv_u64,
    hash_sha256: "hash_sha256",
    documento_json: "documento_json",
    motivo: "motivo" => conv_motivo_politica,
    criado_por: "criado_por",
    criado_em: "criado_em",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaAlteracaoRede {
    pub id: String,
    pub tipo: TipoAlteracaoRede,
    pub versao_anterior: u64,
    pub versao_nova: u64,
    pub estado: EstadoAlteracaoRede,
    pub token_confirmacao_hash: String,
    pub exige_prova_ssh: bool,
    pub prova_ok: bool,
    pub prova_origem: Option<String>,
    pub aplicacao_ok: bool,
    pub ajudante_operacao_id: Option<String>,
    pub solicitante_pessoa: String,
    pub desafio_n3_id: Option<String>,
    pub desafio_n3_hash: String,
    pub aplicada_em: i64,
    pub confirma_ate: i64,
    pub concluida_em: Option<i64>,
    pub erro_sanitizado: String,
}

impl_from_row_sqlite!(LinhaAlteracaoRede {
    id: "id",
    tipo: "tipo" => conv_tipo_alteracao,
    versao_anterior: "versao_anterior" => conv_u64,
    versao_nova: "versao_nova" => conv_u64,
    estado: "estado" => conv_estado_alteracao,
    token_confirmacao_hash: "token_confirmacao_hash",
    exige_prova_ssh: "exige_prova_ssh" => conv_bool,
    prova_ok: "prova_ok" => conv_bool,
    prova_origem: "prova_origem",
    aplicacao_ok: "aplicacao_ok" => conv_bool,
    ajudante_operacao_id: "ajudante_operacao_id",
    solicitante_pessoa: "solicitante_pessoa",
    desafio_n3_id: "desafio_n3_id",
    desafio_n3_hash: "desafio_n3_hash",
    aplicada_em: "aplicada_em",
    confirma_ate: "confirma_ate",
    concluida_em: "concluida_em",
    erro_sanitizado: "erro_sanitizado",
});

impl LinhaAlteracaoRede {
    /// Projeta a linha SQLite para o tipo puro de domínio [`AlteracaoDuasFases`].
    pub fn para_dominio(
        &self,
        porta_emergencia_anterior_transitoria: Option<u16>,
    ) -> AlteracaoDuasFases {
        AlteracaoDuasFases {
            id: self.id.clone(),
            tipo: self.tipo,
            versao_anterior: self.versao_anterior,
            versao_nova: self.versao_nova,
            estado: self.estado,
            token_confirmacao_hash: self.token_confirmacao_hash.clone(),
            exige_prova_ssh: self.exige_prova_ssh,
            prova_ok: self.prova_ok,
            prova_origem: self.prova_origem.clone(),
            aplicacao_ok: self.aplicacao_ok,
            aplicada_em: self.aplicada_em,
            confirma_ate: self.confirma_ate,
            concluida_em: self.concluida_em,
            porta_emergencia_anterior_transitoria,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaPortaRestrita {
    pub porta_inicio: u16,
    pub porta_fim: u16,
    pub nivel: String,
    pub rotulo: String,
}

impl_from_row_sqlite!(LinhaPortaRestrita {
    porta_inicio: "porta_inicio" => conv_u16,
    porta_fim: "porta_fim" => conv_u16,
    nivel: "nivel",
    rotulo: "rotulo",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaRegraPorta {
    pub id: String,
    pub acao: AcaoPorta,
    pub gancho: GanchoPorta,
    pub proto: ProtocoloPorta,
    pub porta_inicio: u16,
    pub porta_fim: u16,
    pub origens: Vec<String>,
    pub origem_qualquer: bool,
    pub motor: MotorRegraPorta,
    pub comentario: String,
    pub estado: EstadoRegraPorta,
    pub alteracao_id: Option<String>,
    pub criado_por: String,
    pub desafio_n3_hash: String,
    pub criado_em: i64,
    pub removida_em: Option<i64>,
}

impl_from_row_sqlite!(LinhaRegraPorta {
    id: "id",
    acao: "acao" => conv_acao_porta,
    gancho: "gancho" => conv_gancho_porta,
    proto: "proto" => conv_proto_porta,
    porta_inicio: "porta_inicio" => conv_u16,
    porta_fim: "porta_fim" => conv_u16,
    origens: "origens_json" => conv_vec_string_json,
    origem_qualquer: "origem_qualquer" => conv_bool,
    motor: "motor" => conv_motor_porta,
    comentario: "comentario",
    estado: "estado" => conv_estado_porta,
    alteracao_id: "alteracao_id",
    criado_por: "criado_por",
    desafio_n3_hash: "desafio_n3_hash",
    criado_em: "criado_em",
    removida_em: "removida_em",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaFaixaReservada {
    pub familia: FamiliaIp,
    pub inicio_hex: String,
    pub fim_hex: String,
    pub escopo: EscopoFaixaReservada,
    pub rotulo: String,
}

impl_from_row_sqlite!(LinhaFaixaReservada {
    familia: "familia" => conv_familia,
    inicio_hex: "inicio_hex",
    fim_hex: "fim_hex",
    escopo: "escopo" => conv_escopo_faixa,
    rotulo: "rotulo",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaProtegidoRede {
    pub id: String,
    pub cidr: String,
    pub familia: FamiliaIp,
    pub prefixo: u8,
    pub inicio_hex: String,
    pub fim_hex: String,
    pub motivo: String,
    pub criado_por: String,
    pub criado_em: i64,
}

impl_from_row_sqlite!(LinhaProtegidoRede {
    id: "id",
    cidr: "cidr",
    familia: "familia" => conv_familia,
    prefixo: "prefixo" => conv_u8,
    inicio_hex: "inicio_hex",
    fim_hex: "fim_hex",
    motivo: "motivo",
    criado_por: "criado_por",
    criado_em: "criado_em",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaBloqueioRede {
    pub id: String,
    pub cidr: String,
    pub familia: FamiliaIp,
    pub prefixo: u8,
    pub inicio_hex: String,
    pub fim_hex: String,
    pub camada: CamadaBloqueio,
    pub origem: OrigemBloqueio,
    pub motivo: String,
    pub criado_por: Option<String>,
    pub desafio_n3_hash: Option<String>,
    pub criado_em: i64,
    pub expira_em: Option<i64>,
    pub removido_em: Option<i64>,
    pub removido_por: Option<String>,
    pub alteracao_id: Option<String>,
}

impl_from_row_sqlite!(LinhaBloqueioRede {
    id: "id",
    cidr: "cidr",
    familia: "familia" => conv_familia,
    prefixo: "prefixo" => conv_u8,
    inicio_hex: "inicio_hex",
    fim_hex: "fim_hex",
    camada: "camada" => conv_camada_bloqueio,
    origem: "origem" => conv_origem_bloqueio,
    motivo: "motivo",
    criado_por: "criado_por",
    desafio_n3_hash: "desafio_n3_hash",
    criado_em: "criado_em",
    expira_em: "expira_em",
    removido_em: "removido_em",
    removido_por: "removido_por",
    alteracao_id: "alteracao_id",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaClasseBanda {
    pub classe: ClasseBanda,
    pub garantia_pct: u8,
    pub teto_pct: u8,
    pub prioridade: u8,
    pub atualizado_em: i64,
}

impl_from_row_sqlite!(LinhaClasseBanda {
    classe: "classe" => conv_classe_banda,
    garantia_pct: "garantia_pct" => conv_u8,
    teto_pct: "teto_pct" => conv_u8,
    prioridade: "prioridade" => conv_u8,
    atualizado_em: "atualizado_em",
});

impl LinhaClasseBanda {
    pub const fn para_config(&self) -> ConfigClasseBanda {
        ConfigClasseBanda {
            classe: self.classe,
            garantia_pct: self.garantia_pct,
            teto_pct: self.teto_pct,
            prioridade: self.prioridade,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaLimiteBanda {
    pub id: String,
    pub alvo_tipo: AlvoLimiteTipo,
    pub alvo_ref: String,
    pub classe: ClasseBanda,
    pub teto_saida_kbit: Option<u64>,
    pub teto_entrada_kbit: Option<u64>,
    pub cota_mensal_bytes: Option<u64>,
    pub cota_acao: AcaoCotaItem,
    pub cota_limitar_kbit: Option<u64>,
    pub criado_por: String,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

impl_from_row_sqlite!(LinhaLimiteBanda {
    id: "id",
    alvo_tipo: "alvo_tipo" => conv_alvo_limite,
    alvo_ref: "alvo_ref",
    classe: "classe" => conv_classe_banda,
    teto_saida_kbit: "teto_saida_kbit" => conv_opt_u64,
    teto_entrada_kbit: "teto_entrada_kbit" => conv_opt_u64,
    cota_mensal_bytes: "cota_mensal_bytes" => conv_opt_u64,
    cota_acao: "cota_acao" => conv_acao_cota_item,
    cota_limitar_kbit: "cota_limitar_kbit" => conv_opt_u64,
    criado_por: "criado_por",
    criado_em: "criado_em",
    atualizado_em: "atualizado_em",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaMarcoInterface {
    pub interface: String,
    pub boot_id: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub gravado_em: i64,
}

impl_from_row_sqlite!(LinhaMarcoInterface {
    interface: "interface",
    boot_id: "boot_id",
    rx_bytes: "rx_bytes" => conv_u64,
    tx_bytes: "tx_bytes" => conv_u64,
    gravado_em: "gravado_em",
});

impl LinhaMarcoInterface {
    pub fn para_marco(&self) -> MarcoInterfaceWan {
        MarcoInterfaceWan {
            interface: self.interface.clone(),
            boot_id: self.boot_id.clone(),
            rx_bytes: self.rx_bytes,
            tx_bytes: self.tx_bytes,
            gravado_em: self.gravado_em,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaAmostraTrafego {
    pub inicio: i64,
    pub entidade_tipo: TipoEntidadeRede,
    pub entidade_ref: String,
    pub bytes_entrada: u64,
    pub bytes_saida: u64,
    pub inclui_laco: bool,
}

impl_from_row_sqlite!(LinhaAmostraTrafego {
    inicio: "inicio",
    entidade_tipo: "entidade_tipo" => conv_tipo_entidade,
    entidade_ref: "entidade_ref",
    bytes_entrada: "bytes_entrada" => conv_u64,
    bytes_saida: "bytes_saida" => conv_u64,
    inclui_laco: "inclui_laco" => conv_bool,
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaExposicaoHist {
    pub id: i64,
    pub verificado_em: i64,
    pub item_chave: String,
    pub situacao: SituacaoExposicao,
    pub novo: bool,
}

impl_from_row_sqlite!(LinhaExposicaoHist {
    id: "id",
    verificado_em: "verificado_em",
    item_chave: "item_chave",
    situacao: "situacao" => conv_situacao_exposicao,
    novo: "novo" => conv_bool,
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct LinhaAuditoriaRede {
    pub id: i64,
    pub email: String,
    pub via: String,
    pub acao: String,
    pub alvo: String,
    pub detalhe: String,
    pub em: i64,
}

impl_from_row_sqlite!(LinhaAuditoriaRede {
    id: "id",
    email: "email",
    via: "via",
    acao: "acao",
    alvo: "alvo",
    detalhe: "detalhe",
    em: "em",
});

// ── DTOs de entrada/saída do `RepositorioC11` ───────────────────────────────────────────────

/// Campos de `rede_config` atualizáveis em 1 fase (sem risco de trancar acesso, `C11-38`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EntradaConfigSimplesRede {
    pub etag_base: Option<String>,
    pub contagem_ligada: Option<bool>,
    pub intervalo_coleta_s: Option<u16>,
    pub interface_wan: Option<String>,
    pub prazo_reversao_s: Option<u16>,
    pub escudo_l7: Option<ModoEscudo>,
    pub escudo_l7_por_min: Option<u32>,
    pub escudo_l7_por_hora: Option<u32>,
    pub escudo_l4: Option<ModoEscudo>,
    pub escudo_l4_novas_por_min: Option<u32>,
    pub cota_mensal_bytes: Option<Option<u64>>,
    pub cota_direcao: Option<DirecaoCota>,
    pub cota_dia_inicio: Option<u8>,
    pub cota_fuso: Option<String>,
    pub cota_acao: Option<AcaoCota>,
    pub cota_limitar_kbit: Option<u64>,
    pub pico_piso_kbit: Option<u64>,
}

/// Parâmetros para abertura atômica de política + alteração em duas fases (`C11-19.2`).
#[derive(Debug, Clone)]
pub struct EntradaAbrirAlteracao<'a> {
    pub alteracao_id: &'a str,
    pub tipo: TipoAlteracaoRede,
    pub motivo: MotivoPolitica,
    pub documento: DocumentoPoliticaAjudante,
    pub token_confirmacao: &'a TokenConfirmacao,
    pub exige_prova_ssh: bool,
    pub prazo_reversao_s: Option<u16>,
    pub ator: &'a AtorRede,
    pub prova_n3: Option<&'a ProvaNivel3Rede>,
    pub desafio_n3_id: Option<&'a str>,
    pub desafio_n3_hash: &'a str,
    pub ajudante_operacao_id: Option<&'a str>,
    pub aplicada_em: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AlteracaoAbertaPersistida {
    pub politica: LinhaPoliticaVersao,
    pub alteracao: LinhaAlteracaoRede,
}

/// Parâmetros da Fase 2 (`confirmar`, `C11-19.3`).
pub struct EntradaConfirmarAlteracao<'a> {
    pub alteracao_id: &'a str,
    pub token: &'a TokenConfirmacao,
    pub ator: &'a AtorRede,
    pub origem_confirmacao: Option<IpAddr>,
    pub ips_locais_maquina: &'a [IpAddr],
    pub provas_kernel: &'a ConjuntosProvaKernel,
    pub porta_emergencia_anterior_transitoria: Option<u16>,
    pub agora_s: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoConfirmacaoPersistida {
    pub alteracao: LinhaAlteracaoRede,
    pub resultado_dominio: ResultadoConfirmacaoAlteracao,
    /// Exatamente `1` na transição CAS única; `0` na repetição idempotente (`TC11-05`).
    pub linhas_afetadas: u64,
    pub portas_ativadas: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoReversaoAlteracao {
    pub alteracao: LinhaAlteracaoRede,
    pub versao_restaurada: u64,
    pub bloqueios_amplos_encerrados: u64,
    pub portas_pendentes_removidas: u64,
    pub linhas_afetadas: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultadoReconciliacaoPersistida {
    SemAlteracaoAberta,
    MantidaNascendo { alteracao_id: String },
    MantidaAguardandoValida { alteracao_id: String },
    RevertidaTimeout(Box<ResultadoReversaoAlteracao>),
}

/// Parâmetros de mudança na porta/origens de emergência (`C11-18`).
pub struct EntradaAlteracaoEmergencia<'a> {
    pub alteracao_id: &'a str,
    pub porta_nova: u16,
    pub origens_brutas: &'a [String],
    pub portas_emergencia_descobertas: &'a [u16],
    pub token_confirmacao: &'a TokenConfirmacao,
    pub prazo_reversao_s: Option<u16>,
    pub ator: &'a AtorRede,
    pub prova_n3: Option<&'a ProvaNivel3Rede>,
    pub desafio_n3_id: Option<&'a str>,
    pub desafio_n3_hash: &'a str,
    pub aplicada_em: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlteracaoEmergenciaAberta {
    pub plano: PlanoMudancaEmergencia,
    pub aberta: AlteracaoAbertaPersistida,
}

/// Parâmetros para abrir ou fechar regra de porta em duas fases (`C11-16`, `C11-17`, `C11-33`).
pub struct EntradaNovaRegraPorta<'a> {
    pub porta_id: &'a str,
    pub alteracao_id: &'a str,
    pub entrada: &'a EntradaRegraPorta,
    pub escuta_so_no_laco: bool,
    pub token_confirmacao: &'a TokenConfirmacao,
    pub prazo_reversao_s: Option<u16>,
    pub ator: &'a AtorRede,
    pub prova_n3: Option<&'a ProvaNivel3Rede>,
    pub desafio_n3_id: Option<&'a str>,
    pub desafio_n3_hash: &'a str,
    pub aplicada_em: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegraPortaAbertaPersistida {
    pub validada: RegraPortaValidada,
    pub regra: LinhaRegraPorta,
    pub aberta: AlteracaoAbertaPersistida,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ProtegidoInseridoPersistido {
    pub protegido: LinhaProtegidoRede,
    pub bloqueios_encerrados_ids: Vec<String>,
    pub bloqueios_ativos_restantes: u64,
}

/// Parâmetros para persistir um bloqueio validado em `rede_bloqueios` (`C11-21`).
pub struct EntradaPersistirBloqueio<'a> {
    pub id: &'a str,
    pub entrada: &'a EntradaNovoBloqueio,
    pub ator: Option<&'a AtorRede>,
    pub prova_n3: Option<&'a ProvaNivel3Rede>,
    pub desafio_n3_hash: Option<&'a str>,
    pub protegidos_ajudante: &'a [CidrCanonico],
    pub protecoes_dinamicas: &'a [OrigemDinamicaProtegida],
    pub ips_locais_maquina: &'a [IpAddr],
    pub agora_s: i64,
}

/// Item individual de adição em delta idempotente de bloqueios (`C11-22`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemDeltaAdicionarRepo {
    pub id: String,
    pub cidr: String,
    pub camada: CamadaBloqueio,
    pub origem: OrigemBloqueio,
    pub motivo: String,
    pub expira_em: Option<i64>,
    pub confirmar_derrubar: bool,
}

/// Lote idempotente de bloqueio delta em transação única (`C11-22`).
pub struct EntradaBloqueioDeltaRepo<'a> {
    pub adicionar: &'a [ItemDeltaAdicionarRepo],
    pub remover_cidrs: &'a [String],
    pub camada_remocao: Option<CamadaBloqueio>,
    pub ator: Option<&'a AtorRede>,
    pub prova_n3: Option<&'a ProvaNivel3Rede>,
    pub desafio_n3_hash: Option<&'a str>,
    pub protegidos_ajudante: &'a [CidrCanonico],
    pub protecoes_dinamicas: &'a [OrigemDinamicaProtegida],
    pub ips_locais_maquina: &'a [IpAddr],
    pub agora_s: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoBloqueioDeltaRepo {
    pub adicionados: u64,
    pub ja_existentes: u64,
    pub removidos: u64,
    pub bloqueios_ativos_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoDesbloqueio {
    pub bloqueio: LinhaBloqueioRede,
    pub era_amplo: bool,
    pub nova_politica_versao: Option<u64>,
    pub bloqueios_ativos_total: u64,
}

/// Métricas agregadas dos escudos L4 e L7 (`C11-24..C11-26`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResumoEscudosRede {
    pub escudo_l7: ConfigEscudoL7,
    pub escudo_l4: ConfigEscudoL4,
    pub bloqueios_ativos_total: u64,
    pub ativos_auto_l4: u64,
    pub ativos_auto_l7: u64,
    pub ativos_manual: u64,
    pub eventos_escudo_24h: u64,
}

/// Resumo diário consolidado por origem (`auto_l4`/`auto_l7`) emitido no `registro` (`C11-26`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResumoDiarioEscudoOrigem {
    pub dia_utc_inicio: i64,
    pub origem: OrigemBloqueio,
    pub total_bloqueios: u64,
    pub origens_distintas: u64,
    /// `true` quando a linha foi enfileirada nesta chamada; `false` se o resumo do dia/origem já existia.
    pub emitido_agora: bool,
}

/// Consulta de séries temporais de uso de rede (`GET /api/v1/rede/uso`, `C11-38`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsultaUsoRede {
    pub de: i64,
    pub ate: i64,
    pub grao: GraoUsoRede,
    pub por: Option<TipoEntidadeRede>,
    pub limite: usize,
}

/// Parâmetros para abrir atualização das 5 classes de banda em duas fases (`PUT /banda/classes`,
/// `TipoAlteracaoRede::BandaRaiz`, `C11-19.1`, `C11-28`, `C11-38`).
pub struct EntradaAtualizarClassesBanda<'a> {
    pub alteracao_id: &'a str,
    pub classes: &'a [ConfigClasseBanda; 5],
    pub token_confirmacao: &'a TokenConfirmacao,
    pub prazo_reversao_s: Option<u16>,
    pub ator: &'a AtorRede,
    pub prova_n3: Option<&'a ProvaNivel3Rede>,
    pub desafio_n3_id: Option<&'a str>,
    pub desafio_n3_hash: &'a str,
    pub aplicada_em: i64,
}

// ── Helpers internos reutilizáveis dentro de transações ─────────────────────────────────────

/// Enfileira entrada de auditoria sanitizada atomicamente em `nucleo.db::servico_auditoria_outbox`
/// dentro da mesma transação `BEGIN IMMEDIATE` da mutação (espelho 1:1 de `049-banco-unico.sql` e
/// `crates/servico/src/banco.rs`), garantindo zero erro `500` pós-`COMMIT`, zero interferência com
/// `eventos_outbox` (`CM-2.4`) e zero perda de auditoria quando `eventos.db` estiver indisponível.
async fn enfileirar_auditoria_outbox_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    email: &str,
    via: &str,
    acao: &str,
    alvo: &str,
    detalhe: &str,
    em_s: i64,
) -> Result<i64, ErroC11> {
    let email_s = truncar_utf8_bytes(email, 128);
    let via_s = truncar_utf8_bytes(via, 64);
    let acao_s = truncar_utf8_bytes(acao, 128);
    let alvo_s = truncar_utf8_bytes(alvo, 160);
    let detalhe_s = truncar_utf8_bytes(detalhe, 300);
    let em_ms = if em_s < 100_000_000_000 {
        em_s.saturating_mul(1_000)
    } else {
        em_s
    };
    let row = sqlx::query(
        "INSERT INTO servico_auditoria_outbox (email, via, acao, alvo, detalhe, em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
         RETURNING id",
    )
    .bind(&email_s)
    .bind(&via_s)
    .bind(&acao_s)
    .bind(&alvo_s)
    .bind(&detalhe_s)
    .bind(em_ms)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite("enfileirar_auditoria_outbox", e))?;
    sqlx::Row::try_get(&row, "id")
        .map_err(|e| mapear_erro_sqlite("enfileirar_auditoria_outbox.id", e))
}

/// Autoriza mutação administrativa dentro de transação `BEGIN IMMEDIATE`:
/// 1. aplica `autorizar_operacao_http` na ordem fechada de `C11-05.1`/`C11-41` (conta ativa,
///    2FA concluído, `escopo_acesso != so_apps`, `tipo_ator == pessoa`, `papel == administrador`,
///    `escopo_aparelho != leitura`, e Nível 3 com aparelho `admin` quando exigido);
/// 2. confere diretamente `auth_contas` (`papel = 'administrador'`, `escopo_acesso = 'completo'`,
///    `estado = 'ativa'`) para impedir mutações `UPDATE`/`DELETE` sem gatilho por conta suspensa,
///    `so_apps` ou rebaixada.
async fn autorizar_mutacao_admin_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    ator: &AtorRede,
    operacao: OperacaoHttpRede,
    prova_n3: Option<&ProvaNivel3Rede>,
    hash_acao_esperado: Option<&str>,
    agora_s: i64,
) -> Result<(), ErroC11> {
    let ctx = ContextoCadeiaC804 {
        tem_parametros_proibidos: false,
        fronteira_nativa_ok: true,
        autenticado: true,
        origin_e_fetch_metadata_ok: true,
        ator: Some(ator),
    };
    // Ordem fechada `C11-05.1`: checa conta ativa, 2FA, so_apps, tipo_ator, papel e aparelho != Leitura
    // antes da verificação de Nível 3, devolvendo códigos específicos (`rede.requer_administrador`,
    // `rede.aparelho_somente_leitura`, `acesso.somente_apps`, etc.).
    let base_op = match operacao {
        OperacaoHttpRede::ConfirmarOuCancelarAlteracao => {
            OperacaoHttpRede::ConfirmarOuCancelarAlteracao
        }
        _ => OperacaoHttpRede::MutarAdminSemNivel3,
    };
    let _ = autorizar_operacao_http(&ctx, base_op, None, None, agora_s)?;

    let conta =
        sqlx::query("SELECT papel, escopo_acesso, estado FROM auth_contas WHERE pessoa = ?1")
            .bind(&ator.pessoa)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("autorizar_mutacao.auth_contas", e))?;

    let Some(row) = conta else {
        return Err(ErroC11::nao_autenticado(
            ERRO_NAO_AUTENTICADO,
            "Conta ausente em auth_contas.",
        )
        .com_regra("C11-05.1"));
    };
    let papel: String = sqlx::Row::try_get(&row, "papel")
        .map_err(|e| mapear_erro_sqlite("autorizar_mutacao.papel", e))?;
    let escopo_acesso: String = sqlx::Row::try_get(&row, "escopo_acesso")
        .map_err(|e| mapear_erro_sqlite("autorizar_mutacao.escopo_acesso", e))?;
    let estado: String = sqlx::Row::try_get(&row, "estado")
        .map_err(|e| mapear_erro_sqlite("autorizar_mutacao.estado", e))?;

    if estado != "ativa" {
        return Err(ErroC11::nao_autenticado(
            ERRO_NAO_AUTENTICADO,
            "Conta suspensa ou inativa em auth_contas.",
        )
        .com_regra("C11-05.1"));
    }
    if escopo_acesso != "completo" {
        return Err(ErroC11::proibido(
            ERRO_SOMENTE_APPS,
            "Conta com escopo so_apps em auth_contas não tem acesso a mutações de rede.",
        )
        .com_regra("C11-05.2"));
    }
    if papel != "administrador" {
        return Err(ErroC11::proibido(
            ERRO_REQUER_ADMINISTRADOR,
            "Operação restrita a administradores ativos em auth_contas.",
        )
        .com_regra("C11-05.4"));
    }

    if operacao == OperacaoHttpRede::MutarAdminComNivel3 {
        if hash_acao_esperado.is_none() {
            return Err(ErroC11::proibido(
                ERRO_REQUER_NIVEL3,
                "Operação de Nível 3 exige hash_acao_esperado vinculado à ação.",
            )
            .com_regra("C11-05.3"));
        }
        let _ = autorizar_operacao_http(
            &ctx,
            OperacaoHttpRede::MutarAdminComNivel3,
            prova_n3,
            hash_acao_esperado,
            agora_s,
        )?;
    }

    Ok(())
}

/// Atualiza atomicamente `politica_versao`, `etag` e `atualizado_em` em `rede_config` (`id = 1`).
async fn atualizar_politica_versao_e_etag_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    cfg: &LinhaConfigRede,
    nova_versao: u64,
    agora_s: i64,
    contexto: &'static str,
) -> Result<String, ErroC11> {
    let origens_json = serde_json::to_string(&cfg.emergencia_origens).map_err(|e| {
        ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            format!("Falha ao serializar emergencia_origens: {e}"),
        )
        .com_regra("C11-40")
    })?;
    let dados_etag = dados_etag_de_linha(cfg, &origens_json, nova_versao, agora_s);
    let novo_etag = calcular_etag_config(&dados_etag);
    let v_i64 = u64_para_i64_estrito(nova_versao, "politica_versao")?;
    sqlx::query(
        "UPDATE rede_config \
            SET politica_versao = ?1, etag = ?2, atualizado_em = ?3 \
          WHERE id = 1",
    )
    .bind(v_i64)
    .bind(&novo_etag)
    .bind(agora_s)
    .execute(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite(contexto, e))?;
    Ok(novo_etag)
}

/// Converte e valida `doc.classes_banda` exigindo exatamente as 5 classes fixas (`C11-28`), sem
/// silenciar listas incompletas ou inválidas.
fn parsear_e_validar_classes_documento(
    doc: &DocumentoPoliticaAjudante,
) -> Result<Option<Vec<ConfigClasseBanda>>, ErroC11> {
    let Some(lista) = &doc.classes_banda else {
        return Ok(None);
    };
    if lista.len() != 5 {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            format!(
                "classes_banda deve conter exatamente as 5 classes fixas (recebido {}).",
                lista.len()
            ),
        )
        .com_regra("C11-28"));
    }
    let mut parsed = Vec::with_capacity(5);
    for c in lista {
        let classe = conv_classe_banda(c.classe.clone())
            .map_err(|m| ErroC11::entrada_invalida(ERRO_ENTRADA_INVALIDA, m).com_regra("C11-28"))?;
        parsed.push(ConfigClasseBanda {
            classe,
            garantia_pct: c.garantia_pct,
            teto_pct: c.teto_pct,
            prioridade: c.prioridade,
        });
    }
    validar_config_banda_e_classes(
        doc.banda_ligada,
        &doc.interface_wan,
        doc.link_subida_kbit,
        doc.link_descida_kbit,
        &parsed,
    )?;
    Ok(Some(parsed))
}

struct DadosEtagConfig<'a> {
    contagem_ligada: bool,
    intervalo_coleta_s: u16,
    interface_wan: &'a str,
    gestao_firewall: ModoGestaoFirewall,
    porta_emergencia: u16,
    emergencia_origens_json: &'a str,
    prazo_reversao_s: u16,
    banda_ligada: bool,
    link_subida_kbit: Option<u64>,
    link_descida_kbit: Option<u64>,
    escudo_l7: ModoEscudo,
    escudo_l7_por_min: u32,
    escudo_l7_por_hora: u32,
    escudo_l4: ModoEscudo,
    escudo_l4_novas_por_min: u32,
    cota_mensal_bytes: Option<u64>,
    cota_direcao: DirecaoCota,
    cota_dia_inicio: u8,
    cota_fuso: &'a str,
    cota_acao: AcaoCota,
    cota_limitar_kbit: u64,
    pico_piso_kbit: u64,
    politica_versao: u64,
    atualizado_em: i64,
}

fn dados_etag_de_linha<'a>(
    cfg: &'a LinhaConfigRede,
    emergencia_origens_json: &'a str,
    politica_versao: u64,
    atualizado_em: i64,
) -> DadosEtagConfig<'a> {
    DadosEtagConfig {
        contagem_ligada: cfg.contagem_ligada,
        intervalo_coleta_s: cfg.intervalo_coleta_s,
        interface_wan: &cfg.interface_wan,
        gestao_firewall: cfg.gestao_firewall,
        porta_emergencia: cfg.porta_emergencia,
        emergencia_origens_json,
        prazo_reversao_s: cfg.prazo_reversao_s,
        banda_ligada: cfg.banda_ligada,
        link_subida_kbit: cfg.link_subida_kbit,
        link_descida_kbit: cfg.link_descida_kbit,
        escudo_l7: cfg.escudo_l7,
        escudo_l7_por_min: cfg.escudo_l7_por_min,
        escudo_l7_por_hora: cfg.escudo_l7_por_hora,
        escudo_l4: cfg.escudo_l4,
        escudo_l4_novas_por_min: cfg.escudo_l4_novas_por_min,
        cota_mensal_bytes: cfg.cota_mensal_bytes,
        cota_direcao: cfg.cota_direcao,
        cota_dia_inicio: cfg.cota_dia_inicio,
        cota_fuso: &cfg.cota_fuso,
        cota_acao: cfg.cota_acao,
        cota_limitar_kbit: cfg.cota_limitar_kbit,
        pico_piso_kbit: cfg.pico_piso_kbit,
        politica_versao,
        atualizado_em,
    }
}

fn calcular_etag_config(d: &DadosEtagConfig<'_>) -> String {
    let payload = serde_json::json!([
        "c11",
        u8::from(d.contagem_ligada),
        d.intervalo_coleta_s,
        d.interface_wan,
        gestao_firewall_str(d.gestao_firewall),
        d.porta_emergencia,
        d.emergencia_origens_json,
        d.prazo_reversao_s,
        u8::from(d.banda_ligada),
        d.link_subida_kbit,
        d.link_descida_kbit,
        modo_escudo_str(d.escudo_l7),
        d.escudo_l7_por_min,
        d.escudo_l7_por_hora,
        modo_escudo_str(d.escudo_l4),
        d.escudo_l4_novas_por_min,
        d.cota_mensal_bytes,
        direcao_cota_str(d.cota_direcao),
        d.cota_dia_inicio,
        d.cota_fuso,
        acao_cota_str(d.cota_acao),
        d.cota_limitar_kbit,
        d.pico_piso_kbit,
        d.politica_versao,
        d.atualizado_em
    ])
    .to_string();
    sha256_hex(payload.as_bytes())[..32].to_owned()
}

async fn carregar_config_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
) -> Result<LinhaConfigRede, ErroC11> {
    sqlx::query_as::<_, LinhaConfigRede>(
        "SELECT id, contagem_ligada, intervalo_coleta_s, interface_wan, gestao_firewall, \
                porta_emergencia, emergencia_origens_json, prazo_reversao_s, banda_ligada, \
                link_subida_kbit, link_descida_kbit, escudo_l7, escudo_l7_por_min, \
                escudo_l7_por_hora, escudo_l4, escudo_l4_novas_por_min, cota_mensal_bytes, \
                cota_direcao, cota_dia_inicio, cota_fuso, cota_acao, cota_limitar_kbit, \
                pico_piso_kbit, politica_versao, etag, atualizado_em \
         FROM rede_config WHERE id = 1",
    )
    .fetch_one(conn)
    .await
    .map_err(|e| mapear_erro_sqlite("carregar_config", e))
}

async fn carregar_alteracao_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    id: &str,
) -> Result<Option<LinhaAlteracaoRede>, ErroC11> {
    sqlx::query_as::<_, LinhaAlteracaoRede>(
        "SELECT id, tipo, versao_anterior, versao_nova, estado, token_confirmacao_hash, \
                exige_prova_ssh, prova_ok, prova_origem, aplicacao_ok, ajudante_operacao_id, \
                solicitante_pessoa, desafio_n3_id, desafio_n3_hash, aplicada_em, confirma_ate, \
                concluida_em, erro_sanitizado \
         FROM rede_alteracoes WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(conn)
    .await
    .map_err(|e| mapear_erro_sqlite("carregar_alteracao", e))
}

async fn carregar_contador_ativos_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
) -> Result<u64, ErroC11> {
    let row = sqlx::query("SELECT valor FROM rede_contadores WHERE nome = 'bloqueios_ativos'")
        .fetch_one(conn)
        .await
        .map_err(|e| mapear_erro_sqlite("carregar_contador_ativos", e))?;
    let valor: i64 = sqlx::Row::try_get(&row, "valor")
        .map_err(|e| mapear_erro_sqlite("carregar_contador_ativos.valor", e))?;
    u64::try_from(valor).map_err(|_| {
        ErroC11::nova(
            500,
            "rede.contador_invalido",
            format!("Contador bloqueios_ativos negativo: {valor}."),
            false,
            Some("C11-40"),
        )
    })
}

async fn carregar_classes_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
) -> Result<Vec<LinhaClasseBanda>, ErroC11> {
    sqlx::query_as::<_, LinhaClasseBanda>(
        "SELECT classe, garantia_pct, teto_pct, prioridade, atualizado_em \
         FROM rede_classes ORDER BY prioridade ASC, classe ASC",
    )
    .fetch_all(conn)
    .await
    .map_err(|e| mapear_erro_sqlite("carregar_classes", e))
}

async fn aplicar_classes_ordenadas_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    atuais: &[LinhaClasseBanda],
    novas: &[ConfigClasseBanda],
    agora_s: i64,
) -> Result<(), ErroC11> {
    let mut mapa_atual: BTreeMap<ClasseBanda, u8> = BTreeMap::new();
    for c in atuais {
        mapa_atual.insert(c.classe, c.garantia_pct);
    }
    // Reduções primeiro para que `SUM(garantia_pct)` nunca exceda `100` em linha intermediária
    // (`trg_rede_classes_soma` dispara `AFTER UPDATE FOR EACH ROW`).
    let mut ordenadas: Vec<ConfigClasseBanda> = novas.to_vec();
    ordenadas.sort_by_key(|c| {
        let antes = mapa_atual.get(&c.classe).copied().unwrap_or(c.garantia_pct);
        if c.garantia_pct < antes { 0u8 } else { 1u8 }
    });
    for c in &ordenadas {
        sqlx::query(
            "UPDATE rede_classes \
                SET garantia_pct = ?1, teto_pct = ?2, prioridade = ?3, atualizado_em = ?4 \
              WHERE classe = ?5",
        )
        .bind(i64::from(c.garantia_pct))
        .bind(i64::from(c.teto_pct))
        .bind(i64::from(c.prioridade))
        .bind(agora_s)
        .bind(classe_banda_str(c.classe))
        .execute(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("atualizar_classe_banda", e))?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn montar_documento_politica_atual_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    cfg: &LinhaConfigRede,
    versao: u64,
    motivo: MotivoPolitica,
    porta_emergencia_nova: u16,
    porta_emergencia_anterior: Option<u16>,
    emergencia_origens: Vec<String>,
    prazo_reversao_s: Option<u16>,
    excluir_bloqueio_id: Option<&str>,
) -> Result<DocumentoPoliticaAjudante, ErroC11> {
    let protegidos_rows = sqlx::query_as::<_, LinhaProtegidoRede>(
        "SELECT id, cidr, familia, prefixo, inicio_hex, fim_hex, motivo, criado_por, criado_em \
         FROM rede_protegidos ORDER BY familia ASC, inicio_hex ASC",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite("montar_doc.protegidos", e))?;
    let protegidos: Vec<String> = protegidos_rows.into_iter().map(|p| p.cidr).collect();

    let portas_rows = sqlx::query_as::<_, LinhaRegraPorta>(
        "SELECT id, acao, gancho, proto, porta_inicio, porta_fim, origens_json, origem_qualquer, \
                motor, comentario, estado, alteracao_id, criado_por, desafio_n3_hash, criado_em, \
                removida_em \
         FROM rede_portas WHERE estado = 'ativa' ORDER BY id ASC",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite("montar_doc.portas", e))?;
    let portas: Vec<RegraPortaDocumento> = portas_rows
        .into_iter()
        .map(|p| RegraPortaDocumento {
            id: p.id,
            acao: p.acao,
            gancho: p.gancho,
            proto: p.proto,
            porta_inicio: p.porta_inicio,
            porta_fim: p.porta_fim,
            origens: p.origens,
            comentario: p.comentario,
        })
        .collect();

    let amplos_rows = sqlx::query_as::<_, LinhaBloqueioRede>(
        "SELECT id, cidr, familia, prefixo, inicio_hex, fim_hex, camada, origem, motivo, \
                criado_por, desafio_n3_hash, criado_em, expira_em, removido_em, removido_por, \
                alteracao_id \
         FROM rede_bloqueios \
         WHERE removido_em IS NULL \
           AND ((familia = 4 AND prefixo < 24) OR (familia = 6 AND prefixo < 48)) \
         ORDER BY familia ASC, inicio_hex ASC",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite("montar_doc.amplos", e))?;
    let bloqueios_amplos: Vec<BloqueioAmploDocumento> = amplos_rows
        .into_iter()
        .filter(|b| excluir_bloqueio_id.is_none_or(|ex| ex != b.id))
        .map(|b| BloqueioAmploDocumento {
            cidr: b.cidr,
            camada: camada_para_politica(b.camada),
            expira_em: b.expira_em,
        })
        .collect();

    let classes_rows = carregar_classes_conn(&mut *conn).await?;
    let classes_banda: Vec<ClasseBandaDocumento> = classes_rows
        .into_iter()
        .map(|c| ClasseBandaDocumento {
            classe: classe_banda_str(c.classe).to_owned(),
            garantia_pct: c.garantia_pct,
            teto_pct: c.teto_pct,
            prioridade: c.prioridade,
        })
        .collect();

    let limites_rows = sqlx::query_as::<_, LinhaLimiteBanda>(
        "SELECT id, alvo_tipo, alvo_ref, classe, teto_saida_kbit, teto_entrada_kbit, \
                cota_mensal_bytes, cota_acao, cota_limitar_kbit, criado_por, criado_em, \
                atualizado_em \
         FROM rede_limites ORDER BY id ASC",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite("montar_doc.limites", e))?;
    let limites_banda: Vec<LimiteBandaDocumento> = limites_rows
        .into_iter()
        .map(|l| LimiteBandaDocumento {
            alvo_tipo: alvo_limite_str(l.alvo_tipo).to_owned(),
            alvo_ref: l.alvo_ref,
            classe: classe_banda_str(l.classe).to_owned(),
            teto_saida_kbit: l.teto_saida_kbit,
            teto_entrada_kbit: l.teto_entrada_kbit,
        })
        .collect();

    Ok(DocumentoPoliticaAjudante {
        versao,
        motivo,
        interface_wan: cfg.interface_wan.clone(),
        gestao_firewall: cfg.gestao_firewall,
        porta_emergencia: porta_emergencia_nova,
        porta_emergencia_anterior,
        emergencia_origens,
        protegidos,
        portas,
        bloqueios_amplos,
        escudo_l4_modo: modo_escudo_para_doc(cfg.escudo_l4),
        escudo_l4_novas_por_min: cfg.escudo_l4_novas_por_min,
        portas_com_gestor_banimento: Vec::new(),
        banda_ligada: cfg.banda_ligada,
        link_subida_kbit: cfg.link_subida_kbit,
        link_descida_kbit: cfg.link_descida_kbit,
        classes_banda: Some(classes_banda),
        limites_banda,
        ufw_base: None,
        prazo_reversao_s,
    })
}

async fn inserir_politica_versao_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    mut doc: DocumentoPoliticaAjudante,
    motivo: MotivoPolitica,
    criado_por: &str,
    criado_em: i64,
) -> Result<LinhaPoliticaVersao, ErroC11> {
    let row = sqlx::query("SELECT COALESCE(MAX(versao), 0) AS max_v FROM rede_politica_versoes")
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("politica.max_versao", e))?;
    let max_v: i64 = sqlx::Row::try_get(&row, "max_v")
        .map_err(|e| mapear_erro_sqlite("politica.max_versao.col", e))?;
    let versao_nova_i64 = max_v.checked_add(1).ok_or_else(|| {
        ErroC11::conflito(ERRO_CONFLITO, "Estouro de versão em rede_politica_versoes.")
            .com_regra("C11-40")
    })?;
    let versao_nova = u64::try_from(versao_nova_i64).map_err(|_| {
        ErroC11::conflito(ERRO_CONFLITO, "Versão inválida em rede_politica_versoes.")
            .com_regra("C11-40")
    })?;
    doc.versao = versao_nova;
    doc.motivo = motivo;

    let documento_json = serde_json::to_string(&doc).map_err(|e| {
        ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            format!("Falha ao serializar documento de política: {e}"),
        )
        .com_regra("C11-40")
    })?;
    if documento_json.len() > DOCUMENTO_POLITICA_MAX_BYTES {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Documento de política excede 256 KiB.",
        )
        .com_regra("C11-40"));
    }
    let hash_sha256 = sha256_hex(documento_json.as_bytes());

    sqlx::query(
        "INSERT INTO rede_politica_versoes \
            (versao, hash_sha256, documento_json, motivo, criado_por, criado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(versao_nova_i64)
    .bind(&hash_sha256)
    .bind(&documento_json)
    .bind(motivo_politica_str(motivo))
    .bind(criado_por)
    .bind(criado_em)
    .execute(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite("inserir_politica_versao", e))?;

    Ok(LinhaPoliticaVersao {
        versao: versao_nova,
        hash_sha256,
        documento_json,
        motivo,
        criado_por: criado_por.to_owned(),
        criado_em,
    })
}

async fn aplicar_documento_confirmado_em_config_conn(
    conn: &mut sqlx::sqlite::SqliteConnection,
    cfg_atual: &LinhaConfigRede,
    tipo_alteracao: TipoAlteracaoRede,
    versao_nova: u64,
    doc: &DocumentoPoliticaAjudante,
    agora_s: i64,
) -> Result<(), ErroC11> {
    let nova_banda_ligada = doc.banda_ligada;
    let nova_cota_acao = if !nova_banda_ligada && cfg_atual.cota_acao == AcaoCota::LimitarPesado {
        AcaoCota::Avisar
    } else {
        cfg_atual.cota_acao
    };
    let interface_wan_final: &str = match tipo_alteracao {
        TipoAlteracaoRede::BandaRaiz
        | TipoAlteracaoRede::Gestao
        | TipoAlteracaoRede::ReceitaFirewall => &doc.interface_wan,
        TipoAlteracaoRede::Portas
        | TipoAlteracaoRede::Emergencia
        | TipoAlteracaoRede::BloqueioAmplo => &cfg_atual.interface_wan,
    };
    let emergencia_origens_json = serde_json::to_string(&doc.emergencia_origens).map_err(|e| {
        ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            format!("Falha ao serializar emergencia_origens: {e}"),
        )
        .com_regra("C11-40")
    })?;

    // Se há novas classes de banda no documento, converter, validar e ordenar para satisfazer
    // `trg_rede_classes_soma`, `trg_rede_classes_interativo_piso` e `trg_rede_config_interativo_piso`.
    let novas_classes = parsear_e_validar_classes_documento(doc)?;

    // Passo 1: se banda está sendo desligada, desliga antes de mexer em classes.
    if !nova_banda_ligada && cfg_atual.banda_ligada {
        sqlx::query(
            "UPDATE rede_config SET banda_ligada = 0, cota_acao = ?1, atualizado_em = ?2 WHERE id = 1",
        )
        .bind(acao_cota_str(nova_cota_acao))
        .bind(agora_s)
        .execute(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("confirmar.desligar_banda", e))?;
    }

    // Passo 2: se links aumentaram com banda já ligada, eleva APENAS o(s) link(s) que subiram
    // antes de atualizar classes (evita falso `rede.interativo_abaixo_do_piso` quando um link cai
    // enquanto o outro sobe e `interativo.garantia_pct` sobe apenas no Passo 3).
    if cfg_atual.banda_ligada && nova_banda_ligada {
        let sub_aumentou = matches!(
            (cfg_atual.link_subida_kbit, doc.link_subida_kbit),
            (Some(ant), Some(nov)) if nov > ant
        );
        let desc_aumentou = matches!(
            (cfg_atual.link_descida_kbit, doc.link_descida_kbit),
            (Some(ant), Some(nov)) if nov > ant
        );
        if sub_aumentou || desc_aumentou {
            let sub_i64 = if sub_aumentou {
                doc.link_subida_kbit
                    .map(|v| u64_para_i64_estrito(v, "link_subida_kbit"))
                    .transpose()?
            } else {
                None
            };
            let desc_i64 = if desc_aumentou {
                doc.link_descida_kbit
                    .map(|v| u64_para_i64_estrito(v, "link_descida_kbit"))
                    .transpose()?
            } else {
                None
            };
            sqlx::query(
                "UPDATE rede_config \
                    SET link_subida_kbit = COALESCE(?1, link_subida_kbit), \
                        link_descida_kbit = COALESCE(?2, link_descida_kbit), \
                        atualizado_em = ?3 \
                  WHERE id = 1",
            )
            .bind(sub_i64)
            .bind(desc_i64)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("confirmar.subir_links", e))?;
        }
    }

    // Passo 3: aplica classes de banda (se presentes no documento).
    if let Some(classes_alvo) = novas_classes.as_deref() {
        let atuais = carregar_classes_conn(&mut *conn).await?;
        aplicar_classes_ordenadas_conn(&mut *conn, &atuais, classes_alvo, agora_s).await?;
    }

    // Passo 4: aplica estado final de `rede_config`.
    let link_sub_i64 = doc
        .link_subida_kbit
        .map(|v| u64_para_i64_estrito(v, "link_subida_kbit"))
        .transpose()?;
    let link_desc_i64 = doc
        .link_descida_kbit
        .map(|v| u64_para_i64_estrito(v, "link_descida_kbit"))
        .transpose()?;
    let versao_i64 = u64_para_i64_estrito(versao_nova, "politica_versao")?;
    let novo_etag = calcular_etag_config(&DadosEtagConfig {
        contagem_ligada: cfg_atual.contagem_ligada,
        intervalo_coleta_s: cfg_atual.intervalo_coleta_s,
        interface_wan: interface_wan_final,
        gestao_firewall: doc.gestao_firewall,
        porta_emergencia: doc.porta_emergencia,
        emergencia_origens_json: &emergencia_origens_json,
        prazo_reversao_s: cfg_atual.prazo_reversao_s,
        banda_ligada: nova_banda_ligada,
        link_subida_kbit: doc.link_subida_kbit,
        link_descida_kbit: doc.link_descida_kbit,
        escudo_l7: cfg_atual.escudo_l7,
        escudo_l7_por_min: cfg_atual.escudo_l7_por_min,
        escudo_l7_por_hora: cfg_atual.escudo_l7_por_hora,
        escudo_l4: cfg_atual.escudo_l4,
        escudo_l4_novas_por_min: cfg_atual.escudo_l4_novas_por_min,
        cota_mensal_bytes: cfg_atual.cota_mensal_bytes,
        cota_direcao: cfg_atual.cota_direcao,
        cota_dia_inicio: cfg_atual.cota_dia_inicio,
        cota_fuso: &cfg_atual.cota_fuso,
        cota_acao: nova_cota_acao,
        cota_limitar_kbit: cfg_atual.cota_limitar_kbit,
        pico_piso_kbit: cfg_atual.pico_piso_kbit,
        politica_versao: versao_nova,
        atualizado_em: agora_s,
    });

    sqlx::query(
        "UPDATE rede_config \
            SET interface_wan = ?1, \
                gestao_firewall = ?2, \
                porta_emergencia = ?3, \
                emergencia_origens_json = ?4, \
                banda_ligada = ?5, \
                link_subida_kbit = ?6, \
                link_descida_kbit = ?7, \
                cota_acao = ?8, \
                politica_versao = ?9, \
                etag = ?10, \
                atualizado_em = ?11 \
          WHERE id = 1",
    )
    .bind(interface_wan_final)
    .bind(gestao_firewall_str(doc.gestao_firewall))
    .bind(i64::from(doc.porta_emergencia))
    .bind(&emergencia_origens_json)
    .bind(i64::from(nova_banda_ligada))
    .bind(link_sub_i64)
    .bind(link_desc_i64)
    .bind(acao_cota_str(nova_cota_acao))
    .bind(versao_i64)
    .bind(&novo_etag)
    .bind(agora_s)
    .execute(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlite("confirmar.atualizar_config", e))?;

    Ok(())
}

// ── Repositório SQLite do Caderno 11 (`RepositorioC11`) ─────────────────────────────────────

/// Camada de persistência SQLite (`sqlx`) do Caderno 11 sobre o par `(nucleo.db, eventos.db)`.
#[derive(Debug, Clone)]
pub struct RepositorioC11 {
    pool_nucleo: SqlitePool,
    pool_eventos: SqlitePool,
}

impl RepositorioC11 {
    /// Construtor de produção: confere que `nucleo.db` e `eventos.db` estão exatamente na versão do
    /// esquema oficial da fundação (`VERSAO_ESQUEMA_NUCLEO` / `VERSAO_ESQUEMA_EVENTOS`) e falha
    /// fechado se não estiverem. Não roda DDL: todos os objetos do caderno vêm da migração oficial.
    pub async fn abrir_sobre_esquema_oficial(
        nucleo: SqlitePool,
        eventos: SqlitePool,
    ) -> Result<Self, ErroC11> {
        nucleo_fundacao::esquema::conferir_esquema_oficial(&nucleo, Some(&eventos))
            .await
            .map_err(|e| {
                ErroC11::conflito("esquema.versao_inesperada", e.to_string()).com_regra("C11-40")
            })?;
        Ok(Self::novo(nucleo, eventos))
    }

    /// Cria um repositório sobre os pools de `nucleo.db` e `eventos.db` já abertos.
    pub fn novo(pool_nucleo: SqlitePool, pool_eventos: SqlitePool) -> Self {
        Self {
            pool_nucleo,
            pool_eventos,
        }
    }

    pub fn pool_nucleo(&self) -> &SqlitePool {
        &self.pool_nucleo
    }

    pub fn pool_eventos(&self) -> &SqlitePool {
        &self.pool_eventos
    }

    /// Aplica os esquemas idempotentes de `nucleo.db` e `eventos.db` (`C11-40`).
    pub async fn aplicar_esquemas(&self) -> Result<(), ErroC11> {
        aplicar_esquema_nucleo_c11(&self.pool_nucleo).await?;
        aplicar_esquema_eventos_c11(&self.pool_eventos).await?;
        Ok(())
    }

    // ── Auditoria (`eventos.db::registro`) e Outbox (`nucleo.db::eventos_outbox` `CM-2.4`) ──

    /// Grava linha de auditoria em `eventos.db::registro` (`S-38`), sem jamais gravar segredos
    /// nem tocar em `eventos_consumo.seq_global`.
    pub async fn registrar_auditoria(
        &self,
        email: &str,
        via: &str,
        acao: &str,
        alvo: &str,
        detalhe: &str,
        em_s: i64,
    ) -> Result<i64, ErroC11> {
        let email_s = truncar_utf8_bytes(email, 128);
        let via_s = truncar_utf8_bytes(via, 64);
        let acao_s = truncar_utf8_bytes(acao, 128);
        let alvo_s = truncar_utf8_bytes(alvo, 160);
        let detalhe_s = truncar_utf8_bytes(detalhe, 300);
        let em_ms = if em_s < 100_000_000_000 {
            em_s.saturating_mul(1_000)
        } else {
            em_s
        };

        let res = sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(&email_s)
        .bind(&via_s)
        .bind(&acao_s)
        .bind(&alvo_s)
        .bind(&detalhe_s)
        .bind(em_ms)
        .execute(&self.pool_eventos)
        .await
        .map_err(|e| mapear_erro_sqlite("registrar_auditoria", e))?;
        Ok(res.last_insert_rowid())
    }

    /// Lista as entradas mais recentes da auditoria de rede em `eventos.db::registro`.
    pub async fn listar_auditoria_rede(
        &self,
        limite: u32,
    ) -> Result<Vec<LinhaAuditoriaRede>, ErroC11> {
        let lim = i64::from(limite.clamp(1, 500));
        sqlx::query_as::<_, LinhaAuditoriaRede>(
            "SELECT id, email, via, acao, alvo, detalhe, em \
             FROM registro \
             WHERE via LIKE 'rede%' \
             ORDER BY id DESC \
             LIMIT ?1",
        )
        .bind(lim)
        .fetch_all(&self.pool_eventos)
        .await
        .map_err(|e| mapear_erro_sqlite("listar_auditoria_rede", e))
    }

    /// Enfileira evento canônico `C11-39.1` no outbox transacional `eventos_outbox` de `nucleo.db`
    /// (`v49`), delegando a alocação monotônica de `seq_global` ao `AUTOINCREMENT` do outbox `CM-2.4`
    /// sem jamais colidir com `eventos_consumo`.
    pub async fn enfileirar_evento_rede_outbox(
        &self,
        pessoa: &str,
        nome_evento: &str,
        envelope_json: &Value,
        hora: &str,
        criado_em: i64,
    ) -> Result<i64, ErroC11> {
        if !EVENTOS_REDE_CANONICOS.contains(&nome_evento) {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Nome de evento fora da lista fechada C11-39.1.",
            )
            .com_regra("C11-39.1"));
        }
        let env_str = serde_json::to_string(envelope_json).map_err(|e| {
            ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                format!("Falha ao serializar envelope de evento: {e}"),
            )
            .com_regra("C11-39.1")
        })?;
        tx_imediata!(&self.pool_nucleo, |conn| {
            let row = sqlx::query(
                "INSERT INTO eventos_outbox \
                    (evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, criado_em) \
                 VALUES (NULL, '', '', '', ?1, ?2, ?3, ?4, ?5) \
                 RETURNING seq_global",
            )
            .bind(pessoa)
            .bind(nome_evento)
            .bind(hora)
            .bind(&env_str)
            .bind(criado_em)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("enfileirar_evento_rede_outbox", e))?;
            let seq: i64 = sqlx::Row::try_get(&row, "seq_global")
                .map_err(|e| mapear_erro_sqlite("enfileirar_evento_rede_outbox.seq", e))?;
            Ok(seq)
        })
    }

    /// Drena de forma idempotente as pendências de `nucleo.db::servico_auditoria_outbox` para
    /// `eventos.db::registro`, 1:1 compatível com o dreno canônico de `crates/servico/src/banco.rs`:
    ///
    /// - deduplica atomicamente via `eventos_consumo_meta.ultimo_auditoria_outbox_id` dentro de
    ///   `BEGIN IMMEDIATE` em `eventos.db` (resistente a drenos concorrentes com `servico` e a
    ///   queda entre o `COMMIT` de `eventos.db` e o `DELETE` em `nucleo.db`);
    /// - remove de `servico_auditoria_outbox` somente após o `COMMIT` em `eventos.db` (`id <= ultimo_id`);
    /// - jamais toca em `eventos_outbox` nem em `eventos_consumo` (`CM-2.4`);
    /// - se `eventos.db` falhar, mantém todas as linhas intactas em `servico_auditoria_outbox` para
    ///   drenagem posterior pelo próprio C11 ou pelo `servico`.
    pub async fn drenar_auditoria_outbox(&self, limite: u32) -> Result<u64, ErroC11> {
        let lim = i64::from(limite.clamp(1, 500));
        let pendentes = sqlx::query(
            "SELECT id, email, via, acao, alvo, detalhe, em \
               FROM servico_auditoria_outbox \
              WHERE copiado_em IS NULL \
              ORDER BY id ASC \
              LIMIT ?1",
        )
        .bind(lim)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.ler", e))?;

        if pendentes.is_empty() {
            return Ok(0);
        }

        let mut itens: Vec<(i64, String, String, String, String, String, i64)> =
            Vec::with_capacity(pendentes.len());
        let mut ultimo_id = 0i64;
        for row in pendentes {
            let id: i64 = sqlx::Row::try_get(&row, "id")
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.id", e))?;
            let email: String = sqlx::Row::try_get(&row, "email")
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.email", e))?;
            let via: String = sqlx::Row::try_get(&row, "via")
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.via", e))?;
            let acao: String = sqlx::Row::try_get(&row, "acao")
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.acao", e))?;
            let alvo: String = sqlx::Row::try_get(&row, "alvo")
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.alvo", e))?;
            let detalhe: String = sqlx::Row::try_get(&row, "detalhe")
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.detalhe", e))?;
            let em: i64 = sqlx::Row::try_get(&row, "em")
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.em", e))?;
            if id > ultimo_id {
                ultimo_id = id;
            }
            itens.push((id, email, via, acao, alvo, detalhe, em));
        }

        let copiadas = tx_imediata!(&self.pool_eventos, |conn_ev| {
            let ultimo_ja_copiado: i64 = sqlx::query_scalar(
                "SELECT COALESCE(ultimo_auditoria_outbox_id, 0) \
                   FROM eventos_consumo_meta WHERE id = 1",
            )
            .fetch_optional(&mut *conn_ev)
            .await
            .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.ler_marco", e))?
            .unwrap_or(0);

            let mut novo_marco = ultimo_ja_copiado;
            let mut qtd = 0u64;
            for (id, email, via, acao, alvo, detalhe, em) in &itens {
                if *id <= ultimo_ja_copiado {
                    continue;
                }
                let em_ms = if *em < 100_000_000_000 {
                    em.saturating_mul(1_000)
                } else {
                    *em
                };
                sqlx::query(
                    "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .bind(email)
                .bind(via)
                .bind(acao)
                .bind(alvo)
                .bind(detalhe)
                .bind(em_ms)
                .execute(&mut *conn_ev)
                .await
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.inserir_registro", e))?;
                if *id > novo_marco {
                    novo_marco = *id;
                }
                qtd = qtd.saturating_add(1);
            }

            if novo_marco > ultimo_ja_copiado {
                sqlx::query(
                    "INSERT INTO eventos_consumo_meta \
                        (id, total_bytes, total_linhas, ultimo_evento_id, ultimo_auditoria_outbox_id) \
                     VALUES (1, 0, 0, 0, ?1) \
                     ON CONFLICT(id) DO UPDATE SET \
                        ultimo_auditoria_outbox_id = excluded.ultimo_auditoria_outbox_id \
                      WHERE excluded.ultimo_auditoria_outbox_id > eventos_consumo_meta.ultimo_auditoria_outbox_id",
                )
                .bind(novo_marco)
                .execute(&mut *conn_ev)
                .await
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.atualizar_marco", e))?;
            }

            Ok(qtd)
        })?;

        tx_imediata!(&self.pool_nucleo, |conn_n| {
            sqlx::query("DELETE FROM servico_auditoria_outbox WHERE id <= ?1")
                .bind(ultimo_id)
                .execute(&mut *conn_n)
                .await
                .map_err(|e| mapear_erro_sqlite("drenar_auditoria_outbox.limpar", e))?;
            Ok(())
        })?;

        Ok(copiadas)
    }

    // ── Bloco A: Configuração, Políticas e Alterações em 2 Fases (`C11-14..C11-20`) ─────────

    pub async fn obter_config(&self) -> Result<LinhaConfigRede, ErroC11> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("obter_config.acquire", e))?;
        carregar_config_conn(&mut conn).await
    }

    /// Atualiza campos de 1 fase de `rede_config` com trava otimista `etag_base`, autorização
    /// administrativa (`autorizar_operacao_http` + `auth_contas` em `BEGIN IMMEDIATE`), vínculo
    /// explícito de `hash_acao_esperado` quando Nível 3 for exigido (`escudo_l7`/`escudo_l4 ==
    /// ligado`), bloqueio de troca de `interface_wan` enquanto houver alteração aberta e validação
    /// completa de cota, picos e escudos (`C11-05.3`, `C11-12`, `C11-19.1`, `C11-24`, `C11-25`, `C11-38`).
    pub async fn atualizar_config_simples(
        &self,
        entrada: &EntradaConfigSimplesRede,
        ator: &AtorRede,
        prova_n3: Option<&ProvaNivel3Rede>,
        hash_acao_esperado: Option<&str>,
        agora_s: i64,
    ) -> Result<LinhaConfigRede, ErroC11> {
        let exige_n3 = entrada.escudo_l7 == Some(ModoEscudo::Ligado)
            || entrada.escudo_l4 == Some(ModoEscudo::Ligado);
        let operacao = if exige_n3 {
            OperacaoHttpRede::MutarAdminComNivel3
        } else {
            OperacaoHttpRede::MutarAdminSemNivel3
        };
        let hash_esperado = if exige_n3 { hash_acao_esperado } else { None };

        let atualizada = tx_imediata!(&self.pool_nucleo, |conn| {
            autorizar_mutacao_admin_conn(
                &mut *conn,
                ator,
                operacao,
                prova_n3,
                hash_esperado,
                agora_s,
            )
            .await?;
            let cur = carregar_config_conn(&mut *conn).await?;

            if let Some(etag_base) = entrada.etag_base.as_deref()
                && cur.etag != etag_base
            {
                return Err(ErroC11::conflito(
                    ERRO_CONFLITO,
                    "etag_base divergente do estado atual de rede_config.",
                )
                .com_regra("C11-38"));
            }

            let contagem_ligada = entrada.contagem_ligada.unwrap_or(cur.contagem_ligada);
            let intervalo_coleta_s = entrada.intervalo_coleta_s.unwrap_or(cur.intervalo_coleta_s);
            if !(COLETA_INTERVALO_MIN_S..=COLETA_INTERVALO_MAX_S).contains(&intervalo_coleta_s) {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "intervalo_coleta_s deve estar entre 5 e 60 segundos.",
                )
                .com_regra("C11-08.1"));
            }

            let interface_wan = match &entrada.interface_wan {
                Some(wan) => {
                    if wan != &cur.interface_wan {
                        let ja_aberta: Option<String> = sqlx::query_scalar(
                            "SELECT id FROM rede_alteracoes WHERE estado = 'aguardando_confirmacao' LIMIT 1",
                        )
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(|e| mapear_erro_sqlite("atualizar_config.checar_aberta_wan", e))?;
                        if ja_aberta.is_some() {
                            return Err(ErroC11::conflito(
                                ERRO_ALTERACAO_EM_ANDAMENTO,
                                "Não é possível alterar interface_wan enquanto há alteração em andamento.",
                            )
                            .com_regra("C11-19.1"));
                        }
                    }
                    if !wan.is_empty() {
                        validar_interface_rede(wan)?;
                    } else if cur.gestao_firewall != ModoGestaoFirewall::SomenteLeitura
                        || cur.banda_ligada
                    {
                        return Err(ErroC11::entrada_invalida(
                            ERRO_ENTRADA_INVALIDA,
                            "interface_wan não pode ser vazia com firewall gerido ou banda ligada.",
                        )
                        .com_regra("C11-40"));
                    }
                    wan.clone()
                }
                None => cur.interface_wan.clone(),
            };

            let prazo_reversao_s = entrada.prazo_reversao_s.unwrap_or(cur.prazo_reversao_s);
            if !(PRAZO_REVERSAO_MIN_S..=PRAZO_REVERSAO_MAX_S).contains(&prazo_reversao_s) {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "prazo_reversao_s deve estar entre 30 e 180 segundos.",
                )
                .com_regra("C11-19.2"));
            }

            let escudo_l7 = entrada.escudo_l7.unwrap_or(cur.escudo_l7);
            let escudo_l7_por_min = entrada.escudo_l7_por_min.unwrap_or(cur.escudo_l7_por_min);
            let escudo_l7_por_hora = entrada.escudo_l7_por_hora.unwrap_or(cur.escudo_l7_por_hora);
            let escudo_l4 = entrada.escudo_l4.unwrap_or(cur.escudo_l4);
            let escudo_l4_novas_por_min = entrada
                .escudo_l4_novas_por_min
                .unwrap_or(cur.escudo_l4_novas_por_min);

            let cfg_l7 = ConfigEscudoL7 {
                modo: escudo_l7,
                por_min: escudo_l7_por_min,
                por_hora: escudo_l7_por_hora,
                ..ConfigEscudoL7::default()
            };
            cfg_l7.validar()?;

            let cfg_l4 = ConfigEscudoL4 {
                modo: escudo_l4,
                novas_por_min: escudo_l4_novas_por_min,
                ..ConfigEscudoL4::default()
            };
            cfg_l4.validar()?;

            let cota_mensal_bytes = entrada.cota_mensal_bytes.unwrap_or(cur.cota_mensal_bytes);
            let cota_direcao = entrada.cota_direcao.unwrap_or(cur.cota_direcao);
            let cota_dia_inicio = entrada.cota_dia_inicio.unwrap_or(cur.cota_dia_inicio);
            let cota_fuso = entrada
                .cota_fuso
                .clone()
                .unwrap_or_else(|| cur.cota_fuso.clone());
            let cota_acao = entrada.cota_acao.unwrap_or(cur.cota_acao);
            let cota_limitar_kbit = entrada.cota_limitar_kbit.unwrap_or(cur.cota_limitar_kbit);
            let cfg_cota = ConfigCotaMensal {
                cota_mensal_bytes,
                cota_direcao,
                cota_dia_inicio,
                cota_fuso: cota_fuso.clone(),
                cota_acao,
                cota_limitar_kbit,
                banda_ligada: cur.banda_ligada,
            };
            cfg_cota.validar()?;

            let pico_piso_kbit = entrada.pico_piso_kbit.unwrap_or(cur.pico_piso_kbit);
            if !(PICO_PISO_MIN_KBIT..=PICO_PISO_MAX_KBIT).contains(&pico_piso_kbit) {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "pico_piso_kbit deve estar entre 1.000 e 100.000.000 kbit/s.",
                )
                .com_regra("C11-40"));
            }

            let cota_mensal_i64 = cota_mensal_bytes
                .map(|b| u64_para_i64_estrito(b, "cota_mensal_bytes"))
                .transpose()?;
            let cota_lim_i64 = u64_para_i64_estrito(cota_limitar_kbit, "cota_limitar_kbit")?;
            let pico_i64 = u64_para_i64_estrito(pico_piso_kbit, "pico_piso_kbit")?;

            let origens_json = serde_json::to_string(&cur.emergencia_origens).map_err(|e| {
                ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    format!("Falha ao serializar emergencia_origens: {e}"),
                )
                .com_regra("C11-40")
            })?;
            let novo_etag = calcular_etag_config(&DadosEtagConfig {
                contagem_ligada,
                intervalo_coleta_s,
                interface_wan: &interface_wan,
                gestao_firewall: cur.gestao_firewall,
                porta_emergencia: cur.porta_emergencia,
                emergencia_origens_json: &origens_json,
                prazo_reversao_s,
                banda_ligada: cur.banda_ligada,
                link_subida_kbit: cur.link_subida_kbit,
                link_descida_kbit: cur.link_descida_kbit,
                escudo_l7,
                escudo_l7_por_min,
                escudo_l7_por_hora,
                escudo_l4,
                escudo_l4_novas_por_min,
                cota_mensal_bytes,
                cota_direcao,
                cota_dia_inicio,
                cota_fuso: &cota_fuso,
                cota_acao,
                cota_limitar_kbit,
                pico_piso_kbit,
                politica_versao: cur.politica_versao,
                atualizado_em: agora_s,
            });

            sqlx::query(
                "UPDATE rede_config \
                    SET contagem_ligada = ?1, \
                        intervalo_coleta_s = ?2, \
                        interface_wan = ?3, \
                        prazo_reversao_s = ?4, \
                        escudo_l7 = ?5, \
                        escudo_l7_por_min = ?6, \
                        escudo_l7_por_hora = ?7, \
                        escudo_l4 = ?8, \
                        escudo_l4_novas_por_min = ?9, \
                        cota_mensal_bytes = ?10, \
                        cota_direcao = ?11, \
                        cota_dia_inicio = ?12, \
                        cota_fuso = ?13, \
                        cota_acao = ?14, \
                        cota_limitar_kbit = ?15, \
                        pico_piso_kbit = ?16, \
                        etag = ?17, \
                        atualizado_em = ?18 \
                  WHERE id = 1",
            )
            .bind(i64::from(contagem_ligada))
            .bind(i64::from(intervalo_coleta_s))
            .bind(&interface_wan)
            .bind(i64::from(prazo_reversao_s))
            .bind(modo_escudo_str(escudo_l7))
            .bind(i64::from(escudo_l7_por_min))
            .bind(i64::from(escudo_l7_por_hora))
            .bind(modo_escudo_str(escudo_l4))
            .bind(i64::from(escudo_l4_novas_por_min))
            .bind(cota_mensal_i64)
            .bind(direcao_cota_str(cota_direcao))
            .bind(i64::from(cota_dia_inicio))
            .bind(&cota_fuso)
            .bind(acao_cota_str(cota_acao))
            .bind(cota_lim_i64)
            .bind(pico_i64)
            .bind(&novo_etag)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("atualizar_config_simples", e))?;

            let atualizada = carregar_config_conn(&mut *conn).await?;
            let _ = enfileirar_auditoria_outbox_conn(
                &mut *conn,
                &ator.pessoa,
                "rede.config",
                "atualizar_config",
                "rede_config:1",
                &format!(
                    "wan={} escudo_l7={} escudo_l4={} etag={}",
                    atualizada.interface_wan,
                    modo_escudo_str(atualizada.escudo_l7),
                    modo_escudo_str(atualizada.escudo_l4),
                    atualizada.etag
                ),
                agora_s,
            )
            .await?;

            Ok(atualizada)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;

        Ok(atualizada)
    }

    pub async fn listar_versoes_politica(
        &self,
        limite: u32,
    ) -> Result<Vec<LinhaPoliticaVersao>, ErroC11> {
        let lim = i64::from(limite.clamp(1, MAX_VERSOES_POLITICA_LISTA));
        sqlx::query_as::<_, LinhaPoliticaVersao>(
            "SELECT versao, hash_sha256, documento_json, motivo, criado_por, criado_em \
             FROM rede_politica_versoes \
             ORDER BY versao DESC \
             LIMIT ?1",
        )
        .bind(lim)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite("listar_versoes_politica", e))
    }

    pub async fn obter_versao_politica(
        &self,
        versao: u64,
    ) -> Result<Option<LinhaPoliticaVersao>, ErroC11> {
        let v_i64 = u64_para_i64_estrito(versao, "versao")?;
        sqlx::query_as::<_, LinhaPoliticaVersao>(
            "SELECT versao, hash_sha256, documento_json, motivo, criado_por, criado_em \
             FROM rede_politica_versoes WHERE versao = ?1",
        )
        .bind(v_i64)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite("obter_versao_politica", e))
    }

    pub async fn obter_alteracao(&self, id: &str) -> Result<Option<LinhaAlteracaoRede>, ErroC11> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("obter_alteracao.acquire", e))?;
        carregar_alteracao_conn(&mut conn, id).await
    }

    pub async fn obter_alteracao_aberta(&self) -> Result<Option<LinhaAlteracaoRede>, ErroC11> {
        sqlx::query_as::<_, LinhaAlteracaoRede>(
            "SELECT id, tipo, versao_anterior, versao_nova, estado, token_confirmacao_hash, \
                    exige_prova_ssh, prova_ok, prova_origem, aplicacao_ok, ajudante_operacao_id, \
                    solicitante_pessoa, desafio_n3_id, desafio_n3_hash, aplicada_em, confirma_ate, \
                    concluida_em, erro_sanitizado \
             FROM rede_alteracoes \
             WHERE estado = 'aguardando_confirmacao' \
             LIMIT 1",
        )
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite("obter_alteracao_aberta", e))
    }

    /// Fase 1 (`C11-19.1`, `C11-19.2`): cria nova versão imutável em `rede_politica_versoes` e
    /// abre alteração exclusiva em `rede_alteracoes` sob `BEGIN IMMEDIATE`.
    ///
    /// - Apenas 1 alteração aberta por vez (`409 rede.alteracao_em_andamento` + índice parcial único);
    /// - Valida `autorizar_operacao_http` (`MutarAdminComNivel3`) e `auth_contas`;
    /// - Exige `exige_prova_ssh = true` para `bloqueio_amplo` com camada `l4` ou `ambas` (`C11-19.1`);
    /// - Armazena exclusivamente o SHA-256 do `token_confirmacao` (nunca o token cru).
    pub async fn abrir_alteracao_duas_fases(
        &self,
        entrada: EntradaAbrirAlteracao<'_>,
    ) -> Result<AlteracaoAbertaPersistida, ErroC11> {
        validar_hash_sha256_hex(entrada.desafio_n3_hash)?;
        let _ = parsear_e_validar_classes_documento(&entrada.documento)?;

        if entrada.tipo == TipoAlteracaoRede::BloqueioAmplo
            && !entrada.exige_prova_ssh
            && entrada.documento.bloqueios_amplos.iter().any(|b| {
                matches!(
                    b.camada,
                    CamadaBloqueioPolitica::L4 | CamadaBloqueioPolitica::Ambas
                )
            })
        {
            return Err(ErroC11::conflito(
                ERRO_CONFLITO,
                "Alteração bloqueio_amplo em camada l4/ambas exige exige_prova_ssh = true.",
            )
            .com_regra("C11-19.1"));
        }

        let aberta = tx_imediata!(&self.pool_nucleo, |conn| {
            autorizar_mutacao_admin_conn(
                &mut *conn,
                entrada.ator,
                OperacaoHttpRede::MutarAdminComNivel3,
                entrada.prova_n3,
                Some(entrada.desafio_n3_hash),
                entrada.aplicada_em,
            )
            .await?;

            let ja_aberta: Option<String> = sqlx::query_scalar(
                "SELECT id FROM rede_alteracoes WHERE estado = 'aguardando_confirmacao' LIMIT 1",
            )
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("abrir_alteracao.checar_aberta", e))?;

            let cfg = carregar_config_conn(&mut *conn).await?;
            let prazo = entrada.prazo_reversao_s.unwrap_or(cfg.prazo_reversao_s);

            if ja_aberta.is_some() {
                return Err(ErroC11::conflito(
                    ERRO_ALTERACAO_EM_ANDAMENTO,
                    "Já existe uma alteração de rede aguardando confirmação.",
                )
                .com_regra("C11-19.1"));
            }

            let politica = inserir_politica_versao_conn(
                &mut *conn,
                entrada.documento,
                entrada.motivo,
                &entrada.ator.pessoa,
                entrada.aplicada_em,
            )
            .await?;

            let alt_dom = abrir_alteracao_duas_fases(
                false,
                entrada.alteracao_id,
                entrada.tipo,
                cfg.politica_versao,
                politica.versao,
                entrada.token_confirmacao,
                entrada.exige_prova_ssh,
                entrada.aplicada_em,
                prazo,
                None,
            )?;

            let v_ant_i64 = u64_para_i64_estrito(alt_dom.versao_anterior, "versao_anterior")?;
            let v_nov_i64 = u64_para_i64_estrito(alt_dom.versao_nova, "versao_nova")?;

            sqlx::query(
                "INSERT INTO rede_alteracoes \
                    (id, tipo, versao_anterior, versao_nova, estado, token_confirmacao_hash, \
                     exige_prova_ssh, prova_ok, prova_origem, aplicacao_ok, ajudante_operacao_id, \
                     solicitante_pessoa, desafio_n3_id, desafio_n3_hash, aplicada_em, confirma_ate, \
                     concluida_em, erro_sanitizado) \
                 VALUES (?1, ?2, ?3, ?4, 'aguardando_confirmacao', ?5, ?6, 0, NULL, 0, ?7, ?8, ?9, ?10, ?11, ?12, NULL, '')",
            )
            .bind(&alt_dom.id)
            .bind(tipo_alteracao_str(alt_dom.tipo))
            .bind(v_ant_i64)
            .bind(v_nov_i64)
            .bind(&alt_dom.token_confirmacao_hash)
            .bind(i64::from(alt_dom.exige_prova_ssh))
            .bind(entrada.ajudante_operacao_id)
            .bind(&entrada.ator.pessoa)
            .bind(entrada.desafio_n3_id)
            .bind(entrada.desafio_n3_hash)
            .bind(alt_dom.aplicada_em)
            .bind(alt_dom.confirma_ate)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("abrir_alteracao.insert", e))?;

            let alteracao = carregar_alteracao_conn(&mut *conn, &alt_dom.id)
                .await?
                .ok_or_else(|| {
                    ErroC11::nova(
                        500,
                        "rede.erro_interno",
                        "Alteração recém-inserida não encontrada.",
                        false,
                        Some("C11-19.2"),
                    )
                })?;

            let _ = enfileirar_auditoria_outbox_conn(
                &mut *conn,
                &entrada.ator.pessoa,
                "rede.alteracao",
                "abrir_alteracao",
                &alteracao.id,
                &format!(
                    "tipo={} versao={}->{}, exige_prova_ssh={} confirma_ate={}",
                    tipo_alteracao_str(alteracao.tipo),
                    alteracao.versao_anterior,
                    alteracao.versao_nova,
                    alteracao.exige_prova_ssh,
                    alteracao.confirma_ate
                ),
                entrada.aplicada_em,
            )
            .await?;

            Ok(AlteracaoAbertaPersistida {
                politica,
                alteracao,
            })
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;

        Ok(aberta)
    }

    /// Marca a resposta positiva de `rede_aplicar` (`aplicacao_ok = 1`, `C11-19.2`), validando
    /// janela de confirmação/recuo de relógio fail-closed e avançando `rede_config.politica_versao`
    /// e `etag` para `versao_nova` sob `BEGIN IMMEDIATE`.
    pub async fn marcar_aplicacao_ok(
        &self,
        alteracao_id: &str,
        ajudante_operacao_id: Option<&str>,
        agora_s: i64,
    ) -> Result<LinhaAlteracaoRede, ErroC11> {
        let atualizada = tx_imediata!(&self.pool_nucleo, |conn| {
            let alt = carregar_alteracao_conn(&mut *conn, alteracao_id)
                .await?
                .ok_or_else(|| {
                    ErroC11::nao_encontrado(ERRO_CONFLITO, "Alteração de rede não encontrada.")
                        .com_regra("C11-19.2")
                })?;
            if alt.estado != EstadoAlteracaoRede::AguardandoConfirmacao {
                return Err(ErroC11::conflito(
                    ERRO_CONFLITO,
                    "Alteração já encerrada em estado terminal.",
                )
                .com_regra("C11-19.2"));
            }
            if agora_s < alt.aplicada_em {
                return Err(ErroC11::conflito(
                    ERRO_CONFLITO,
                    "Recuo de relógio detectado ao registrar aplicacao_ok (agora_s < aplicada_em).",
                )
                .com_regra("C11-19.2"));
            }
            if agora_s >= alt.confirma_ate {
                return Err(ErroC11::expirado(
                    ERRO_ALTERACAO_VENCIDA,
                    "Prazo de confirmação expirado antes de registrar aplicacao_ok.",
                )
                .com_regra("C11-19.2"));
            }
            let res = sqlx::query(
                "UPDATE rede_alteracoes \
                    SET aplicacao_ok = 1, \
                        ajudante_operacao_id = COALESCE(?1, ajudante_operacao_id) \
                  WHERE id = ?2 \
                    AND estado = 'aguardando_confirmacao' \
                    AND aplicacao_ok = 0 \
                    AND aplicada_em <= ?3 \
                    AND confirma_ate > ?3",
            )
            .bind(ajudante_operacao_id)
            .bind(alteracao_id)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("marcar_aplicacao_ok", e))?;
            if res.rows_affected() != 1 {
                return Err(ErroC11::conflito(
                    ERRO_CONFLITO,
                    "aplicacao_ok já registrada ou alteração fora da janela de confirmação.",
                )
                .com_regra("C11-19.2"));
            }

            let cfg = carregar_config_conn(&mut *conn).await?;
            let _ = atualizar_politica_versao_e_etag_conn(
                &mut *conn,
                &cfg,
                alt.versao_nova,
                agora_s,
                "marcar_aplicacao_ok.config",
            )
            .await?;

            let atualizada = carregar_alteracao_conn(&mut *conn, alteracao_id)
                .await?
                .ok_or_else(|| {
                    ErroC11::nova(
                        500,
                        "rede.erro_interno",
                        "Alteração desapareceu após marcar aplicacao_ok.",
                        false,
                        Some("C11-19.2"),
                    )
                })?;

            let _ = enfileirar_auditoria_outbox_conn(
                &mut *conn,
                &atualizada.solicitante_pessoa,
                "rede.alteracao",
                "aplicacao_ok",
                &atualizada.id,
                &format!("versao_nova={}", atualizada.versao_nova),
                agora_s,
            )
            .await?;

            Ok(atualizada)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;

        Ok(atualizada)
    }

    /// Fase 2 (`C11-19.3`, `TC11-05`, `TC11-06`): confirmação atômica CAS única (`rows_affected() == 1`)
    /// com autorização administrativa (`ConfirmarOuCancelarAlteracao` + `auth_contas`), comparação de
    /// token em tempo constante, relógio fail-closed (`aplicada_em <= agora_s < confirma_ate`) e
    /// verificação de prova WAN SSH quando `exige_prova_ssh == true`.
    pub async fn confirmar_alteracao(
        &self,
        entrada: EntradaConfirmarAlteracao<'_>,
    ) -> Result<ResultadoConfirmacaoPersistida, ErroC11> {
        let persistido = tx_imediata!(&self.pool_nucleo, |conn| {
            autorizar_mutacao_admin_conn(
                &mut *conn,
                entrada.ator,
                OperacaoHttpRede::ConfirmarOuCancelarAlteracao,
                None,
                None,
                entrada.agora_s,
            )
            .await?;

            let alt = carregar_alteracao_conn(&mut *conn, entrada.alteracao_id)
                .await?
                .ok_or_else(|| {
                    ErroC11::nao_encontrado(ERRO_CONFLITO, "Alteração de rede não encontrada.")
                        .com_regra("C11-19.3")
                })?;

            let alt_dom = alt.para_dominio(entrada.porta_emergencia_anterior_transitoria);
            let res_dom = validar_confirmacao_alteracao(
                &alt_dom,
                entrada.token,
                entrada.origem_confirmacao,
                entrada.ips_locais_maquina,
                entrada.provas_kernel,
                entrada.agora_s,
            )?;

            if res_dom.idempotente {
                return Ok(ResultadoConfirmacaoPersistida {
                    alteracao: alt,
                    resultado_dominio: res_dom,
                    linhas_afetadas: 0,
                    portas_ativadas: 0,
                });
            }

            let token_hash = entrada.token.hash_sha256_hex();
            let prova_ok_i64 = i64::from(alt.exige_prova_ssh);

            let cas = sqlx::query(
                "UPDATE rede_alteracoes \
                    SET estado = 'confirmada', \
                        prova_ok = ?1, \
                        prova_origem = ?2, \
                        concluida_em = ?3 \
                  WHERE id = ?4 \
                    AND estado = 'aguardando_confirmacao' \
                    AND aplicacao_ok = 1 \
                    AND token_confirmacao_hash = ?5 \
                    AND aplicada_em <= ?3 \
                    AND confirma_ate > ?3",
            )
            .bind(prova_ok_i64)
            .bind(res_dom.prova_origem.as_deref())
            .bind(entrada.agora_s)
            .bind(entrada.alteracao_id)
            .bind(&token_hash)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("confirmar_alteracao.cas", e))?;

            if cas.rows_affected() != 1 {
                return Err(ErroC11::conflito(
                    ERRO_CONFLITO,
                    "Falha na confirmação atômica (alteração expirada, revertida ou já encerrada).",
                )
                .com_regra("C11-19.3"));
            }

            // Ativa regras de porta pendentes associadas a esta alteração.
            let res_portas = sqlx::query(
                "UPDATE rede_portas SET estado = 'ativa' \
                  WHERE alteracao_id = ?1 AND estado = 'pendente'",
            )
            .bind(entrada.alteracao_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("confirmar_alteracao.portas", e))?;

            // Consolida o documento da versão confirmada sobre `rede_config` / `rede_classes`.
            let v_nova_i64 = u64_para_i64_estrito(alt.versao_nova, "versao_nova")?;
            let pol_row = sqlx::query_as::<_, LinhaPoliticaVersao>(
                "SELECT versao, hash_sha256, documento_json, motivo, criado_por, criado_em \
                 FROM rede_politica_versoes WHERE versao = ?1",
            )
            .bind(v_nova_i64)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("confirmar_alteracao.politica", e))?;

            let cfg_atual = carregar_config_conn(&mut *conn).await?;
            let doc: DocumentoPoliticaAjudante = serde_json::from_str(&pol_row.documento_json)
                .map_err(|e| {
                    ErroC11::entrada_invalida(
                        ERRO_ENTRADA_INVALIDA,
                        format!("Documento da política confirmada inválido: {e}"),
                    )
                    .com_regra("C11-40")
                })?;

            aplicar_documento_confirmado_em_config_conn(
                &mut *conn,
                &cfg_atual,
                alt.tipo,
                alt.versao_nova,
                &doc,
                entrada.agora_s,
            )
            .await?;

            let alteracao_final = carregar_alteracao_conn(&mut *conn, entrada.alteracao_id)
                .await?
                .ok_or_else(|| {
                    ErroC11::nova(
                        500,
                        "rede.erro_interno",
                        "Alteração não encontrada após confirmação.",
                        false,
                        Some("C11-19.3"),
                    )
                })?;

            let _ = enfileirar_auditoria_outbox_conn(
                &mut *conn,
                &entrada.ator.pessoa,
                "rede.alteracao",
                "confirmar_alteracao",
                &alteracao_final.id,
                &format!(
                    "versao_nova={} prova_origem={} portas_ativadas={}",
                    alteracao_final.versao_nova,
                    alteracao_final.prova_origem.as_deref().unwrap_or("nenhuma"),
                    res_portas.rows_affected()
                ),
                entrada.agora_s,
            )
            .await?;

            Ok(ResultadoConfirmacaoPersistida {
                alteracao: alteracao_final,
                resultado_dominio: res_dom,
                linhas_afetadas: cas.rows_affected(),
                portas_ativadas: res_portas.rows_affected(),
            })
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;

        Ok(persistido)
    }

    /// Cancela imediatamente uma alteração aberta (`cancelada`), validando autorização
    /// administrativa (`ConfirmarOuCancelarAlteracao` + `auth_contas`), restaurando
    /// `versao_anterior`, encerrando bloqueios amplos e removendo portas pendentes (`C11-19.4`).
    pub async fn cancelar_alteracao(
        &self,
        alteracao_id: &str,
        ator: &AtorRede,
        motivo: &str,
        agora_s: i64,
    ) -> Result<ResultadoReversaoAlteracao, ErroC11> {
        self.encerrar_e_reverter_alteracao_interna(
            alteracao_id,
            "cancelada",
            Some(ator),
            motivo,
            agora_s,
        )
        .await
    }

    /// Reverte alteração por expiração de prazo ou recuo de relógio (`revertida_timeout`, fail-closed,
    /// `C11-19.4`, `C11-19.5`).
    pub async fn reverter_alteracao_por_timeout(
        &self,
        alteracao_id: &str,
        agora_s: i64,
        forcar_reconciliacao: bool,
    ) -> Result<ResultadoReversaoAlteracao, ErroC11> {
        if !forcar_reconciliacao {
            let alt = self.obter_alteracao(alteracao_id).await?.ok_or_else(|| {
                ErroC11::nao_encontrado(ERRO_CONFLITO, "Alteração de rede não encontrada.")
                    .com_regra("C11-19.4")
            })?;
            let vencida_ou_recuo = agora_s >= alt.confirma_ate || agora_s < alt.aplicada_em;
            if !vencida_ou_recuo {
                return Err(ErroC11::conflito(
                    ERRO_CONFLITO,
                    "Alteração ainda está dentro do prazo de confirmação.",
                )
                .com_regra("C11-19.4"));
            }
        }

        self.encerrar_e_reverter_alteracao_interna(
            alteracao_id,
            "revertida_timeout",
            None,
            "prazo de confirmação vencido ou recuo de relógio",
            agora_s,
        )
        .await
    }

    /// Registra falha de aplicação (`falhou`) revertendo atomically política, bloqueios amplos e portas.
    pub async fn registrar_falha_alteracao(
        &self,
        alteracao_id: &str,
        erro_sanitizado: &str,
        agora_s: i64,
    ) -> Result<ResultadoReversaoAlteracao, ErroC11> {
        self.encerrar_e_reverter_alteracao_interna(
            alteracao_id,
            "falhou",
            None,
            erro_sanitizado,
            agora_s,
        )
        .await
    }

    /// Reconcilia eventual alteração aberta após religada ou leitura de estado do `ajudante`
    /// (`C11-19.5`, `TC11-04`), preservando alterações que ainda estão nascendo (`aplicacao_ok = 0`
    /// dentro do prazo) e revertendo automaticamente alterações vencidas, sob recuo de relógio ou
    /// cujo vigia do `ajudante` já voltou/desarmou.
    pub async fn reconciliar_alteracao_aberta(
        &self,
        estado_ajudante: &EstadoVigiaAjudante,
        agora_s: i64,
    ) -> Result<ResultadoReconciliacaoPersistida, ErroC11> {
        let Some(aberta) = self.obter_alteracao_aberta().await? else {
            return Ok(ResultadoReconciliacaoPersistida::SemAlteracaoAberta);
        };
        let alt_dom = aberta.para_dominio(None);
        match reconciliar_alteracao_pos_religada(&alt_dom, estado_ajudante, agora_s) {
            AcaoReconciliacaoAlteracao::Nenhuma => {
                Ok(ResultadoReconciliacaoPersistida::SemAlteracaoAberta)
            }
            AcaoReconciliacaoAlteracao::ManterNascendo => {
                Ok(ResultadoReconciliacaoPersistida::MantidaNascendo {
                    alteracao_id: aberta.id,
                })
            }
            AcaoReconciliacaoAlteracao::AguardandoConfirmacaoValida => {
                Ok(ResultadoReconciliacaoPersistida::MantidaAguardandoValida {
                    alteracao_id: aberta.id,
                })
            }
            AcaoReconciliacaoAlteracao::EncerrarComoRevertidaTimeout { .. } => {
                let rev = self
                    .reverter_alteracao_por_timeout(&aberta.id, agora_s, true)
                    .await?;
                Ok(ResultadoReconciliacaoPersistida::RevertidaTimeout(
                    Box::new(rev),
                ))
            }
        }
    }

    async fn encerrar_e_reverter_alteracao_interna(
        &self,
        alteracao_id: &str,
        estado_final: &'static str,
        ator_humano: Option<&AtorRede>,
        erro_sanitizado: &str,
        agora_s: i64,
    ) -> Result<ResultadoReversaoAlteracao, ErroC11> {
        let erro_limpo = truncar_utf8_bytes(erro_sanitizado, 400);
        let removido_por = ator_humano.map(|a| a.pessoa.as_str());

        let rev = tx_imediata!(&self.pool_nucleo, |conn| {
            if let Some(ator) = ator_humano {
                autorizar_mutacao_admin_conn(
                    &mut *conn,
                    ator,
                    OperacaoHttpRede::ConfirmarOuCancelarAlteracao,
                    None,
                    None,
                    agora_s,
                )
                .await?;
            }

            let alt = carregar_alteracao_conn(&mut *conn, alteracao_id)
                .await?
                .ok_or_else(|| {
                    ErroC11::nao_encontrado(ERRO_CONFLITO, "Alteração de rede não encontrada.")
                        .com_regra("C11-19.4")
                })?;

            let cas = sqlx::query(
                "UPDATE rede_alteracoes \
                    SET estado = ?1, \
                        concluida_em = ?2, \
                        erro_sanitizado = ?3 \
                  WHERE id = ?4 \
                    AND estado = 'aguardando_confirmacao'",
            )
            .bind(estado_final)
            .bind(agora_s)
            .bind(&erro_limpo)
            .bind(alteracao_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("reverter_alteracao.cas", e))?;

            if cas.rows_affected() != 1 {
                return Err(ErroC11::conflito(
                    ERRO_CONFLITO,
                    "Alteração já encerrada em estado terminal.",
                )
                .com_regra("C11-19.4"));
            }

            let cfg = carregar_config_conn(&mut *conn).await?;
            let _ = atualizar_politica_versao_e_etag_conn(
                &mut *conn,
                &cfg,
                alt.versao_anterior,
                agora_s,
                "reverter_alteracao.config",
            )
            .await?;

            // Encerra bloqueios amplos vinculados à alteração (`C11-19.4`), preservando os específicos!
            let res_bloq = sqlx::query(
                "UPDATE rede_bloqueios \
                    SET removido_em = ?1, removido_por = ?2 \
                  WHERE alteracao_id = ?3 AND removido_em IS NULL",
            )
            .bind(agora_s)
            .bind(removido_por)
            .bind(alteracao_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("reverter_alteracao.bloqueios", e))?;

            // Remove regras de porta pendentes ligadas à alteração.
            let res_portas = sqlx::query(
                "UPDATE rede_portas \
                    SET estado = 'removida', removida_em = ?1 \
                  WHERE alteracao_id = ?2 AND estado = 'pendente'",
            )
            .bind(agora_s)
            .bind(alteracao_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("reverter_alteracao.portas", e))?;

            let alt_final = carregar_alteracao_conn(&mut *conn, alteracao_id)
                .await?
                .ok_or_else(|| {
                    ErroC11::nova(
                        500,
                        "rede.erro_interno",
                        "Alteração não encontrada após reversão.",
                        false,
                        Some("C11-19.4"),
                    )
                })?;

            let (email_aud, acao_aud, detalhe_aud) = match estado_final {
                "cancelada" => (
                    ator_humano
                        .map(|a| a.pessoa.as_str())
                        .unwrap_or(&alt_final.solicitante_pessoa),
                    "cancelar_alteracao",
                    format!(
                        "versao_restaurada={} amplos_encerrados={} portas_removidas={}",
                        alt.versao_anterior,
                        res_bloq.rows_affected(),
                        res_portas.rows_affected()
                    ),
                ),
                "falhou" => (
                    alt_final.solicitante_pessoa.as_str(),
                    "alteracao_falhou",
                    format!(
                        "versao_restaurada={} erro={}",
                        alt.versao_anterior, alt_final.erro_sanitizado
                    ),
                ),
                _ => (
                    alt_final.solicitante_pessoa.as_str(),
                    "revertida_timeout",
                    format!(
                        "versao_restaurada={} amplos_encerrados={} portas_removidas={}",
                        alt.versao_anterior,
                        res_bloq.rows_affected(),
                        res_portas.rows_affected()
                    ),
                ),
            };

            let _ = enfileirar_auditoria_outbox_conn(
                &mut *conn,
                email_aud,
                "rede.alteracao",
                acao_aud,
                &alt_final.id,
                &detalhe_aud,
                agora_s,
            )
            .await?;

            Ok(ResultadoReversaoAlteracao {
                alteracao: alt_final,
                versao_restaurada: alt.versao_anterior,
                bloqueios_amplos_encerrados: res_bloq.rows_affected(),
                portas_pendentes_removidas: res_portas.rows_affected(),
                linhas_afetadas: cas.rows_affected(),
            })
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;

        Ok(rev)
    }

    // ── Bloco B: Modo/Porta de Emergência (`C11-18`) e Portas (`C11-16`, `C11-17`, `C11-33`) ──

    /// Abre alteração de modo/porta de emergência em 2 fases com prova SSH obrigatória (`C11-18`).
    pub async fn abrir_alteracao_emergencia(
        &self,
        entrada: EntradaAlteracaoEmergencia<'_>,
    ) -> Result<AlteracaoEmergenciaAberta, ErroC11> {
        self.abrir_alteracao_emergencia_interna(entrada, false)
            .await
    }

    async fn abrir_alteracao_emergencia_interna(
        &self,
        entrada: EntradaAlteracaoEmergencia<'_>,
        desativar_restricao: bool,
    ) -> Result<AlteracaoEmergenciaAberta, ErroC11> {
        validar_hash_sha256_hex(entrada.desafio_n3_hash)?;

        let (plano, aberta) = tx_imediata!(&self.pool_nucleo, |conn| {
            autorizar_mutacao_admin_conn(
                &mut *conn,
                entrada.ator,
                OperacaoHttpRede::MutarAdminComNivel3,
                entrada.prova_n3,
                Some(entrada.desafio_n3_hash),
                entrada.aplicada_em,
            )
            .await?;

            let ja_aberta: Option<String> = sqlx::query_scalar(
                "SELECT id FROM rede_alteracoes WHERE estado = 'aguardando_confirmacao' LIMIT 1",
            )
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("emergencia.checar_aberta", e))?;
            if ja_aberta.is_some() {
                return Err(ErroC11::conflito(
                    ERRO_ALTERACAO_EM_ANDAMENTO,
                    "Já existe uma alteração de rede aguardando confirmação.",
                )
                .com_regra("C11-19.1"));
            }

            let cfg = carregar_config_conn(&mut *conn).await?;
            let porta_alvo = if desativar_restricao {
                cfg.porta_emergencia
            } else {
                entrada.porta_nova
            };

            let fechar_rows = sqlx::query_as::<_, LinhaRegraPorta>(
                "SELECT id, acao, gancho, proto, porta_inicio, porta_fim, origens_json, origem_qualquer, \
                        motor, comentario, estado, alteracao_id, criado_por, desafio_n3_hash, criado_em, \
                        removida_em \
                 FROM rede_portas \
                 WHERE acao = 'fechar' AND proto = 'tcp' AND estado = 'ativa'",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("emergencia.fechar_ativas", e))?;
            let faixas_fechar: Vec<FaixaFecharAtiva> = fechar_rows
                .into_iter()
                .map(|r| FaixaFecharAtiva {
                    proto: r.proto,
                    porta_inicio: r.porta_inicio,
                    porta_fim: r.porta_fim,
                })
                .collect();

            let limites_rows = sqlx::query_as::<_, LinhaLimiteBanda>(
                "SELECT id, alvo_tipo, alvo_ref, classe, teto_saida_kbit, teto_entrada_kbit, \
                        cota_mensal_bytes, cota_acao, cota_limitar_kbit, criado_por, criado_em, \
                        atualizado_em \
                 FROM rede_limites WHERE alvo_tipo = 'porta_local'",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("emergencia.limites", e))?;
            let mut portas_tcp_limites = Vec::new();
            for l in &limites_rows {
                if let Some(resto) = l.alvo_ref.strip_prefix("tcp:")
                    && let Ok(p) = resto.parse::<u16>()
                {
                    portas_tcp_limites.push(p);
                }
            }

            let plano = validar_mudanca_emergencia(
                porta_alvo,
                Some(cfg.porta_emergencia),
                entrada.origens_brutas,
                entrada.portas_emergencia_descobertas,
                &faixas_fechar,
                &portas_tcp_limites,
            )?;

            let prazo = entrada.prazo_reversao_s.unwrap_or(cfg.prazo_reversao_s);
            let doc = montar_documento_politica_atual_conn(
                &mut *conn,
                &cfg,
                cfg.politica_versao.saturating_add(1),
                MotivoPolitica::Emergencia,
                plano.porta_nova,
                if plano.porta_nova != cfg.porta_emergencia {
                    Some(cfg.porta_emergencia)
                } else {
                    None
                },
                plano.origens.para_lista_strings(),
                Some(prazo),
                None,
            )
            .await?;

            let politica = inserir_politica_versao_conn(
                &mut *conn,
                doc,
                MotivoPolitica::Emergencia,
                &entrada.ator.pessoa,
                entrada.aplicada_em,
            )
            .await?;

            let alt_dom = abrir_alteracao_duas_fases(
                false,
                entrada.alteracao_id,
                TipoAlteracaoRede::Emergencia,
                cfg.politica_versao,
                politica.versao,
                entrada.token_confirmacao,
                true,
                entrada.aplicada_em,
                prazo,
                if plano.manter_porta_anterior_transitoria {
                    Some(cfg.porta_emergencia)
                } else {
                    None
                },
            )?;

            let v_ant_i64 = u64_para_i64_estrito(alt_dom.versao_anterior, "versao_anterior")?;
            let v_nov_i64 = u64_para_i64_estrito(alt_dom.versao_nova, "versao_nova")?;

            sqlx::query(
                "INSERT INTO rede_alteracoes \
                    (id, tipo, versao_anterior, versao_nova, estado, token_confirmacao_hash, \
                     exige_prova_ssh, prova_ok, prova_origem, aplicacao_ok, ajudante_operacao_id, \
                     solicitante_pessoa, desafio_n3_id, desafio_n3_hash, aplicada_em, confirma_ate, \
                     concluida_em, erro_sanitizado) \
                 VALUES (?1, 'emergencia', ?2, ?3, 'aguardando_confirmacao', ?4, 1, 0, NULL, 0, NULL, ?5, ?6, ?7, ?8, ?9, NULL, '')",
            )
            .bind(&alt_dom.id)
            .bind(v_ant_i64)
            .bind(v_nov_i64)
            .bind(&alt_dom.token_confirmacao_hash)
            .bind(&entrada.ator.pessoa)
            .bind(entrada.desafio_n3_id)
            .bind(entrada.desafio_n3_hash)
            .bind(alt_dom.aplicada_em)
            .bind(alt_dom.confirma_ate)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("emergencia.insert_alteracao", e))?;

            let alteracao = carregar_alteracao_conn(&mut *conn, &alt_dom.id)
                .await?
                .ok_or_else(|| {
                    ErroC11::nova(
                        500,
                        "rede.erro_interno",
                        "Alteração de emergência não encontrada após inserção.",
                        false,
                        Some("C11-18"),
                    )
                })?;

            let _ = enfileirar_auditoria_outbox_conn(
                &mut *conn,
                &entrada.ator.pessoa,
                "rede.emergencia",
                "abrir_emergencia",
                &alteracao.id,
                &format!(
                    "porta_nova={} isencao_antes_bloqueios={} origens_qtd={}",
                    plano.porta_nova,
                    plano.isencao_emergencia_antes_bloqueios,
                    plano.origens.para_lista_strings().len()
                ),
                entrada.aplicada_em,
            )
            .await?;

            if desativar_restricao {
                let _ = enfileirar_auditoria_outbox_conn(
                    &mut *conn,
                    &entrada.ator.pessoa,
                    "rede.emergencia",
                    "desativar_restricao_emergencia",
                    &alteracao.id,
                    &format!("porta={} origens=[\"qualquer\"]", plano.porta_nova),
                    entrada.aplicada_em,
                )
                .await?;
            }

            Ok((
                plano,
                AlteracaoAbertaPersistida {
                    politica,
                    alteracao,
                },
            ))
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;

        Ok(AlteracaoEmergenciaAberta { plano, aberta })
    }

    /// Abre fluxo auditável de desativação da restrição de origens de emergência (restaurando
    /// `["qualquer"]` na porta de emergência atual em duas fases com prova SSH, `C11-18`/`C11-19.1`).
    #[allow(clippy::too_many_arguments)]
    pub async fn desativar_restricao_emergencia(
        &self,
        alteracao_id: &str,
        portas_emergencia_descobertas: &[u16],
        token_confirmacao: &TokenConfirmacao,
        prazo_reversao_s: Option<u16>,
        ator: &AtorRede,
        prova_n3: Option<&ProvaNivel3Rede>,
        desafio_n3_id: Option<&str>,
        desafio_n3_hash: &str,
        aplicada_em: i64,
    ) -> Result<AlteracaoEmergenciaAberta, ErroC11> {
        let origens_qualquer = vec!["qualquer".to_owned()];
        self.abrir_alteracao_emergencia_interna(
            EntradaAlteracaoEmergencia {
                alteracao_id,
                porta_nova: 22,
                origens_brutas: &origens_qualquer,
                portas_emergencia_descobertas,
                token_confirmacao,
                prazo_reversao_s,
                ator,
                prova_n3,
                desafio_n3_id,
                desafio_n3_hash,
                aplicada_em,
            },
            true,
        )
        .await
    }

    /// Abre ou fecha porta (`rede_portas`) vinculada a alteração em 2 fases (`C11-16`, `C11-17`, `C11-33`).
    pub async fn abrir_ou_fechar_porta_em_duas_fases(
        &self,
        entrada: EntradaNovaRegraPorta<'_>,
    ) -> Result<RegraPortaAbertaPersistida, ErroC11> {
        validar_hash_sha256_hex(entrada.desafio_n3_hash)?;
        if entrada.porta_id.len() < 8 || entrada.porta_id.len() > 64 {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "ID de regra de porta deve ter entre 8 e 64 caracteres.",
            )
            .com_regra("C11-40"));
        }

        let resultado = tx_imediata!(&self.pool_nucleo, |conn| {
            autorizar_mutacao_admin_conn(
                &mut *conn,
                entrada.ator,
                OperacaoHttpRede::MutarAdminComNivel3,
                entrada.prova_n3,
                Some(entrada.desafio_n3_hash),
                entrada.aplicada_em,
            )
            .await?;

            let ja_aberta: Option<String> = sqlx::query_scalar(
                "SELECT id FROM rede_alteracoes WHERE estado = 'aguardando_confirmacao' LIMIT 1",
            )
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("porta.checar_aberta", e))?;
            if ja_aberta.is_some() {
                return Err(ErroC11::conflito(
                    ERRO_ALTERACAO_EM_ANDAMENTO,
                    "Já existe uma alteração de rede aguardando confirmação.",
                )
                .com_regra("C11-19.1"));
            }

            let cfg = carregar_config_conn(&mut *conn).await?;
            let validada = validar_regra_porta(
                entrada.entrada,
                cfg.gestao_firewall,
                cfg.porta_emergencia,
                entrada.escuta_so_no_laco,
            )?;

            let origens_lista = validada.origens.para_lista_strings();
            let origens_json = serde_json::to_string(&origens_lista).map_err(|e| {
                ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    format!("Falha ao serializar origens da porta: {e}"),
                )
                .com_regra("C11-40")
            })?;
            let origem_qualquer = i64::from(validada.origens.eh_qualquer());

            let prazo = entrada.prazo_reversao_s.unwrap_or(cfg.prazo_reversao_s);
            let mut doc = montar_documento_politica_atual_conn(
                &mut *conn,
                &cfg,
                cfg.politica_versao.saturating_add(1),
                MotivoPolitica::Portas,
                cfg.porta_emergencia,
                None,
                cfg.emergencia_origens.clone(),
                Some(prazo),
                None,
            )
            .await?;
            doc.portas.push(RegraPortaDocumento {
                id: entrada.porta_id.to_owned(),
                acao: validada.acao,
                gancho: validada.gancho,
                proto: validada.proto,
                porta_inicio: validada.porta_inicio,
                porta_fim: validada.porta_fim,
                origens: origens_lista,
                comentario: validada.comentario.clone(),
            });

            let politica = inserir_politica_versao_conn(
                &mut *conn,
                doc,
                MotivoPolitica::Portas,
                &entrada.ator.pessoa,
                entrada.aplicada_em,
            )
            .await?;

            let alt_dom = abrir_alteracao_duas_fases(
                false,
                entrada.alteracao_id,
                TipoAlteracaoRede::Portas,
                cfg.politica_versao,
                politica.versao,
                entrada.token_confirmacao,
                false,
                entrada.aplicada_em,
                prazo,
                None,
            )?;

            let v_ant_i64 = u64_para_i64_estrito(alt_dom.versao_anterior, "versao_anterior")?;
            let v_nov_i64 = u64_para_i64_estrito(alt_dom.versao_nova, "versao_nova")?;

            sqlx::query(
                "INSERT INTO rede_alteracoes \
                    (id, tipo, versao_anterior, versao_nova, estado, token_confirmacao_hash, \
                     exige_prova_ssh, prova_ok, prova_origem, aplicacao_ok, ajudante_operacao_id, \
                     solicitante_pessoa, desafio_n3_id, desafio_n3_hash, aplicada_em, confirma_ate, \
                     concluida_em, erro_sanitizado) \
                 VALUES (?1, 'portas', ?2, ?3, 'aguardando_confirmacao', ?4, 0, 0, NULL, 0, NULL, ?5, ?6, ?7, ?8, ?9, NULL, '')",
            )
            .bind(&alt_dom.id)
            .bind(v_ant_i64)
            .bind(v_nov_i64)
            .bind(&alt_dom.token_confirmacao_hash)
            .bind(&entrada.ator.pessoa)
            .bind(entrada.desafio_n3_id)
            .bind(entrada.desafio_n3_hash)
            .bind(alt_dom.aplicada_em)
            .bind(alt_dom.confirma_ate)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("porta.insert_alteracao", e))?;

            sqlx::query(
                "INSERT INTO rede_portas \
                    (id, acao, gancho, proto, porta_inicio, porta_fim, origens_json, origem_qualquer, \
                     motor, comentario, estado, alteracao_id, criado_por, desafio_n3_hash, criado_em, removida_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'pendente', ?11, ?12, ?13, ?14, NULL)",
            )
            .bind(entrada.porta_id)
            .bind(acao_porta_str(validada.acao))
            .bind(gancho_porta_str(validada.gancho))
            .bind(proto_porta_str(validada.proto))
            .bind(i64::from(validada.porta_inicio))
            .bind(i64::from(validada.porta_fim))
            .bind(&origens_json)
            .bind(origem_qualquer)
            .bind(motor_porta_str(validada.motor))
            .bind(&validada.comentario)
            .bind(&alt_dom.id)
            .bind(&entrada.ator.pessoa)
            .bind(entrada.desafio_n3_hash)
            .bind(entrada.aplicada_em)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("porta.insert_regra", e))?;

            let regra = sqlx::query_as::<_, LinhaRegraPorta>(
                "SELECT id, acao, gancho, proto, porta_inicio, porta_fim, origens_json, origem_qualquer, \
                        motor, comentario, estado, alteracao_id, criado_por, desafio_n3_hash, criado_em, \
                        removida_em \
                 FROM rede_portas WHERE id = ?1",
            )
            .bind(entrada.porta_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("porta.carregar_regra", e))?;

            let alteracao = carregar_alteracao_conn(&mut *conn, &alt_dom.id)
                .await?
                .ok_or_else(|| {
                    ErroC11::nova(
                        500,
                        "rede.erro_interno",
                        "Alteração de porta não encontrada após inserção.",
                        false,
                        Some("C11-16"),
                    )
                })?;

            let _ = enfileirar_auditoria_outbox_conn(
                &mut *conn,
                &entrada.ator.pessoa,
                "rede.portas",
                "criar_regra_porta",
                &regra.id,
                &format!(
                    "acao={} proto={} {}-{} alteracao={}",
                    acao_porta_str(regra.acao),
                    proto_porta_str(regra.proto),
                    regra.porta_inicio,
                    regra.porta_fim,
                    alteracao.id
                ),
                entrada.aplicada_em,
            )
            .await?;

            Ok(RegraPortaAbertaPersistida {
                validada,
                regra,
                aberta: AlteracaoAbertaPersistida {
                    politica,
                    alteracao,
                },
            })
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;

        Ok(resultado)
    }

    /// Remove regra de porta ativa em 1 fase com Nível 3 vinculado explicitamente a
    /// `hash_acao_esperado` (`C11-05.3`, `C11-17.4`, `C11-38`), emitindo nova versão de política em
    /// `rede_politica_versoes` e atualizando `politica_versao`/`etag` (`C11-15.3`). Recusa porta
    /// `pendente`, qualquer alteração aberta (`409 rede.alteracao_em_andamento`) ou remoção que
    /// afete porta de emergência/nó pareado (`409 rede.exige_duas_fases`).
    pub async fn remover_regra_porta(
        &self,
        porta_id: &str,
        ator: &AtorRede,
        prova_n3: Option<&ProvaNivel3Rede>,
        hash_acao_esperado: &str,
        portas_nos_pareados: &[u16],
        agora_s: i64,
    ) -> Result<LinhaRegraPorta, ErroC11> {
        validar_hash_sha256_hex(hash_acao_esperado)?;
        let removida = tx_imediata!(&self.pool_nucleo, |conn| {
            autorizar_mutacao_admin_conn(
                &mut *conn,
                ator,
                OperacaoHttpRede::MutarAdminComNivel3,
                prova_n3,
                Some(hash_acao_esperado),
                agora_s,
            )
            .await?;

            let cfg = carregar_config_conn(&mut *conn).await?;
            let regra = sqlx::query_as::<_, LinhaRegraPorta>(
                "SELECT id, acao, gancho, proto, porta_inicio, porta_fim, origens_json, origem_qualquer, \
                        motor, comentario, estado, alteracao_id, criado_por, desafio_n3_hash, criado_em, \
                        removida_em \
                 FROM rede_portas WHERE id = ?1",
            )
            .bind(porta_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("remover_regra_porta.buscar", e))?
            .ok_or_else(|| {
                ErroC11::nao_encontrado(ERRO_CONFLITO, "Regra de porta não encontrada.")
                    .com_regra("C11-17.4")
            })?;

            if regra.estado == EstadoRegraPorta::Removida {
                return Err(
                    ErroC11::conflito(ERRO_CONFLITO, "Regra de porta já está removida.")
                        .com_regra("C11-40"),
                );
            }
            if regra.estado == EstadoRegraPorta::Pendente {
                return Err(ErroC11::conflito(
                    ERRO_CONFLITO,
                    "Regra de porta pendente não pode ser removida diretamente; cancele a alteração em andamento.",
                )
                .com_regra("C11-17.4"));
            }

            let ja_aberta: Option<String> = sqlx::query_scalar(
                "SELECT id FROM rede_alteracoes WHERE estado = 'aguardando_confirmacao' LIMIT 1",
            )
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("remover_regra_porta.checar_aberta", e))?;
            if ja_aberta.is_some() {
                return Err(ErroC11::conflito(
                    ERRO_ALTERACAO_EM_ANDAMENTO,
                    "Não é possível remover regra de porta enquanto há alteração em andamento.",
                )
                .com_regra("C11-19.1"));
            }

            if remocao_regra_porta_exige_duas_fases(
                regra.proto,
                regra.porta_inicio,
                regra.porta_fim,
                cfg.porta_emergencia,
                portas_nos_pareados,
            ) {
                return Err(ErroC11::conflito(
                    ERRO_EXIGE_DUAS_FASES,
                    "Remoção de regra que afeta porta de emergência ou nó pareado exige duas fases.",
                )
                .com_regra("C11-17.4"));
            }

            let res = sqlx::query(
                "UPDATE rede_portas SET estado = 'removida', removida_em = ?1 \
                  WHERE id = ?2 AND estado = 'ativa'",
            )
            .bind(agora_s)
            .bind(porta_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("remover_regra_porta.update", e))?;
            if res.rows_affected() != 1 {
                return Err(ErroC11::conflito(
                    ERRO_CONFLITO,
                    "Regra de porta não pôde ser removida concorrentemente.",
                )
                .com_regra("C11-17.4"));
            }

            let doc = montar_documento_politica_atual_conn(
                &mut *conn,
                &cfg,
                cfg.politica_versao.saturating_add(1),
                MotivoPolitica::Portas,
                cfg.porta_emergencia,
                None,
                cfg.emergencia_origens.clone(),
                None,
                None,
            )
            .await?;
            let pol = inserir_politica_versao_conn(
                &mut *conn,
                doc,
                MotivoPolitica::Portas,
                &ator.pessoa,
                agora_s,
            )
            .await?;
            let _ = atualizar_politica_versao_e_etag_conn(
                &mut *conn,
                &cfg,
                pol.versao,
                agora_s,
                "remover_regra_porta.config",
            )
            .await?;

            let removida = sqlx::query_as::<_, LinhaRegraPorta>(
                "SELECT id, acao, gancho, proto, porta_inicio, porta_fim, origens_json, origem_qualquer, \
                        motor, comentario, estado, alteracao_id, criado_por, desafio_n3_hash, criado_em, \
                        removida_em \
                 FROM rede_portas WHERE id = ?1",
            )
            .bind(porta_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("remover_regra_porta.recarregar", e))?;

            let _ = enfileirar_auditoria_outbox_conn(
                &mut *conn,
                &ator.pessoa,
                "rede.portas",
                "remover_regra_porta",
                &removida.id,
                &format!(
                    "proto={} {}-{} politica_versao={}",
                    proto_porta_str(removida.proto),
                    removida.porta_inicio,
                    removida.porta_fim,
                    pol.versao
                ),
                agora_s,
            )
            .await?;

            Ok(removida)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;

        Ok(removida)
    }

    pub async fn listar_portas(
        &self,
        incluir_removidas: bool,
    ) -> Result<Vec<LinhaRegraPorta>, ErroC11> {
        let sql = if incluir_removidas {
            "SELECT id, acao, gancho, proto, porta_inicio, porta_fim, origens_json, origem_qualquer, \
                    motor, comentario, estado, alteracao_id, criado_por, desafio_n3_hash, criado_em, \
                    removida_em \
             FROM rede_portas ORDER BY criado_em DESC, id ASC LIMIT 500"
        } else {
            "SELECT id, acao, gancho, proto, porta_inicio, porta_fim, origens_json, origem_qualquer, \
                    motor, comentario, estado, alteracao_id, criado_por, desafio_n3_hash, criado_em, \
                    removida_em \
             FROM rede_portas WHERE estado != 'removida' ORDER BY proto ASC, porta_inicio ASC LIMIT 500"
        };
        sqlx::query_as::<_, LinhaRegraPorta>(sql)
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_portas", e))
    }

    pub async fn listar_portas_restritas(&self) -> Result<Vec<LinhaPortaRestrita>, ErroC11> {
        sqlx::query_as::<_, LinhaPortaRestrita>(
            "SELECT porta_inicio, porta_fim, nivel, rotulo \
             FROM rede_portas_restritas ORDER BY porta_inicio ASC, porta_fim ASC",
        )
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite("listar_portas_restritas", e))
    }

    // ── Bloco C: Bloqueios, Proteções e Escudos L4/L7 (`C11-21..C11-26`) ───────────────────

    pub async fn listar_faixas_reservadas(&self) -> Result<Vec<LinhaFaixaReservada>, ErroC11> {
        sqlx::query_as::<_, LinhaFaixaReservada>(
            "SELECT familia, inicio_hex, fim_hex, escopo, rotulo \
             FROM rede_faixas_reservadas ORDER BY familia ASC, inicio_hex ASC",
        )
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite("listar_faixas_reservadas", e))
    }

    /// Leitura O(1) do contador de bloqueios ativos mantido por gatilhos (`C11-40`, sem `COUNT`).
    pub async fn obter_contador_bloqueios_ativos(&self) -> Result<u64, ErroC11> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("contador_bloqueios.acquire", e))?;
        carregar_contador_ativos_conn(&mut conn).await
    }

    /// Insere proteção em `rede_protegidos` e encerra atomicamente, na mesma transação, todos os
    /// bloqueios ativos sobrepostos (`trg_rede_protegidos_encerra_bloqueios` + contador, `C11-21.3`).
    pub async fn inserir_protegido(
        &self,
        id: &str,
        cidr_str: &str,
        motivo: &str,
        ator: &AtorRede,
        agora_s: i64,
    ) -> Result<ProtegidoInseridoPersistido, ErroC11> {
        if id.len() < 8 || id.len() > 64 {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "ID de proteção deve ter entre 8 e 64 caracteres.",
            )
            .com_regra("C11-40"));
        }

        let res = tx_imediata!(&self.pool_nucleo, |conn| {
            autorizar_mutacao_admin_conn(
                &mut *conn,
                ator,
                OperacaoHttpRede::MutarAdminSemNivel3,
                None,
                None,
                agora_s,
            )
            .await?;

            let total_prot: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rede_protegidos")
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("protegido.contar", e))?;
            let cidr_prev = CidrCanonico::parse(cidr_str)?;
            let ativos_sobrepostos = sqlx::query_as::<_, LinhaBloqueioRede>(
                "SELECT id, cidr, familia, prefixo, inicio_hex, fim_hex, camada, origem, motivo, \
                        criado_por, desafio_n3_hash, criado_em, expira_em, removido_em, removido_por, \
                        alteracao_id \
                 FROM rede_bloqueios \
                 WHERE removido_em IS NULL \
                   AND familia = ?1 \
                   AND inicio_hex <= ?2 \
                   AND fim_hex >= ?3",
            )
            .bind(i64::from(cidr_prev.familia().como_u8()))
            .bind(cidr_prev.fim_hex())
            .bind(cidr_prev.inicio_hex())
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("protegido.sobrepostos", e))?;

            let mut refs = Vec::with_capacity(ativos_sobrepostos.len());
            for b in &ativos_sobrepostos {
                if let Ok(c) = CidrCanonico::parse(&b.cidr) {
                    refs.push(BloqueioAtivoRef {
                        id: b.id.clone(),
                        cidr: c,
                    });
                }
            }

            let validado = validar_nova_protecao(
                cidr_str,
                motivo,
                usize::try_from(total_prot).unwrap_or(usize::MAX),
                &refs,
            )?;

            sqlx::query(
                "INSERT INTO rede_protegidos \
                    (id, cidr, familia, prefixo, inicio_hex, fim_hex, motivo, criado_por, criado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )
            .bind(id)
            .bind(validado.cidr.texto_canonico())
            .bind(i64::from(validado.cidr.familia().como_u8()))
            .bind(i64::from(validado.cidr.prefixo()))
            .bind(validado.cidr.inicio_hex())
            .bind(validado.cidr.fim_hex())
            .bind(&validado.motivo)
            .bind(&ator.pessoa)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("protegido.insert", e))?;

            let protegido = sqlx::query_as::<_, LinhaProtegidoRede>(
                "SELECT id, cidr, familia, prefixo, inicio_hex, fim_hex, motivo, criado_por, criado_em \
                 FROM rede_protegidos WHERE id = ?1",
            )
            .bind(id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("protegido.recarregar", e))?;

            let restantes = carregar_contador_ativos_conn(&mut *conn).await?;

            let _ = enfileirar_auditoria_outbox_conn(
                &mut *conn,
                &ator.pessoa,
                "rede.protegidos",
                "inserir_protegido",
                &protegido.id,
                &format!(
                    "cidr={} bloqueios_encerrados={}",
                    protegido.cidr,
                    validado.bloqueios_a_encerrar.len()
                ),
                agora_s,
            )
            .await?;

            Ok(ProtegidoInseridoPersistido {
                protegido,
                bloqueios_encerrados_ids: validado.bloqueios_a_encerrar,
                bloqueios_ativos_restantes: restantes,
            })
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;

        Ok(res)
    }

    pub async fn remover_protegido(
        &self,
        id: &str,
        ator: &AtorRede,
        agora_s: i64,
    ) -> Result<bool, ErroC11> {
        let apagou = tx_imediata!(&self.pool_nucleo, |conn| {
            autorizar_mutacao_admin_conn(
                &mut *conn,
                ator,
                OperacaoHttpRede::MutarAdminSemNivel3,
                None,
                None,
                agora_s,
            )
            .await?;

            let res = sqlx::query("DELETE FROM rede_protegidos WHERE id = ?1")
                .bind(id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("remover_protegido", e))?;
            let apagou = res.rows_affected() > 0;
            if apagou {
                let _ = enfileirar_auditoria_outbox_conn(
                    &mut *conn,
                    &ator.pessoa,
                    "rede.protegidos",
                    "remover_protegido",
                    id,
                    "protecao removida",
                    agora_s,
                )
                .await?;
            }
            Ok(apagou)
        })?;

        if apagou {
            let _ = self.drenar_auditoria_outbox(64).await;
        }
        Ok(apagou)
    }

    pub async fn listar_protegidos(&self) -> Result<Vec<LinhaProtegidoRede>, ErroC11> {
        sqlx::query_as::<_, LinhaProtegidoRede>(
            "SELECT id, cidr, familia, prefixo, inicio_hex, fim_hex, motivo, criado_por, criado_em \
             FROM rede_protegidos ORDER BY criado_em DESC, id ASC",
        )
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite("listar_protegidos", e))
    }

    /// Persiste novo bloqueio (manual, amplo ou automático) validado por `validar_novo_bloqueio`
    /// e protegido pelos gatilhos do banco (`C11-21`, `C11-40`).
    pub async fn inserir_bloqueio(
        &self,
        entrada: EntradaPersistirBloqueio<'_>,
    ) -> Result<LinhaBloqueioRede, ErroC11> {
        if entrada.id.len() < 8 || entrada.id.len() > 64 {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "ID de bloqueio deve ter entre 8 e 64 caracteres.",
            )
            .com_regra("C11-40"));
        }
        if let Some(h) = entrada.desafio_n3_hash {
            validar_hash_sha256_hex(h)?;
        }

        let ator_log = entrada.ator.map_or("vigia_rede", |a| a.pessoa.as_str());
        let linha = tx_imediata!(&self.pool_nucleo, |conn| {
            let (linha, _) = Self::inserir_bloqueio_conn(&mut *conn, &entrada, false).await?;
            let _ = enfileirar_auditoria_outbox_conn(
                &mut *conn,
                ator_log,
                "rede.bloqueios",
                "inserir_bloqueio",
                &linha.id,
                &format!(
                    "cidr={} camada={} origem={} expira_em={}",
                    linha.cidr,
                    camada_bloqueio_str(linha.camada),
                    origem_bloqueio_str(linha.origem),
                    linha
                        .expira_em
                        .map_or_else(|| "permanente".to_owned(), |v| v.to_string())
                ),
                entrada.agora_s,
            )
            .await?;
            Ok(linha)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;

        Ok(linha)
    }

    async fn inserir_bloqueio_conn(
        conn: &mut sqlx::sqlite::SqliteConnection,
        entrada: &EntradaPersistirBloqueio<'_>,
        idempotente_se_duplicado: bool,
    ) -> Result<(LinhaBloqueioRede, bool), ErroC11> {
        let (criado_por_efetivo, tem_nivel3, n3_hash_efetivo) =
            if entrada.entrada.origem == OrigemBloqueio::Manual {
                let Some(ator) = entrada.ator else {
                    return Err(ErroC11::nao_autenticado(
                        ERRO_NAO_AUTENTICADO,
                        "Bloqueio manual exige ator administrador autenticado.",
                    )
                    .com_regra("C11-05.1"));
                };
                autorizar_mutacao_admin_conn(
                    &mut *conn,
                    ator,
                    OperacaoHttpRede::MutarAdminSemNivel3,
                    None,
                    None,
                    entrada.agora_s,
                )
                .await?;
                if let Some(prova) = entrada.prova_n3 {
                    autorizar_mutacao_admin_conn(
                        &mut *conn,
                        ator,
                        OperacaoHttpRede::MutarAdminComNivel3,
                        Some(prova),
                        entrada.desafio_n3_hash,
                        entrada.agora_s,
                    )
                    .await?;
                    (
                        Some(ator.pessoa.as_str()),
                        true,
                        Some(prova.hash_acao.as_str()),
                    )
                } else {
                    (Some(ator.pessoa.as_str()), false, None)
                }
            } else {
                (None, false, None)
            };

        let cidr_prev = CidrCanonico::parse(&entrada.entrada.cidr)?;
        let fam_i64 = i64::from(cidr_prev.familia().como_u8());
        let ini_hex = cidr_prev.inicio_hex();
        let fim_hex = cidr_prev.fim_hex();

        // Expira atomicamente eventual bloqueio vencido na mesma chave (fail-closed sob recuo de
        // relógio via `criado_em <= agora_s`), evitando que um bloqueio vencido ainda não varrido
        // impeça re-bloqueio no escudo L7/L4 ou em `bloqueio_delta` (`C11-21`, `C11-26`).
        sqlx::query(
            "UPDATE rede_bloqueios \
                SET removido_em = expira_em \
              WHERE removido_em IS NULL \
                AND familia = ?1 AND inicio_hex = ?2 AND fim_hex = ?3 AND camada = ?4 \
                AND expira_em IS NOT NULL \
                AND criado_em <= ?5 \
                AND expira_em <= ?5",
        )
        .bind(fam_i64)
        .bind(&ini_hex)
        .bind(&fim_hex)
        .bind(camada_bloqueio_str(entrada.entrada.camada))
        .bind(entrada.agora_s)
        .execute(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("bloqueio.expirar_vencido_chave", e))?;

        let existente = sqlx::query_as::<_, LinhaBloqueioRede>(
            "SELECT id, cidr, familia, prefixo, inicio_hex, fim_hex, camada, origem, motivo, \
                    criado_por, desafio_n3_hash, criado_em, expira_em, removido_em, removido_por, \
                    alteracao_id \
             FROM rede_bloqueios \
             WHERE removido_em IS NULL \
               AND familia = ?1 AND inicio_hex = ?2 AND fim_hex = ?3 AND camada = ?4 \
             LIMIT 1",
        )
        .bind(fam_i64)
        .bind(&ini_hex)
        .bind(&fim_hex)
        .bind(camada_bloqueio_str(entrada.entrada.camada))
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("bloqueio.checar_duplicado", e))?;

        let prot_rows = sqlx::query_as::<_, LinhaProtegidoRede>(
            "SELECT id, cidr, familia, prefixo, inicio_hex, fim_hex, motivo, criado_por, criado_em \
             FROM rede_protegidos \
             WHERE familia = ?1 AND inicio_hex <= ?2 AND fim_hex >= ?3",
        )
        .bind(fam_i64)
        .bind(&fim_hex)
        .bind(&ini_hex)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("bloqueio.protegidos", e))?;
        let mut protegidos_fixos = Vec::with_capacity(prot_rows.len());
        for p in &prot_rows {
            if let Ok(c) = CidrCanonico::parse(&p.cidr) {
                protegidos_fixos.push(c);
            }
        }

        let alt_amplo_row = sqlx::query(
            "SELECT id, exige_prova_ssh FROM rede_alteracoes \
              WHERE tipo = 'bloqueio_amplo' AND estado = 'aguardando_confirmacao' LIMIT 1",
        )
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("bloqueio.alt_amplo", e))?;
        let (alt_amplo_aberta, alt_exige_prova_ssh) = match alt_amplo_row {
            Some(r) => {
                let id: String = sqlx::Row::try_get(&r, "id")
                    .map_err(|e| mapear_erro_sqlite("bloqueio.alt_amplo.id", e))?;
                let ex: i64 = sqlx::Row::try_get(&r, "exige_prova_ssh")
                    .map_err(|e| mapear_erro_sqlite("bloqueio.alt_amplo.exige_prova_ssh", e))?;
                (Some(id), ex != 0)
            }
            None => (None, false),
        };

        let total_ativos = carregar_contador_ativos_conn(&mut *conn).await?;
        let total_efetivo = if idempotente_se_duplicado && existente.is_some() {
            total_ativos.saturating_sub(1)
        } else {
            total_ativos
        };

        let ctx = ContextoValidacaoBloqueio {
            tem_nivel3,
            total_ativos_atual: usize::try_from(total_efetivo).unwrap_or(BLOQUEIOS_MAXIMO_ATIVOS),
            duplicado_ativo: !idempotente_se_duplicado && existente.is_some(),
            protegidos_fixos,
            protegidos_ajudante: entrada.protegidos_ajudante.to_vec(),
            protecoes_dinamicas: entrada.protecoes_dinamicas.to_vec(),
            ips_locais_maquina: entrada.ips_locais_maquina.to_vec(),
            alteracao_bloqueio_amplo_aberta_id: alt_amplo_aberta,
            exigir_alteracao_amplo_aberta: true,
        };

        let validado = validar_novo_bloqueio(entrada.entrada, &ctx, entrada.agora_s)?;

        // Impede bypass da prova WAN SSH em `bloqueio_amplo` L4/Ambas (`C11-19.1`).
        if validado.exige_prova_ssh && !alt_exige_prova_ssh {
            return Err(ErroC11::conflito(
                ERRO_CONFLITO,
                "Bloqueio amplo em camada l4/ambas exige alteração bloqueio_amplo aberta com exige_prova_ssh = 1.",
            )
            .com_regra("C11-19.1"));
        }

        let mut id_gravar = entrada.id.to_owned();
        if idempotente_se_duplicado && let Some(ja) = existente {
            // Para bloqueio `manual`, só trata como idempotente (`ja_existentes`) quando a linha
            // ativa existente já é `manual` e cobre integralmente o prazo pedido (permanente ou
            // `existente.expira_em >= pedido.expira_em`). Caso contrário (ex.: `auto_l4`/`auto_l7`
            // temporário ou manual de prazo menor), estende in-place quando `ja.id == entrada.id`
            // e as restrições imutáveis da linha permitem, ou encerra atomicamente a linha anterior
            // e grava o novo bloqueio manual na mesma `tx_imediata!` (`C11-22`, `C11-26`).
            let ja_cobre_pedido = if entrada.entrada.origem == OrigemBloqueio::Manual {
                ja.origem == OrigemBloqueio::Manual
                    && (ja.expira_em.is_none()
                        || validado
                            .expira_em
                            .is_some_and(|ped| ja.expira_em.is_some_and(|ex| ex >= ped)))
            } else {
                true
            };

            if ja_cobre_pedido {
                return Ok((ja, false));
            }

            let pode_atualizar_no_lugar = ja.id == entrada.id
                && ja.origem == OrigemBloqueio::Manual
                && match validado.expira_em {
                    Some(novo_exp) => {
                        novo_exp > ja.criado_em
                            && novo_exp <= ja.criado_em.saturating_add(31_536_000)
                            && (ja.desafio_n3_hash.is_some()
                                || novo_exp <= ja.criado_em.saturating_add(604_800))
                    }
                    None => ja.desafio_n3_hash.is_some(),
                };

            if pode_atualizar_no_lugar {
                let upd = sqlx::query(
                    "UPDATE rede_bloqueios \
                        SET expira_em = ?1 \
                      WHERE id = ?2 AND removido_em IS NULL",
                )
                .bind(validado.expira_em)
                .bind(&ja.id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("bloqueio.estender_prazo_manual", e))?;
                if upd.rows_affected() != 1 {
                    return Err(ErroC11::conflito(
                        ERRO_CONFLITO,
                        "Bloqueio manual encerrado concorrentemente durante extensão de prazo.",
                    )
                    .com_regra("C11-22"));
                }
                let linha = sqlx::query_as::<_, LinhaBloqueioRede>(
                    "SELECT id, cidr, familia, prefixo, inicio_hex, fim_hex, camada, origem, motivo, \
                            criado_por, desafio_n3_hash, criado_em, expira_em, removido_em, removido_por, \
                            alteracao_id \
                     FROM rede_bloqueios WHERE id = ?1",
                )
                .bind(&ja.id)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("bloqueio.recarregar_estendido", e))?;
                return Ok((linha, true));
            }

            sqlx::query(
                "UPDATE rede_bloqueios \
                    SET removido_em = ?1, removido_por = ?2 \
                  WHERE id = ?3 AND removido_em IS NULL",
            )
            .bind(entrada.agora_s)
            .bind(criado_por_efetivo)
            .bind(&ja.id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("bloqueio.promover_para_manual", e))?;
        }

        // Em modo idempotente (`bloqueio_delta` / escudo automático), se `id_gravar` já estiver
        // ocupado por uma linha encerrada ou de outra camada, deriva um `id` determinístico
        // incluindo `camada` e `tentativa` até encontrar uma chave PK efetivamente livre (`<= 64 B`).
        if idempotente_se_duplicado {
            let mut tentativa: u32 = 0;
            loop {
                let id_ocupado: Option<i64> =
                    sqlx::query_scalar("SELECT 1 FROM rede_bloqueios WHERE id = ?1 LIMIT 1")
                        .bind(&id_gravar)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(|e| mapear_erro_sqlite("bloqueio.checar_id_ocupado", e))?;
                if id_ocupado.is_none() {
                    break;
                }
                if tentativa >= 64 {
                    return Err(ErroC11::conflito(
                        ERRO_CONFLITO,
                        "Não foi possível derivar identificador único livre para bloqueio idempotente.",
                    )
                    .com_regra("C11-40"));
                }
                let sufixo = &sha256_hex(
                    format!(
                        "{}|{}|{}|{:?}|{:?}|{}|{}",
                        entrada.id,
                        camada_bloqueio_str(validado.camada),
                        entrada.agora_s,
                        validado.expira_em,
                        n3_hash_efetivo,
                        validado.cidr.texto_canonico(),
                        tentativa
                    )
                    .as_bytes(),
                )[..12];
                let prefixo = truncar_utf8_bytes(entrada.id, 51);
                id_gravar = format!("{prefixo}-{sufixo}");
                tentativa = tentativa.saturating_add(1);
            }
        }

        // Bloqueios específicos (`!eh_amplo`) nunca vinculam `alteracao_id` (`C11-19.6`), garantindo
        // que a reversão de uma alteração em 2 fases jamais desfaça bloqueios específicos.
        let alteracao_id_gravar = if validado.eh_amplo {
            entrada.entrada.alteracao_id.as_deref()
        } else {
            None
        };

        sqlx::query(
            "INSERT INTO rede_bloqueios \
                (id, cidr, familia, prefixo, inicio_hex, fim_hex, camada, origem, motivo, \
                 criado_por, desafio_n3_hash, criado_em, expira_em, removido_em, removido_por, alteracao_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, NULL, NULL, ?14)",
        )
        .bind(&id_gravar)
        .bind(validado.cidr.texto_canonico())
        .bind(i64::from(validado.cidr.familia().como_u8()))
        .bind(i64::from(validado.cidr.prefixo()))
        .bind(validado.cidr.inicio_hex())
        .bind(validado.cidr.fim_hex())
        .bind(camada_bloqueio_str(validado.camada))
        .bind(origem_bloqueio_str(validado.origem))
        .bind(&validado.motivo)
        .bind(criado_por_efetivo)
        .bind(n3_hash_efetivo)
        .bind(entrada.agora_s)
        .bind(validado.expira_em)
        .bind(alteracao_id_gravar)
        .execute(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("bloqueio.insert", e))?;

        let linha = sqlx::query_as::<_, LinhaBloqueioRede>(
            "SELECT id, cidr, familia, prefixo, inicio_hex, fim_hex, camada, origem, motivo, \
                    criado_por, desafio_n3_hash, criado_em, expira_em, removido_em, removido_por, \
                    alteracao_id \
             FROM rede_bloqueios WHERE id = ?1",
        )
        .bind(&id_gravar)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlite("bloqueio.recarregar", e))?;

        Ok((linha, true))
    }

    /// Aplica lote de bloqueios específicos (adição + remoção) de forma atômica e **idempotente**
    /// (`C11-22`, `C11-26`): repetir o mesmo delta não gera erro nem duplica linhas/contadores;
    /// pedidos `manual` promovem bloqueios automáticos ou manuais de prazo menor; toda faixa
    /// manual efetivamente adicionada ou removida é auditada explicitamente em `servico_auditoria_outbox`.
    pub async fn aplicar_bloqueio_delta_idempotente(
        &self,
        entrada: EntradaBloqueioDeltaRepo<'_>,
    ) -> Result<ResultadoBloqueioDeltaRepo, ErroC11> {
        if let Some(h) = entrada.desafio_n3_hash {
            validar_hash_sha256_hex(h)?;
        }
        let exige_ator_humano = !entrada.remover_cidrs.is_empty()
            || entrada
                .adicionar
                .iter()
                .any(|item| item.origem == OrigemBloqueio::Manual)
            || entrada.ator.is_some();

        let res = tx_imediata!(&self.pool_nucleo, |conn| {
            let removido_por = if exige_ator_humano {
                let Some(ator) = entrada.ator else {
                    return Err(ErroC11::nao_autenticado(
                        ERRO_NAO_AUTENTICADO,
                        "Remoção ou adição manual em bloqueio_delta exige ator administrador autenticado.",
                    )
                    .com_regra("C11-05.1"));
                };
                autorizar_mutacao_admin_conn(
                    &mut *conn,
                    ator,
                    OperacaoHttpRede::MutarAdminSemNivel3,
                    None,
                    None,
                    entrada.agora_s,
                )
                .await?;
                if let Some(prova) = entrada.prova_n3 {
                    autorizar_mutacao_admin_conn(
                        &mut *conn,
                        ator,
                        OperacaoHttpRede::MutarAdminComNivel3,
                        Some(prova),
                        entrada.desafio_n3_hash,
                        entrada.agora_s,
                    )
                    .await?;
                }
                Some(ator.pessoa.as_str())
            } else {
                None
            };

            let mut adicionados: u64 = 0;
            let mut ja_existentes: u64 = 0;
            let mut removidos: u64 = 0;
            let mut faixas_removidas: Vec<(String, u64)> = Vec::new();
            let mut faixas_manuais_adicionadas: Vec<(String, String, CamadaBloqueio, Option<i64>)> =
                Vec::new();

            for rem_str in entrada.remover_cidrs {
                let cidr = CidrCanonico::parse(rem_str)?;
                if eh_bloqueio_amplo(&cidr) {
                    return Err(ErroC11::entrada_invalida(
                        ERRO_ORIGEM_INVALIDA,
                        "bloqueio_delta aceita apenas bloqueios específicos (/24..=/32 IPv4 ou /48..=/128 IPv6).",
                    )
                    .com_regra("C11-22.2"));
                }
                let q = match entrada.camada_remocao {
                    Some(camada) => sqlx::query(
                        "UPDATE rede_bloqueios \
                            SET removido_em = ?1, removido_por = ?2 \
                          WHERE removido_em IS NULL \
                            AND familia = ?3 AND inicio_hex = ?4 AND fim_hex = ?5 AND camada = ?6",
                    )
                    .bind(entrada.agora_s)
                    .bind(removido_por)
                    .bind(i64::from(cidr.familia().como_u8()))
                    .bind(cidr.inicio_hex())
                    .bind(cidr.fim_hex())
                    .bind(camada_bloqueio_str(camada))
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("bloqueio_delta.remover", e))?,
                    None => sqlx::query(
                        "UPDATE rede_bloqueios \
                            SET removido_em = ?1, removido_por = ?2 \
                          WHERE removido_em IS NULL \
                            AND familia = ?3 AND inicio_hex = ?4 AND fim_hex = ?5",
                    )
                    .bind(entrada.agora_s)
                    .bind(removido_por)
                    .bind(i64::from(cidr.familia().como_u8()))
                    .bind(cidr.inicio_hex())
                    .bind(cidr.fim_hex())
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("bloqueio_delta.remover_todas", e))?,
                };
                if q.rows_affected() > 0 {
                    removidos = removidos.saturating_add(q.rows_affected());
                    faixas_removidas.push((cidr.texto_canonico(), q.rows_affected()));
                }
            }

            for item in entrada.adicionar {
                if item.id.len() < 8 || item.id.len() > 64 {
                    return Err(ErroC11::entrada_invalida(
                        ERRO_ENTRADA_INVALIDA,
                        "ID de bloqueio em delta deve ter entre 8 e 64 caracteres.",
                    )
                    .com_regra("C11-40"));
                }
                let cidr_check = CidrCanonico::parse(&item.cidr)?;
                if eh_bloqueio_amplo(&cidr_check) {
                    return Err(ErroC11::entrada_invalida(
                        ERRO_ORIGEM_INVALIDA,
                        "bloqueio_delta não aceita bloqueio amplo; use fluxo de política em 2 fases.",
                    )
                    .com_regra("C11-22.2"));
                }
                let (ator_item, prova_item, n3_hash) = if item.origem == OrigemBloqueio::Manual {
                    (entrada.ator, entrada.prova_n3, entrada.desafio_n3_hash)
                } else {
                    (None, None, None)
                };
                let ent_item = EntradaNovoBloqueio {
                    cidr: item.cidr.clone(),
                    camada: item.camada,
                    origem: item.origem,
                    motivo: item.motivo.clone(),
                    expira_em: item.expira_em,
                    confirmar_derrubar: item.confirmar_derrubar,
                    alteracao_id: None,
                };
                let req = EntradaPersistirBloqueio {
                    id: &item.id,
                    entrada: &ent_item,
                    ator: ator_item,
                    prova_n3: prova_item,
                    desafio_n3_hash: n3_hash,
                    protegidos_ajudante: entrada.protegidos_ajudante,
                    protecoes_dinamicas: entrada.protecoes_dinamicas,
                    ips_locais_maquina: entrada.ips_locais_maquina,
                    agora_s: entrada.agora_s,
                };
                let (salvo, inserido_agora) =
                    Self::inserir_bloqueio_conn(&mut *conn, &req, true).await?;
                if inserido_agora {
                    adicionados = adicionados.saturating_add(1);
                    if salvo.origem == OrigemBloqueio::Manual {
                        faixas_manuais_adicionadas.push((
                            salvo.id,
                            salvo.cidr,
                            salvo.camada,
                            salvo.expira_em,
                        ));
                    }
                } else {
                    ja_existentes = ja_existentes.saturating_add(1);
                }
            }

            let total = carregar_contador_ativos_conn(&mut *conn).await?;

            // `C11-26`: todo bloqueio/remoção manual vai identificável ao `registro` (1 entrada por
            // faixa manual efetivamente adicionada ou removida + resumo do lote humano); lotes
            // estritamente automáticos (`!exige_ator_humano`) seguem o resumo diário por origem.
            if let Some(email_ator) = removido_por {
                let camada_rem_str = entrada.camada_remocao.map_or("todas", camada_bloqueio_str);
                for (cidr_rem, qtd_rem) in &faixas_removidas {
                    let _ = enfileirar_auditoria_outbox_conn(
                        &mut *conn,
                        email_ator,
                        "rede.bloqueios",
                        "bloqueio_delta_remover",
                        cidr_rem,
                        &format!("camada={camada_rem_str} removidos={qtd_rem}"),
                        entrada.agora_s,
                    )
                    .await?;
                }
                for (id_add, cidr_add, cam_add, exp_add) in &faixas_manuais_adicionadas {
                    let _ = enfileirar_auditoria_outbox_conn(
                        &mut *conn,
                        email_ator,
                        "rede.bloqueios",
                        "bloqueio_delta_adicionar",
                        cidr_add,
                        &format!(
                            "id={} camada={} origem=manual expira_em={}",
                            id_add,
                            camada_bloqueio_str(*cam_add),
                            exp_add.map_or_else(|| "permanente".to_owned(), |v| v.to_string())
                        ),
                        entrada.agora_s,
                    )
                    .await?;
                }
                let lista_add: Vec<&str> = faixas_manuais_adicionadas
                    .iter()
                    .map(|(_, c, _, _)| c.as_str())
                    .collect();
                let lista_rem: Vec<&str> =
                    faixas_removidas.iter().map(|(c, _)| c.as_str()).collect();
                let _ = enfileirar_auditoria_outbox_conn(
                    &mut *conn,
                    email_ator,
                    "rede.bloqueios",
                    "bloqueio_delta",
                    "lote",
                    &format!(
                        "add={} ja_exist={} rem={} ativos={} add_cidrs=[{}] rem_cidrs=[{}]",
                        adicionados,
                        ja_existentes,
                        removidos,
                        total,
                        lista_add.join(","),
                        lista_rem.join(",")
                    ),
                    entrada.agora_s,
                )
                .await?;
            }

            Ok(ResultadoBloqueioDeltaRepo {
                adicionados,
                ja_existentes,
                removidos,
                bloqueios_ativos_total: total,
            })
        })?;

        if exige_ator_humano {
            let _ = self.drenar_auditoria_outbox(64).await;
        }

        Ok(res)
    }

    /// Desbloqueia entrada por ID (`C11-21.2`, `C11-26`):
    /// - específico/automático: imediato (administrador + pessoa, aparelho != `Leitura`);
    /// - amplo (`< /24` IPv4 ou `< /48` IPv6): exige Nível 3 vinculado explicitamente a
    ///   `hash_acao_esperado` (`C11-05.3`), ausência de alteração aberta (`409
    ///   rede.alteracao_em_andamento`), conferência opcional de `etag_base`, e gera nova versão
    ///   de política sem ele em fase única atualizando `politica_versao` e `etag`.
    pub async fn desbloquear_por_id(
        &self,
        bloqueio_id: &str,
        ator: &AtorRede,
        prova_n3: Option<&ProvaNivel3Rede>,
        hash_acao_esperado: Option<&str>,
        etag_base: Option<&str>,
        agora_s: i64,
    ) -> Result<ResultadoDesbloqueio, ErroC11> {
        if let Some(h) = hash_acao_esperado {
            validar_hash_sha256_hex(h)?;
        }
        let res = tx_imediata!(&self.pool_nucleo, |conn| {
            autorizar_mutacao_admin_conn(
                &mut *conn,
                ator,
                OperacaoHttpRede::MutarAdminSemNivel3,
                None,
                None,
                agora_s,
            )
            .await?;

            let atual = sqlx::query_as::<_, LinhaBloqueioRede>(
                "SELECT id, cidr, familia, prefixo, inicio_hex, fim_hex, camada, origem, motivo, \
                        criado_por, desafio_n3_hash, criado_em, expira_em, removido_em, removido_por, \
                        alteracao_id \
                 FROM rede_bloqueios WHERE id = ?1",
            )
            .bind(bloqueio_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("desbloquear.buscar", e))?
            .ok_or_else(|| {
                ErroC11::nao_encontrado(ERRO_CONFLITO, "Bloqueio não encontrado.")
                    .com_regra("C11-26")
            })?;

            if atual.removido_em.is_some() {
                return Err(
                    ErroC11::conflito(ERRO_CONFLITO, "Bloqueio já está encerrado.")
                        .com_regra("C11-26"),
                );
            }

            let cidr = CidrCanonico::parse(&atual.cidr)?;
            let era_amplo = eh_bloqueio_amplo(&cidr);

            let cfg_para_amplo = if era_amplo {
                autorizar_mutacao_admin_conn(
                    &mut *conn,
                    ator,
                    OperacaoHttpRede::MutarAdminComNivel3,
                    prova_n3,
                    hash_acao_esperado,
                    agora_s,
                )
                .await?;

                let ja_aberta: Option<String> = sqlx::query_scalar(
                    "SELECT id FROM rede_alteracoes WHERE estado = 'aguardando_confirmacao' LIMIT 1",
                )
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("desbloquear_amplo.checar_aberta", e))?;
                if ja_aberta.is_some() {
                    return Err(ErroC11::conflito(
                        ERRO_ALTERACAO_EM_ANDAMENTO,
                        "Não é possível desbloquear bloqueio amplo enquanto há alteração em andamento.",
                    )
                    .com_regra("C11-19.1"));
                }

                let cfg = carregar_config_conn(&mut *conn).await?;
                if let Some(eb) = etag_base
                    && cfg.etag != eb
                {
                    return Err(ErroC11::conflito(
                        ERRO_CONFLITO,
                        "etag_base divergente do estado atual de rede_config.",
                    )
                    .com_regra("C11-38"));
                }
                Some(cfg)
            } else {
                None
            };

            let upd = sqlx::query(
                "UPDATE rede_bloqueios \
                    SET removido_em = ?1, removido_por = ?2 \
                  WHERE id = ?3 AND removido_em IS NULL",
            )
            .bind(agora_s)
            .bind(&ator.pessoa)
            .bind(bloqueio_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("desbloquear.update", e))?;
            if upd.rows_affected() != 1 {
                return Err(ErroC11::conflito(
                    ERRO_CONFLITO,
                    "Bloqueio já foi encerrado concorrentemente.",
                )
                .com_regra("C11-26"));
            }

            let nova_politica_versao = if let Some(cfg) = cfg_para_amplo {
                let doc = montar_documento_politica_atual_conn(
                    &mut *conn,
                    &cfg,
                    cfg.politica_versao.saturating_add(1),
                    MotivoPolitica::BloqueioAmplo,
                    cfg.porta_emergencia,
                    None,
                    cfg.emergencia_origens.clone(),
                    None,
                    Some(bloqueio_id),
                )
                .await?;
                let pol = inserir_politica_versao_conn(
                    &mut *conn,
                    doc,
                    MotivoPolitica::BloqueioAmplo,
                    &ator.pessoa,
                    agora_s,
                )
                .await?;
                let _ = atualizar_politica_versao_e_etag_conn(
                    &mut *conn,
                    &cfg,
                    pol.versao,
                    agora_s,
                    "desbloquear_amplo.config",
                )
                .await?;
                Some(pol.versao)
            } else {
                None
            };

            let bloqueio = sqlx::query_as::<_, LinhaBloqueioRede>(
                "SELECT id, cidr, familia, prefixo, inicio_hex, fim_hex, camada, origem, motivo, \
                        criado_por, desafio_n3_hash, criado_em, expira_em, removido_em, removido_por, \
                        alteracao_id \
                 FROM rede_bloqueios WHERE id = ?1",
            )
            .bind(bloqueio_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("desbloquear.recarregar", e))?;

            let total = carregar_contador_ativos_conn(&mut *conn).await?;

            let _ = enfileirar_auditoria_outbox_conn(
                &mut *conn,
                &ator.pessoa,
                "rede.bloqueios",
                "desbloquear",
                &bloqueio.id,
                &format!(
                    "cidr={} amplo={} politica={:?}",
                    bloqueio.cidr, era_amplo, nova_politica_versao
                ),
                agora_s,
            )
            .await?;

            Ok(ResultadoDesbloqueio {
                bloqueio,
                era_amplo,
                nova_politica_versao,
                bloqueios_ativos_total: total,
            })
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;

        Ok(res)
    }

    /// Encerra bloqueios vencidos de forma **fail-closed sob recuo de relógio** (`C11-26`):
    /// só expira entradas com `criado_em <= agora_s AND expira_em <= agora_s`, gravando
    /// `removido_em = expira_em` e descontando automaticamente `rede_contadores`.
    pub async fn expirar_bloqueios_vencidos(&self, agora_s: i64) -> Result<u64, ErroC11> {
        tx_imediata!(&self.pool_nucleo, |conn| {
            let res = sqlx::query(
                "UPDATE rede_bloqueios \
                    SET removido_em = expira_em \
                  WHERE removido_em IS NULL \
                    AND expira_em IS NOT NULL \
                    AND criado_em <= ?1 \
                    AND expira_em <= ?1",
            )
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("expirar_bloqueios_vencidos", e))?;
            Ok(res.rows_affected())
        })
    }

    /// Lista bloqueios ativos sob relógio fail-closed (entradas com `criado_em > agora_s` permanecem
    /// ativas em recuo de relógio), com limite obrigatório.
    pub async fn listar_bloqueios_ativos(
        &self,
        agora_s: i64,
        camada: Option<CamadaBloqueio>,
        limite: u32,
    ) -> Result<Vec<LinhaBloqueioRede>, ErroC11> {
        let lim = i64::from(limite.clamp(1, 10_000));
        match camada {
            Some(c) => sqlx::query_as::<_, LinhaBloqueioRede>(
                "SELECT id, cidr, familia, prefixo, inicio_hex, fim_hex, camada, origem, motivo, \
                        criado_por, desafio_n3_hash, criado_em, expira_em, removido_em, removido_por, \
                        alteracao_id \
                 FROM rede_bloqueios \
                 WHERE removido_em IS NULL \
                   AND camada = ?1 \
                   AND (expira_em IS NULL OR expira_em > ?2 OR criado_em > ?2) \
                 ORDER BY criado_em DESC, id ASC \
                 LIMIT ?3",
            )
            .bind(camada_bloqueio_str(c))
            .bind(agora_s)
            .bind(lim)
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_bloqueios_ativos.camada", e)),
            None => sqlx::query_as::<_, LinhaBloqueioRede>(
                "SELECT id, cidr, familia, prefixo, inicio_hex, fim_hex, camada, origem, motivo, \
                        criado_por, desafio_n3_hash, criado_em, expira_em, removido_em, removido_por, \
                        alteracao_id \
                 FROM rede_bloqueios \
                 WHERE removido_em IS NULL \
                   AND (expira_em IS NULL OR expira_em > ?1 OR criado_em > ?1) \
                 ORDER BY criado_em DESC, id ASC \
                 LIMIT ?2",
            )
            .bind(agora_s)
            .bind(lim)
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlite("listar_bloqueios_ativos", e)),
        }
    }

    /// Carrega bloqueios ativos de camada L7 (`l7`/`ambas`) diretamente para a trie binária
    /// comprimida [`IndiceBloqueiosL7`] (`C11-23`, `C11-42`).
    pub async fn carregar_indice_bloqueios_l7(
        &self,
        agora_s: i64,
    ) -> Result<IndiceBloqueiosL7, ErroC11> {
        let linhas = sqlx::query_as::<_, LinhaBloqueioRede>(
            "SELECT id, cidr, familia, prefixo, inicio_hex, fim_hex, camada, origem, motivo, \
                    criado_por, desafio_n3_hash, criado_em, expira_em, removido_em, removido_por, \
                    alteracao_id \
             FROM rede_bloqueios \
             WHERE removido_em IS NULL \
               AND camada IN ('l7', 'ambas') \
               AND (expira_em IS NULL OR expira_em > ?1 OR criado_em > ?1) \
             LIMIT 65536",
        )
        .bind(agora_s)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite("carregar_indice_bloqueios_l7", e))?;

        let mut idx = IndiceBloqueiosL7::novo();
        for b in &linhas {
            if let Ok(cidr) = CidrCanonico::parse(&b.cidr) {
                idx.inserir(&cidr);
            }
        }
        Ok(idx)
    }

    /// Persiste bloqueio automático gerado pelo escudo L4 ou L7 (`auto_l4`/`auto_l7`, TTL `<= 24 h`,
    /// idempotente para faixa+camada já ativa, respeitando protegidos e reservadas, `C11-24`, `C11-25`).
    ///
    /// Conforme `C11-26`, bloqueios automáticos **não** gravam 1 linha individual por IP no
    /// `registro` (evitando afogar ações manuais sob rajadas de 600+ origens); o consolidado vai ao
    /// `registro` em resumo diário por origem via [`Self::emitir_resumo_diario_escudo`].
    #[allow(clippy::too_many_arguments)]
    pub async fn registrar_bloqueio_automatico_escudo(
        &self,
        id: &str,
        cidr: &CidrCanonico,
        origem: OrigemBloqueio,
        motivo: &str,
        ttl_s: i64,
        protegidos_ajudante: &[CidrCanonico],
        protecoes_dinamicas: &[OrigemDinamicaProtegida],
        ips_locais_maquina: &[IpAddr],
        agora_s: i64,
    ) -> Result<LinhaBloqueioRede, ErroC11> {
        let camada = match origem {
            OrigemBloqueio::AutoL4 => CamadaBloqueio::L4,
            OrigemBloqueio::AutoL7 => CamadaBloqueio::L7,
            OrigemBloqueio::Manual => {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "registrar_bloqueio_automatico_escudo aceita somente auto_l4 ou auto_l7.",
                )
                .com_regra("C11-24"));
            }
        };
        if ttl_s <= 0 {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "ttl_s de bloqueio automático deve ser estritamente positivo.",
            )
            .com_regra("C11-21.2"));
        }
        let Some(expira_em) = agora_s.checked_add(ttl_s) else {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Overflow aritmético ao calcular expira_em do bloqueio automático.",
            )
            .com_regra("C11-21.2"));
        };
        let entrada_dom = EntradaNovoBloqueio {
            cidr: cidr.texto_canonico(),
            camada,
            origem,
            motivo: motivo.to_owned(),
            expira_em: Some(expira_em),
            confirmar_derrubar: false,
            alteracao_id: None,
        };
        let req = EntradaPersistirBloqueio {
            id,
            entrada: &entrada_dom,
            ator: None,
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante,
            protecoes_dinamicas,
            ips_locais_maquina,
            agora_s,
        };
        let (salvo, _) = tx_imediata!(&self.pool_nucleo, |conn| {
            Self::inserir_bloqueio_conn(&mut *conn, &req, true).await
        })?;

        Ok(salvo)
    }

    /// Emite de forma **100% atômica e idempotente** exatamente 1 linha consolidada no `registro`
    /// (via `servico_auditoria_outbox`) por `(dia_utc, origem)` (`auto_l4` / `auto_l7`) para os
    /// bloqueios automáticos criados naquele dia UTC (`C11-26`):
    ///
    /// - se o dia UTC ainda está aberto (`agora_s < dia_inicio + 86_400`), retorna `Ok(Vec::new())`
    ///   sem congelar nem marcar emitido (no-op seguro para rotinas que varrem o dia corrente);
    /// - após o fechamento do dia (`agora_s >= dia_inicio + 86_400`), deduplica atomicamente na
    ///   tabela `rede_escudo_resumos_emitidos (dia_utc, origem)` dentro da **mesma `tx_imediata!`**
    ///   (`ON CONFLICT(dia_utc, origem) DO NOTHING` → `rows_affected() == 1`), sem nunca consultar
    ///   `eventos.db` para deduplicar — garantindo `0` duplicatas sob chamadas paralelas ou com
    ///   `eventos.db` temporariamente indisponível.
    pub async fn emitir_resumo_diario_escudo(
        &self,
        dia_utc_s: i64,
        agora_s: i64,
    ) -> Result<Vec<ResumoDiarioEscudoOrigem>, ErroC11> {
        let dia_inicio = alinhar_balde_utc(dia_utc_s, GraoUsoRede::Dia)?;
        let dia_fim = dia_inicio.saturating_add(86_400);
        if agora_s < dia_fim {
            return Ok(Vec::new());
        }

        let (resumos, emitiu_algum) = tx_imediata!(&self.pool_nucleo, |conn| {
            // Consulta primeiro os totais já selados em `rede_escudo_resumos_emitidos` para o dia:
            // origens já seladas retornam exatamente os valores selados (sem reagregar `rede_bloqueios`,
            // preservando consistência absoluta com o que foi gravado em `registro`).
            let selados_rows = sqlx::query(
                "SELECT origem, total_bloqueios, origens_distintas \
                   FROM rede_escudo_resumos_emitidos \
                  WHERE dia_utc = ?1 \
                  ORDER BY origem ASC",
            )
            .bind(dia_inicio)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("resumo_diario_escudo.ler_selados", e))?;

            let mut por_origem: BTreeMap<&'static str, ResumoDiarioEscudoOrigem> = BTreeMap::new();
            for row in selados_rows {
                let origem_str: String = sqlx::Row::try_get(&row, "origem")
                    .map_err(|e| mapear_erro_sqlite("resumo_diario_escudo.selado_origem", e))?;
                let total_i64: i64 = sqlx::Row::try_get(&row, "total_bloqueios")
                    .map_err(|e| mapear_erro_sqlite("resumo_diario_escudo.selado_total", e))?;
                let dist_i64: i64 = sqlx::Row::try_get(&row, "origens_distintas")
                    .map_err(|e| mapear_erro_sqlite("resumo_diario_escudo.selado_distintas", e))?;
                let origem = conv_origem_bloqueio(origem_str).map_err(|m| {
                    ErroC11::entrada_invalida(ERRO_ENTRADA_INVALIDA, m).com_regra("C11-26")
                })?;
                por_origem.insert(
                    origem_bloqueio_str(origem),
                    ResumoDiarioEscudoOrigem {
                        dia_utc_inicio: dia_inicio,
                        origem,
                        total_bloqueios: u64::try_from(total_i64).unwrap_or(0),
                        origens_distintas: u64::try_from(dist_i64).unwrap_or(0),
                        emitido_agora: false,
                    },
                );
            }

            // Se ambas as origens automáticas (`auto_l4` e `auto_l7`) já estão seladas, retorna direto.
            if por_origem.len() >= 2 {
                return Ok((por_origem.into_values().collect(), false));
            }

            let linhas = sqlx::query(
                "SELECT origem, \
                        COUNT(*) AS total_bloqueios, \
                        COUNT(DISTINCT cidr) AS origens_distintas \
                   FROM rede_bloqueios \
                  WHERE origem IN ('auto_l4', 'auto_l7') \
                    AND criado_em >= ?1 AND criado_em < ?2 \
                  GROUP BY origem \
                  ORDER BY origem ASC",
            )
            .bind(dia_inicio)
            .bind(dia_fim)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("resumo_diario_escudo.agregar", e))?;

            let mut algum = false;
            for row in linhas {
                let origem_str: String = sqlx::Row::try_get(&row, "origem")
                    .map_err(|e| mapear_erro_sqlite("resumo_diario_escudo.origem", e))?;
                let total_i64: i64 = sqlx::Row::try_get(&row, "total_bloqueios")
                    .map_err(|e| mapear_erro_sqlite("resumo_diario_escudo.total", e))?;
                let dist_i64: i64 = sqlx::Row::try_get(&row, "origens_distintas")
                    .map_err(|e| mapear_erro_sqlite("resumo_diario_escudo.distintas", e))?;
                let origem = conv_origem_bloqueio(origem_str.clone()).map_err(|m| {
                    ErroC11::entrada_invalida(ERRO_ENTRADA_INVALIDA, m).com_regra("C11-26")
                })?;
                let chave_origem = origem_bloqueio_str(origem);
                if por_origem.contains_key(chave_origem) {
                    continue;
                }
                let total_bloqueios = u64::try_from(total_i64).unwrap_or(0);
                let origens_distintas = u64::try_from(dist_i64).unwrap_or(0);
                if total_bloqueios == 0 {
                    continue;
                }

                let ins = sqlx::query(
                    "INSERT INTO rede_escudo_resumos_emitidos \
                        (dia_utc, origem, total_bloqueios, origens_distintas, emitido_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5) \
                     ON CONFLICT(dia_utc, origem) DO NOTHING",
                )
                .bind(dia_inicio)
                .bind(&origem_str)
                .bind(total_i64)
                .bind(dist_i64)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("resumo_diario_escudo.registrar_emissao", e))?;

                let emitido_agora = ins.rows_affected() == 1;
                if emitido_agora {
                    let alvo = format!("dia:{dia_inicio}:origem:{origem_str}");
                    let _ = enfileirar_auditoria_outbox_conn(
                        &mut *conn,
                        "vigia_rede",
                        "rede.escudo",
                        "resumo_diario_escudo",
                        &alvo,
                        &format!(
                            "dia_utc={dia_inicio} origem={origem_str} total_bloqueios={total_bloqueios} origens_distintas={origens_distintas}"
                        ),
                        agora_s,
                    )
                    .await?;
                    algum = true;
                }

                por_origem.insert(
                    chave_origem,
                    ResumoDiarioEscudoOrigem {
                        dia_utc_inicio: dia_inicio,
                        origem,
                        total_bloqueios,
                        origens_distintas,
                        emitido_agora,
                    },
                );
            }
            Ok((por_origem.into_values().collect(), algum))
        })?;

        if emitiu_algum {
            let _ = self.drenar_auditoria_outbox(64).await;
        }

        Ok(resumos)
    }

    /// Registra evento observado em modo `observar` dos escudos L4/L7 em `eventos.db::registro`.
    pub async fn registrar_evento_escudo_observado(
        &self,
        camada: CamadaBloqueio,
        cidr: &CidrCanonico,
        detalhe: &str,
        agora_s: i64,
    ) -> Result<i64, ErroC11> {
        self.registrar_auditoria(
            "vigia_rede",
            "rede.escudo",
            "escudo_observar",
            &cidr.texto_canonico(),
            &format!("camada={} {}", camada_bloqueio_str(camada), detalhe),
            agora_s,
        )
        .await
    }

    /// Consolida configuração e métricas agregadas dos escudos L4/L7 (`C11-24..C11-26`).
    pub async fn obter_resumo_escudos(&self, agora_s: i64) -> Result<ResumoEscudosRede, ErroC11> {
        let cfg = self.obter_config().await?;
        let total = self.obter_contador_bloqueios_ativos().await?;

        let contagens = sqlx::query(
            "SELECT origem, COUNT(*) AS qtd \
             FROM rede_bloqueios \
             WHERE removido_em IS NULL \
               AND (expira_em IS NULL OR expira_em > ?1 OR criado_em > ?1) \
             GROUP BY origem",
        )
        .bind(agora_s)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite("resumo_escudos.contagens", e))?;

        let mut ativos_auto_l4 = 0u64;
        let mut ativos_auto_l7 = 0u64;
        let mut ativos_manual = 0u64;
        for row in contagens {
            let origem: String = sqlx::Row::try_get(&row, "origem")
                .map_err(|e| mapear_erro_sqlite("resumo_escudos.origem", e))?;
            let qtd: i64 = sqlx::Row::try_get(&row, "qtd")
                .map_err(|e| mapear_erro_sqlite("resumo_escudos.qtd", e))?;
            let qtd_u64 = u64::try_from(qtd).unwrap_or(0);
            match origem.as_str() {
                "auto_l4" => ativos_auto_l4 = qtd_u64,
                "auto_l7" => ativos_auto_l7 = qtd_u64,
                "manual" => ativos_manual = qtd_u64,
                _ => {}
            }
        }

        let desde_24h = agora_s.saturating_sub(86_400);
        let auto_24h_row = sqlx::query(
            "SELECT COUNT(*) AS qtd FROM rede_bloqueios \
              WHERE origem IN ('auto_l4', 'auto_l7') AND criado_em >= ?1",
        )
        .bind(desde_24h)
        .fetch_one(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite("resumo_escudos.auto_24h", e))?;
        let auto_24h: i64 = sqlx::Row::try_get(&auto_24h_row, "qtd")
            .map_err(|e| mapear_erro_sqlite("resumo_escudos.auto_24h.qtd", e))?;

        let obs_row = sqlx::query(
            "SELECT COUNT(*) AS qtd FROM registro \
              WHERE via = 'rede.escudo' AND acao = 'escudo_observar' AND em >= ?1",
        )
        .bind(desde_24h.saturating_mul(1_000))
        .fetch_one(&self.pool_eventos)
        .await
        .map_err(|e| mapear_erro_sqlite("resumo_escudos.eventos_24h", e))?;
        let obs_qtd: i64 = sqlx::Row::try_get(&obs_row, "qtd")
            .map_err(|e| mapear_erro_sqlite("resumo_escudos.eventos_24h.qtd", e))?;

        let eventos_escudo_24h = u64::try_from(auto_24h)
            .unwrap_or(0)
            .saturating_add(u64::try_from(obs_qtd).unwrap_or(0));

        Ok(ResumoEscudosRede {
            escudo_l7: ConfigEscudoL7 {
                modo: cfg.escudo_l7,
                por_min: cfg.escudo_l7_por_min,
                por_hora: cfg.escudo_l7_por_hora,
                ..ConfigEscudoL7::default()
            },
            escudo_l4: ConfigEscudoL4 {
                modo: cfg.escudo_l4,
                novas_por_min: cfg.escudo_l4_novas_por_min,
                ..ConfigEscudoL4::default()
            },
            bloqueios_ativos_total: total,
            ativos_auto_l4,
            ativos_auto_l7,
            ativos_manual,
            eventos_escudo_24h,
        })
    }

    // ── Bloco D: Banda (`rede_classes`, `rede_limites`), Marcos e Séries (`C11-07..C11-35`) ──

    pub async fn listar_classes_banda(&self) -> Result<Vec<LinhaClasseBanda>, ErroC11> {
        let mut conn = self
            .pool_nucleo
            .acquire()
            .await
            .map_err(|e| mapear_erro_sqlite("listar_classes_banda.acquire", e))?;
        carregar_classes_conn(&mut conn).await
    }

    /// Abre atualização das 5 classes fixas de banda em **duas fases** (`PUT /banda/classes`,
    /// `TipoAlteracaoRede::BandaRaiz`, `C11-05.3`, `C11-19.1`, `C11-27`, `C11-28`, `C11-38`):
    /// - exige Nível 3 vinculado explicitamente a `desafio_n3_hash`;
    /// - recusa se já existir alteração aberta (`409 rede.alteracao_em_andamento`);
    /// - valida `SUM(garantia_pct) <= 100` e piso efetivo `>= 2 Mbit/s` de `interativo`;
    /// - gera nova versão imutável em `rede_politica_versoes` contendo as 5 classes alvo e abre
    ///   `rede_alteracoes` (`tipo = 'banda_raiz'`), **sem alterar `rede_classes` na Fase 1** — as
    ///   5 classes são gravadas atomicamente em `rede_classes` na Fase 2 (`confirmar_alteracao`).
    pub async fn atualizar_classes_banda(
        &self,
        entrada: EntradaAtualizarClassesBanda<'_>,
    ) -> Result<AlteracaoAbertaPersistida, ErroC11> {
        validar_hash_sha256_hex(entrada.desafio_n3_hash)?;

        let aberta = tx_imediata!(&self.pool_nucleo, |conn| {
            autorizar_mutacao_admin_conn(
                &mut *conn,
                entrada.ator,
                OperacaoHttpRede::MutarAdminComNivel3,
                entrada.prova_n3,
                Some(entrada.desafio_n3_hash),
                entrada.aplicada_em,
            )
            .await?;

            let ja_aberta: Option<String> = sqlx::query_scalar(
                "SELECT id FROM rede_alteracoes WHERE estado = 'aguardando_confirmacao' LIMIT 1",
            )
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("atualizar_classes.checar_aberta", e))?;
            if ja_aberta.is_some() {
                return Err(ErroC11::conflito(
                    ERRO_ALTERACAO_EM_ANDAMENTO,
                    "Não é possível alterar classes de banda enquanto há alteração em andamento.",
                )
                .com_regra("C11-19.1"));
            }

            let cfg = carregar_config_conn(&mut *conn).await?;
            validar_config_banda_e_classes(
                cfg.banda_ligada,
                &cfg.interface_wan,
                cfg.link_subida_kbit,
                cfg.link_descida_kbit,
                entrada.classes,
            )?;

            let prazo = entrada.prazo_reversao_s.unwrap_or(cfg.prazo_reversao_s);
            let mut doc = montar_documento_politica_atual_conn(
                &mut *conn,
                &cfg,
                cfg.politica_versao.saturating_add(1),
                MotivoPolitica::BandaRaiz,
                cfg.porta_emergencia,
                None,
                cfg.emergencia_origens.clone(),
                Some(prazo),
                None,
            )
            .await?;
            doc.classes_banda = Some(
                entrada
                    .classes
                    .iter()
                    .map(|c| ClasseBandaDocumento {
                        classe: classe_banda_str(c.classe).to_owned(),
                        garantia_pct: c.garantia_pct,
                        teto_pct: c.teto_pct,
                        prioridade: c.prioridade,
                    })
                    .collect(),
            );

            let politica = inserir_politica_versao_conn(
                &mut *conn,
                doc,
                MotivoPolitica::BandaRaiz,
                &entrada.ator.pessoa,
                entrada.aplicada_em,
            )
            .await?;

            let alt_dom = abrir_alteracao_duas_fases(
                false,
                entrada.alteracao_id,
                TipoAlteracaoRede::BandaRaiz,
                cfg.politica_versao,
                politica.versao,
                entrada.token_confirmacao,
                false,
                entrada.aplicada_em,
                prazo,
                None,
            )?;

            let v_ant_i64 = u64_para_i64_estrito(alt_dom.versao_anterior, "versao_anterior")?;
            let v_nov_i64 = u64_para_i64_estrito(alt_dom.versao_nova, "versao_nova")?;

            sqlx::query(
                "INSERT INTO rede_alteracoes \
                    (id, tipo, versao_anterior, versao_nova, estado, token_confirmacao_hash, \
                     exige_prova_ssh, prova_ok, prova_origem, aplicacao_ok, ajudante_operacao_id, \
                     solicitante_pessoa, desafio_n3_id, desafio_n3_hash, aplicada_em, confirma_ate, \
                     concluida_em, erro_sanitizado) \
                 VALUES (?1, 'banda_raiz', ?2, ?3, 'aguardando_confirmacao', ?4, 0, 0, NULL, 0, NULL, ?5, ?6, ?7, ?8, ?9, NULL, '')",
            )
            .bind(&alt_dom.id)
            .bind(v_ant_i64)
            .bind(v_nov_i64)
            .bind(&alt_dom.token_confirmacao_hash)
            .bind(&entrada.ator.pessoa)
            .bind(entrada.desafio_n3_id)
            .bind(entrada.desafio_n3_hash)
            .bind(alt_dom.aplicada_em)
            .bind(alt_dom.confirma_ate)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("atualizar_classes.insert_alteracao", e))?;

            let alteracao = carregar_alteracao_conn(&mut *conn, &alt_dom.id)
                .await?
                .ok_or_else(|| {
                    ErroC11::nova(
                        500,
                        "rede.erro_interno",
                        "Alteração de classes de banda não encontrada após inserção.",
                        false,
                        Some("C11-19.1"),
                    )
                })?;

            let _ = enfileirar_auditoria_outbox_conn(
                &mut *conn,
                &entrada.ator.pessoa,
                "rede.banda",
                "atualizar_classes",
                &alteracao.id,
                &format!(
                    "classes=5 versao={}->{} confirma_ate={}",
                    alteracao.versao_anterior, alteracao.versao_nova, alteracao.confirma_ate
                ),
                entrada.aplicada_em,
            )
            .await?;

            Ok(AlteracaoAbertaPersistida {
                politica,
                alteracao,
            })
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;

        Ok(aberta)
    }

    /// Insere item de teto/cota em `rede_limites` (`<= 64`, nunca `interativo` nem porta de
    /// emergência/túnel/serviço/nós, `C11-30`, `C11-31`).
    pub async fn inserir_limite_banda(
        &self,
        id: &str,
        entrada: &EntradaLimiteItem,
        ator: &AtorRede,
        ctx_interativo: &ContextoAlvosInterativos,
        agora_s: i64,
    ) -> Result<LinhaLimiteBanda, ErroC11> {
        if id.len() < 8 || id.len() > 64 {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "ID de limite de banda deve ter entre 8 e 64 caracteres.",
            )
            .com_regra("C11-40"));
        }

        let salvo = tx_imediata!(&self.pool_nucleo, |conn| {
            autorizar_mutacao_admin_conn(
                &mut *conn,
                ator,
                OperacaoHttpRede::MutarAdminSemNivel3,
                None,
                None,
                agora_s,
            )
            .await?;

            let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rede_limites")
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("limite.contar", e))?;
            let cfg = carregar_config_conn(&mut *conn).await?;
            let mut ctx_efetivo = ctx_interativo.clone();
            ctx_efetivo.porta_emergencia = cfg.porta_emergencia;
            validar_limite_item(
                entrada,
                usize::try_from(total).unwrap_or(usize::MAX),
                true,
                &ctx_efetivo,
            )?;

            let t_sai = entrada
                .teto_saida_kbit
                .map(|v| u64_para_i64_estrito(v, "teto_saida_kbit"))
                .transpose()?;
            let t_ent = entrada
                .teto_entrada_kbit
                .map(|v| u64_para_i64_estrito(v, "teto_entrada_kbit"))
                .transpose()?;
            let cota_b = entrada
                .cota_mensal_bytes
                .map(|v| u64_para_i64_estrito(v, "cota_mensal_bytes"))
                .transpose()?;
            let cota_k = entrada
                .cota_limitar_kbit
                .map(|v| u64_para_i64_estrito(v, "cota_limitar_kbit"))
                .transpose()?;

            sqlx::query(
                "INSERT INTO rede_limites \
                    (id, alvo_tipo, alvo_ref, classe, teto_saida_kbit, teto_entrada_kbit, \
                     cota_mensal_bytes, cota_acao, cota_limitar_kbit, criado_por, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)",
            )
            .bind(id)
            .bind(alvo_limite_str(entrada.alvo_tipo))
            .bind(&entrada.alvo_ref)
            .bind(classe_banda_str(entrada.classe))
            .bind(t_sai)
            .bind(t_ent)
            .bind(cota_b)
            .bind(acao_cota_item_str(entrada.cota_acao))
            .bind(cota_k)
            .bind(&ator.pessoa)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("limite.insert", e))?;

            let salvo = sqlx::query_as::<_, LinhaLimiteBanda>(
                "SELECT id, alvo_tipo, alvo_ref, classe, teto_saida_kbit, teto_entrada_kbit, \
                        cota_mensal_bytes, cota_acao, cota_limitar_kbit, criado_por, criado_em, \
                        atualizado_em \
                 FROM rede_limites WHERE id = ?1",
            )
            .bind(id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("limite.recarregar", e))?;

            let _ = enfileirar_auditoria_outbox_conn(
                &mut *conn,
                &ator.pessoa,
                "rede.banda",
                "inserir_limite",
                &salvo.id,
                &format!(
                    "alvo={}:{} classe={}",
                    alvo_limite_str(salvo.alvo_tipo),
                    salvo.alvo_ref,
                    classe_banda_str(salvo.classe)
                ),
                agora_s,
            )
            .await?;

            Ok(salvo)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;

        Ok(salvo)
    }

    /// Atualiza item existente em `rede_limites` (`C11-30`).
    pub async fn atualizar_limite_banda(
        &self,
        id: &str,
        entrada: &EntradaLimiteItem,
        ator: &AtorRede,
        ctx_interativo: &ContextoAlvosInterativos,
        agora_s: i64,
    ) -> Result<LinhaLimiteBanda, ErroC11> {
        let salvo = tx_imediata!(&self.pool_nucleo, |conn| {
            autorizar_mutacao_admin_conn(
                &mut *conn,
                ator,
                OperacaoHttpRede::MutarAdminSemNivel3,
                None,
                None,
                agora_s,
            )
            .await?;

            let cfg = carregar_config_conn(&mut *conn).await?;
            let mut ctx_efetivo = ctx_interativo.clone();
            ctx_efetivo.porta_emergencia = cfg.porta_emergencia;
            validar_limite_item(entrada, 0, false, &ctx_efetivo)?;

            let t_sai = entrada
                .teto_saida_kbit
                .map(|v| u64_para_i64_estrito(v, "teto_saida_kbit"))
                .transpose()?;
            let t_ent = entrada
                .teto_entrada_kbit
                .map(|v| u64_para_i64_estrito(v, "teto_entrada_kbit"))
                .transpose()?;
            let cota_b = entrada
                .cota_mensal_bytes
                .map(|v| u64_para_i64_estrito(v, "cota_mensal_bytes"))
                .transpose()?;
            let cota_k = entrada
                .cota_limitar_kbit
                .map(|v| u64_para_i64_estrito(v, "cota_limitar_kbit"))
                .transpose()?;

            let upd = sqlx::query(
                "UPDATE rede_limites \
                    SET alvo_tipo = ?1, alvo_ref = ?2, classe = ?3, \
                        teto_saida_kbit = ?4, teto_entrada_kbit = ?5, \
                        cota_mensal_bytes = ?6, cota_acao = ?7, cota_limitar_kbit = ?8, \
                        atualizado_em = ?9 \
                  WHERE id = ?10",
            )
            .bind(alvo_limite_str(entrada.alvo_tipo))
            .bind(&entrada.alvo_ref)
            .bind(classe_banda_str(entrada.classe))
            .bind(t_sai)
            .bind(t_ent)
            .bind(cota_b)
            .bind(acao_cota_item_str(entrada.cota_acao))
            .bind(cota_k)
            .bind(agora_s)
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("limite.update", e))?;
            if upd.rows_affected() != 1 {
                return Err(ErroC11::nao_encontrado(
                    ERRO_CONFLITO,
                    "Limite de banda não encontrado.",
                )
                .com_regra("C11-30"));
            }

            let salvo = sqlx::query_as::<_, LinhaLimiteBanda>(
                "SELECT id, alvo_tipo, alvo_ref, classe, teto_saida_kbit, teto_entrada_kbit, \
                        cota_mensal_bytes, cota_acao, cota_limitar_kbit, criado_por, criado_em, \
                        atualizado_em \
                 FROM rede_limites WHERE id = ?1",
            )
            .bind(id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("limite.recarregar_upd", e))?;

            let _ = enfileirar_auditoria_outbox_conn(
                &mut *conn,
                &ator.pessoa,
                "rede.banda",
                "atualizar_limite",
                &salvo.id,
                &format!(
                    "alvo={}:{} classe={}",
                    alvo_limite_str(salvo.alvo_tipo),
                    salvo.alvo_ref,
                    classe_banda_str(salvo.classe)
                ),
                agora_s,
            )
            .await?;

            Ok(salvo)
        })?;

        let _ = self.drenar_auditoria_outbox(64).await;

        Ok(salvo)
    }

    pub async fn remover_limite_banda(
        &self,
        id: &str,
        ator: &AtorRede,
        agora_s: i64,
    ) -> Result<bool, ErroC11> {
        let apagou = tx_imediata!(&self.pool_nucleo, |conn| {
            autorizar_mutacao_admin_conn(
                &mut *conn,
                ator,
                OperacaoHttpRede::MutarAdminSemNivel3,
                None,
                None,
                agora_s,
            )
            .await?;

            let res = sqlx::query("DELETE FROM rede_limites WHERE id = ?1")
                .bind(id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("limite.delete", e))?;
            let apagou = res.rows_affected() > 0;
            if apagou {
                let _ = enfileirar_auditoria_outbox_conn(
                    &mut *conn,
                    &ator.pessoa,
                    "rede.banda",
                    "remover_limite",
                    id,
                    "limite removido",
                    agora_s,
                )
                .await?;
            }
            Ok(apagou)
        })?;
        if apagou {
            let _ = self.drenar_auditoria_outbox(64).await;
        }
        Ok(apagou)
    }

    pub async fn listar_limites_banda(&self) -> Result<Vec<LinhaLimiteBanda>, ErroC11> {
        sqlx::query_as::<_, LinhaLimiteBanda>(
            "SELECT id, alvo_tipo, alvo_ref, classe, teto_saida_kbit, teto_entrada_kbit, \
                    cota_mensal_bytes, cota_acao, cota_limitar_kbit, criado_por, criado_em, \
                    atualizado_em \
             FROM rede_limites ORDER BY criado_em ASC, id ASC",
        )
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite("listar_limites_banda", e))
    }

    /// Grava ou atualiza marco da interface WAN em `rede_marcos_interface` usando `ON CONFLICT`
    /// (ZERO `INSERT OR REPLACE`, sem overflow `u64 -> i64`, `C11-08.3`).
    pub async fn gravar_marco_interface(
        &self,
        marco: &MarcoInterfaceWan,
    ) -> Result<LinhaMarcoInterface, ErroC11> {
        validar_interface_rede(&marco.interface)?;
        validar_boot_id(&marco.boot_id)?;
        let rx_i64 = u64_para_i64_estrito(marco.rx_bytes, "rx_bytes")?;
        let tx_i64 = u64_para_i64_estrito(marco.tx_bytes, "tx_bytes")?;

        tx_imediata!(&self.pool_nucleo, |conn| {
            sqlx::query(
                "INSERT INTO rede_marcos_interface (interface, boot_id, rx_bytes, tx_bytes, gravado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(interface) DO UPDATE SET \
                     boot_id = excluded.boot_id, \
                     rx_bytes = excluded.rx_bytes, \
                     tx_bytes = excluded.tx_bytes, \
                     gravado_em = excluded.gravado_em",
            )
            .bind(&marco.interface)
            .bind(&marco.boot_id)
            .bind(rx_i64)
            .bind(tx_i64)
            .bind(marco.gravado_em)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("gravar_marco_interface", e))?;

            sqlx::query_as::<_, LinhaMarcoInterface>(
                "SELECT interface, boot_id, rx_bytes, tx_bytes, gravado_em \
                 FROM rede_marcos_interface WHERE interface = ?1",
            )
            .bind(&marco.interface)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("gravar_marco_interface.recarregar", e))
        })
    }

    pub async fn obter_marco_interface(
        &self,
        interface: &str,
    ) -> Result<Option<LinhaMarcoInterface>, ErroC11> {
        validar_interface_rede(interface)?;
        sqlx::query_as::<_, LinhaMarcoInterface>(
            "SELECT interface, boot_id, rx_bytes, tx_bytes, gravado_em \
             FROM rede_marcos_interface WHERE interface = ?1",
        )
        .bind(interface)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite("obter_marco_interface", e))
    }

    /// Persiste um balde de amostras de tráfego em `eventos.db` aplicando:
    /// - alinhamento UTC (`C11-10.1`);
    /// - fusão saturada com o balde já persistido + poda global de cardinalidade (`<= 64` min /
    ///   `<= 512` hora/dia + WAN + `outros`, `C11-10.2`), inclusive entre múltiplos ticks no mesmo
    ///   balde;
    /// - saturação em `i64::MAX` (zero overflow aritmético, zero `INSERT OR REPLACE`).
    pub async fn registrar_amostras_balde(
        &self,
        grao: GraoUsoRede,
        ts_s: i64,
        interface_wan: Option<&str>,
        amostras: Vec<AmostraBalde>,
    ) -> Result<usize, ErroC11> {
        let inicio = alinhar_balde_utc(ts_s, grao)?;
        if amostras.is_empty() {
            return Ok(0);
        }
        for a in &amostras {
            if a.entidade_ref.is_empty()
                || a.entidade_ref.len() > 160
                || contem_controle(&a.entidade_ref)
            {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "entidade_ref deve ter entre 1 e 160 bytes sem caracteres de controle.",
                )
                .com_regra("C11-40"));
            }
        }

        let (sql_sel, sql_del, sql_ins): (&'static str, &'static str, &'static str) = match grao {
            GraoUsoRede::Minuto => (
                "SELECT inicio, entidade_tipo, entidade_ref, bytes_entrada, bytes_saida, inclui_laco \
                   FROM rede_amostras_minuto WHERE inicio = ?1",
                "DELETE FROM rede_amostras_minuto WHERE inicio = ?1",
                "INSERT INTO rede_amostras_minuto \
                    (inicio, entidade_tipo, entidade_ref, bytes_entrada, bytes_saida, inclui_laco) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            ),
            GraoUsoRede::Hora => (
                "SELECT inicio, entidade_tipo, entidade_ref, bytes_entrada, bytes_saida, inclui_laco \
                   FROM rede_amostras_hora WHERE inicio = ?1",
                "DELETE FROM rede_amostras_hora WHERE inicio = ?1",
                "INSERT INTO rede_amostras_hora \
                    (inicio, entidade_tipo, entidade_ref, bytes_entrada, bytes_saida, inclui_laco) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            ),
            GraoUsoRede::Dia => (
                "SELECT inicio, entidade_tipo, entidade_ref, bytes_entrada, bytes_saida, inclui_laco \
                   FROM rede_amostras_dia WHERE inicio = ?1",
                "DELETE FROM rede_amostras_dia WHERE inicio = ?1",
                "INSERT INTO rede_amostras_dia \
                    (inicio, entidade_tipo, entidade_ref, bytes_entrada, bytes_saida, inclui_laco) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            ),
        };

        tx_imediata!(&self.pool_eventos, |conn| {
            let existentes = sqlx::query_as::<_, LinhaAmostraTrafego>(sql_sel)
                .bind(inicio)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("registrar_amostras_balde.ler", e))?;

            let mut mapa: BTreeMap<(TipoEntidadeRede, String), AmostraBalde> = BTreeMap::new();
            for ex in existentes {
                let chave = (ex.entidade_tipo, ex.entidade_ref.clone());
                let acc = mapa.entry(chave).or_insert_with(|| AmostraBalde {
                    entidade_tipo: ex.entidade_tipo,
                    entidade_ref: ex.entidade_ref,
                    bytes_entrada: 0,
                    bytes_saida: 0,
                    inclui_laco: false,
                });
                acc.bytes_entrada = acc.bytes_entrada.saturating_add(ex.bytes_entrada);
                acc.bytes_saida = acc.bytes_saida.saturating_add(ex.bytes_saida);
                acc.inclui_laco |= ex.inclui_laco;
            }
            for a in amostras {
                let chave = (a.entidade_tipo, a.entidade_ref.clone());
                let acc = mapa.entry(chave).or_insert_with(|| AmostraBalde {
                    entidade_tipo: a.entidade_tipo,
                    entidade_ref: a.entidade_ref,
                    bytes_entrada: 0,
                    bytes_saida: 0,
                    inclui_laco: false,
                });
                acc.bytes_entrada = acc.bytes_entrada.saturating_add(a.bytes_entrada);
                acc.bytes_saida = acc.bytes_saida.saturating_add(a.bytes_saida);
                acc.inclui_laco |= a.inclui_laco;
            }

            let reduzidas =
                aplicar_cardinalidade_balde(grao, interface_wan, mapa.into_values().collect());

            sqlx::query(sql_del)
                .bind(inicio)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("registrar_amostras_balde.limpar", e))?;

            for a in &reduzidas {
                sqlx::query(sql_ins)
                    .bind(inicio)
                    .bind(tipo_entidade_str(a.entidade_tipo))
                    .bind(&a.entidade_ref)
                    .bind(u64_para_i64_saturado(a.bytes_entrada))
                    .bind(u64_para_i64_saturado(a.bytes_saida))
                    .bind(i64::from(a.inclui_laco))
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("registrar_amostras_balde.inserir", e))?;
            }
            Ok(reduzidas.len())
        })
    }

    /// Valida e persiste interfaces reportadas por nós externos (Linux, Windows 11 como
    /// `"Ethernet 2"`/`"Wi-Fi"`, macOS como `"en0"`, `C11-35.1`) como `no:<no_id>:<interface>`,
    /// preservando `rede_config.interface_wan` na poda de cardinalidade do balde (`C11-10.2`).
    pub async fn registrar_estado_rede_no(
        &self,
        no_id: &str,
        estado: &EstadoRedeNo,
        grao: GraoUsoRede,
    ) -> Result<Vec<EntidadeInterfaceNo>, ErroC11> {
        let entidades = validar_estado_rede_no(no_id, estado)?;
        let amostras: Vec<AmostraBalde> = entidades
            .iter()
            .map(|e| AmostraBalde {
                entidade_tipo: e.entidade_tipo,
                entidade_ref: e.entidade_ref.clone(),
                bytes_entrada: e.bytes_recebidos,
                bytes_saida: e.bytes_enviados,
                inclui_laco: false,
            })
            .collect();
        let cfg = self.obter_config().await?;
        let interface_wan = (!cfg.interface_wan.is_empty()).then_some(cfg.interface_wan.as_str());
        self.registrar_amostras_balde(grao, estado.lido_em, interface_wan, amostras)
            .await?;
        Ok(entidades)
    }

    /// Consulta séries temporais de uso em `eventos.db` respeitando autorização completa
    /// (`conta_ativa`, `!dois_fatores_pendente`, `!so_apps`, `!servico`), janela máxima (`48 h` /
    /// `90 d` / `400 d`), ranqueamento em SQL via `GROUP BY entidade_tipo, entidade_ref` (aplicando
    /// o filtro de escopo do membro já no SQL e preservando `wan`/`outros` para administrador
    /// conforme `C11-10.2`), sem jamais truncar silenciosamente as horas mais recentes (`C11-05.1`,
    /// `C11-09.3`, `C11-38`, `TC11-17`).
    pub async fn consultar_uso_rede(
        &self,
        ator: &AtorRede,
        donos: &MapaDonosEntidades,
        consulta: &ConsultaUsoRede,
    ) -> Result<Vec<SerieUsoRede>, ErroC11> {
        #[derive(Serialize)]
        struct ParEntidadeJson<'a> {
            t: &'a str,
            r: &'a str,
        }

        // Autorização completa (`conta_ativa`, `2fa_pendente`, `so_apps`, `servico`) antes de tocar o banco.
        let ctx_leitura = ContextoCadeiaC804 {
            tem_parametros_proibidos: false,
            fronteira_nativa_ok: true,
            autenticado: true,
            origin_e_fetch_metadata_ok: true,
            ator: Some(ator),
        };
        let _ = autorizar_operacao_http(
            &ctx_leitura,
            OperacaoHttpRede::LerEstadoUsoAoVivo,
            None,
            None,
            consulta.ate,
        )?;
        let _ = filtrar_uso_para_ator(ator, Vec::new(), donos)?;
        validar_janela_consulta_uso(consulta.de, consulta.ate, consulta.grao, consulta.limite)?;

        let lim_i64 = i64::try_from(consulta.limite).unwrap_or(100);

        // Passo 1: ranqueia entidades diretamente em SQL (`GROUP BY entidade_tipo, entidade_ref`),
        // já filtrando pelo escopo do membro quando não-administrador.
        let mut escolhidas: Vec<(TipoEntidadeRede, String)> = if ator.eh_administrador() {
            let rows = match (consulta.grao, consulta.por) {
                (GraoUsoRede::Minuto, Some(tipo)) => sqlx::query(
                    "SELECT entidade_tipo, entidade_ref, \
                            TOTAL(CAST(bytes_entrada AS REAL) + CAST(bytes_saida AS REAL)) AS total_bytes \
                       FROM rede_amostras_minuto \
                      WHERE inicio BETWEEN ?1 AND ?2 AND entidade_tipo = ?3 \
                      GROUP BY entidade_tipo, entidade_ref \
                      ORDER BY total_bytes DESC, entidade_tipo ASC, entidade_ref ASC \
                      LIMIT ?4",
                )
                .bind(consulta.de)
                .bind(consulta.ate)
                .bind(tipo_entidade_str(tipo))
                .bind(lim_i64)
                .fetch_all(&self.pool_eventos)
                .await
                .map_err(|e| mapear_erro_sqlite("consultar_uso.rank.minuto.tipo", e))?,
                (GraoUsoRede::Minuto, None) => sqlx::query(
                    "SELECT entidade_tipo, entidade_ref, \
                            TOTAL(CAST(bytes_entrada AS REAL) + CAST(bytes_saida AS REAL)) AS total_bytes \
                       FROM rede_amostras_minuto \
                      WHERE inicio BETWEEN ?1 AND ?2 \
                      GROUP BY entidade_tipo, entidade_ref \
                      ORDER BY total_bytes DESC, entidade_tipo ASC, entidade_ref ASC \
                      LIMIT ?3",
                )
                .bind(consulta.de)
                .bind(consulta.ate)
                .bind(lim_i64)
                .fetch_all(&self.pool_eventos)
                .await
                .map_err(|e| mapear_erro_sqlite("consultar_uso.rank.minuto", e))?,
                (GraoUsoRede::Hora, Some(tipo)) => sqlx::query(
                    "SELECT entidade_tipo, entidade_ref, \
                            TOTAL(CAST(bytes_entrada AS REAL) + CAST(bytes_saida AS REAL)) AS total_bytes \
                       FROM rede_amostras_hora \
                      WHERE entidade_tipo = ?3 AND inicio BETWEEN ?1 AND ?2 \
                      GROUP BY entidade_tipo, entidade_ref \
                      ORDER BY total_bytes DESC, entidade_tipo ASC, entidade_ref ASC \
                      LIMIT ?4",
                )
                .bind(consulta.de)
                .bind(consulta.ate)
                .bind(tipo_entidade_str(tipo))
                .bind(lim_i64)
                .fetch_all(&self.pool_eventos)
                .await
                .map_err(|e| mapear_erro_sqlite("consultar_uso.rank.hora.tipo", e))?,
                (GraoUsoRede::Hora, None) => sqlx::query(
                    "SELECT entidade_tipo, entidade_ref, \
                            TOTAL(CAST(bytes_entrada AS REAL) + CAST(bytes_saida AS REAL)) AS total_bytes \
                       FROM rede_amostras_hora \
                      WHERE inicio BETWEEN ?1 AND ?2 \
                      GROUP BY entidade_tipo, entidade_ref \
                      ORDER BY total_bytes DESC, entidade_tipo ASC, entidade_ref ASC \
                      LIMIT ?3",
                )
                .bind(consulta.de)
                .bind(consulta.ate)
                .bind(lim_i64)
                .fetch_all(&self.pool_eventos)
                .await
                .map_err(|e| mapear_erro_sqlite("consultar_uso.rank.hora", e))?,
                (GraoUsoRede::Dia, Some(tipo)) => sqlx::query(
                    "SELECT entidade_tipo, entidade_ref, \
                            TOTAL(CAST(bytes_entrada AS REAL) + CAST(bytes_saida AS REAL)) AS total_bytes \
                       FROM rede_amostras_dia \
                      WHERE entidade_tipo = ?3 AND inicio BETWEEN ?1 AND ?2 \
                      GROUP BY entidade_tipo, entidade_ref \
                      ORDER BY total_bytes DESC, entidade_tipo ASC, entidade_ref ASC \
                      LIMIT ?4",
                )
                .bind(consulta.de)
                .bind(consulta.ate)
                .bind(tipo_entidade_str(tipo))
                .bind(lim_i64)
                .fetch_all(&self.pool_eventos)
                .await
                .map_err(|e| mapear_erro_sqlite("consultar_uso.rank.dia.tipo", e))?,
                (GraoUsoRede::Dia, None) => sqlx::query(
                    "SELECT entidade_tipo, entidade_ref, \
                            TOTAL(CAST(bytes_entrada AS REAL) + CAST(bytes_saida AS REAL)) AS total_bytes \
                       FROM rede_amostras_dia \
                      WHERE inicio BETWEEN ?1 AND ?2 \
                      GROUP BY entidade_tipo, entidade_ref \
                      ORDER BY total_bytes DESC, entidade_tipo ASC, entidade_ref ASC \
                      LIMIT ?3",
                )
                .bind(consulta.de)
                .bind(consulta.ate)
                .bind(lim_i64)
                .fetch_all(&self.pool_eventos)
                .await
                .map_err(|e| mapear_erro_sqlite("consultar_uso.rank.dia", e))?,
            };
            let mut lista = Vec::with_capacity(rows.len());
            for row in rows {
                let tipo_str: String = sqlx::Row::try_get(&row, "entidade_tipo")
                    .map_err(|e| mapear_erro_sqlite("consultar_uso.rank.tipo", e))?;
                let ent_ref: String = sqlx::Row::try_get(&row, "entidade_ref")
                    .map_err(|e| mapear_erro_sqlite("consultar_uso.rank.ref", e))?;
                let tipo = conv_tipo_entidade(tipo_str).map_err(|m| {
                    ErroC11::entrada_invalida(ERRO_ENTRADA_INVALIDA, m).com_regra("C11-40")
                })?;
                lista.push((tipo, ent_ref));
            }
            lista
        } else {
            let mut permitidas: Vec<(TipoEntidadeRede, &str)> = Vec::new();
            if consulta.por.is_none() || consulta.por == Some(TipoEntidadeRede::Pessoa) {
                permitidas.push((TipoEntidadeRede::Pessoa, ator.pessoa.as_str()));
            }
            if consulta.por.is_none() || consulta.por == Some(TipoEntidadeRede::App) {
                for (ent, dono) in &donos.apps_por_dono {
                    if dono.eq_ignore_ascii_case(&ator.pessoa) {
                        permitidas.push((TipoEntidadeRede::App, ent.as_str()));
                    }
                }
            }
            if consulta.por.is_none() || consulta.por == Some(TipoEntidadeRede::Publicado) {
                for (ent, dono) in &donos.publicados_por_dono {
                    if dono.eq_ignore_ascii_case(&ator.pessoa) {
                        permitidas.push((TipoEntidadeRede::Publicado, ent.as_str()));
                    }
                }
            }
            if consulta.por.is_none() || consulta.por == Some(TipoEntidadeRede::Unidade) {
                for (ent, dono) in &donos.unidades_por_dono {
                    if dono.eq_ignore_ascii_case(&ator.pessoa) {
                        permitidas.push((TipoEntidadeRede::Unidade, ent.as_str()));
                    }
                }
            }
            if permitidas.is_empty() {
                return Ok(Vec::new());
            }
            let permitidas_json = serde_json::to_string(
                &permitidas
                    .iter()
                    .map(|(t, r)| ParEntidadeJson {
                        t: tipo_entidade_str(*t),
                        r,
                    })
                    .collect::<Vec<_>>(),
            )
            .map_err(|e| {
                ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    format!("Falha ao serializar filtro de membro: {e}"),
                )
                .com_regra("C11-38")
            })?;

            let sql_rank_membro: &'static str = match consulta.grao {
                GraoUsoRede::Minuto => {
                    "WITH permitidas AS ( \
                         SELECT DISTINCT json_extract(value, '$.t') AS entidade_tipo, \
                                         json_extract(value, '$.r') AS entidade_ref \
                           FROM json_each(?3) \
                     ) \
                     SELECT a.entidade_tipo, a.entidade_ref, \
                            TOTAL(CAST(a.bytes_entrada AS REAL) + CAST(a.bytes_saida AS REAL)) AS total_bytes \
                       FROM rede_amostras_minuto a \
                       JOIN permitidas p \
                         ON a.entidade_tipo = p.entidade_tipo \
                        AND ( \
                            (a.entidade_tipo = 'pessoa' AND lower(a.entidade_ref) = lower(p.entidade_ref)) \
                            OR (a.entidade_tipo != 'pessoa' AND a.entidade_ref = p.entidade_ref) \
                        ) \
                      WHERE a.inicio BETWEEN ?1 AND ?2 \
                      GROUP BY a.entidade_tipo, a.entidade_ref \
                      ORDER BY total_bytes DESC, a.entidade_tipo ASC, a.entidade_ref ASC \
                      LIMIT ?4"
                }
                GraoUsoRede::Hora => {
                    "WITH permitidas AS ( \
                         SELECT DISTINCT json_extract(value, '$.t') AS entidade_tipo, \
                                         json_extract(value, '$.r') AS entidade_ref \
                           FROM json_each(?3) \
                     ) \
                     SELECT a.entidade_tipo, a.entidade_ref, \
                            TOTAL(CAST(a.bytes_entrada AS REAL) + CAST(a.bytes_saida AS REAL)) AS total_bytes \
                       FROM rede_amostras_hora a \
                       JOIN permitidas p \
                         ON a.entidade_tipo = p.entidade_tipo \
                        AND ( \
                            (a.entidade_tipo = 'pessoa' AND lower(a.entidade_ref) = lower(p.entidade_ref)) \
                            OR (a.entidade_tipo != 'pessoa' AND a.entidade_ref = p.entidade_ref) \
                        ) \
                      WHERE a.inicio BETWEEN ?1 AND ?2 \
                      GROUP BY a.entidade_tipo, a.entidade_ref \
                      ORDER BY total_bytes DESC, a.entidade_tipo ASC, a.entidade_ref ASC \
                      LIMIT ?4"
                }
                GraoUsoRede::Dia => {
                    "WITH permitidas AS ( \
                         SELECT DISTINCT json_extract(value, '$.t') AS entidade_tipo, \
                                         json_extract(value, '$.r') AS entidade_ref \
                           FROM json_each(?3) \
                     ) \
                     SELECT a.entidade_tipo, a.entidade_ref, \
                            TOTAL(CAST(a.bytes_entrada AS REAL) + CAST(a.bytes_saida AS REAL)) AS total_bytes \
                       FROM rede_amostras_dia a \
                       JOIN permitidas p \
                         ON a.entidade_tipo = p.entidade_tipo \
                        AND ( \
                            (a.entidade_tipo = 'pessoa' AND lower(a.entidade_ref) = lower(p.entidade_ref)) \
                            OR (a.entidade_tipo != 'pessoa' AND a.entidade_ref = p.entidade_ref) \
                        ) \
                      WHERE a.inicio BETWEEN ?1 AND ?2 \
                      GROUP BY a.entidade_tipo, a.entidade_ref \
                      ORDER BY total_bytes DESC, a.entidade_tipo ASC, a.entidade_ref ASC \
                      LIMIT ?4"
                }
            };
            let rows = sqlx::query(sql_rank_membro)
                .bind(consulta.de)
                .bind(consulta.ate)
                .bind(&permitidas_json)
                .bind(lim_i64)
                .fetch_all(&self.pool_eventos)
                .await
                .map_err(|e| mapear_erro_sqlite("consultar_uso.rank.membro", e))?;
            let mut lista = Vec::with_capacity(rows.len());
            for row in rows {
                let tipo_str: String = sqlx::Row::try_get(&row, "entidade_tipo")
                    .map_err(|e| mapear_erro_sqlite("consultar_uso.rank_membro.tipo", e))?;
                let ent_ref: String = sqlx::Row::try_get(&row, "entidade_ref")
                    .map_err(|e| mapear_erro_sqlite("consultar_uso.rank_membro.ref", e))?;
                let tipo = conv_tipo_entidade(tipo_str).map_err(|m| {
                    ErroC11::entrada_invalida(ERRO_ENTRADA_INVALIDA, m).com_regra("C11-40")
                })?;
                lista.push((tipo, ent_ref));
            }
            lista
        };

        // Preservação `C11-10.2` para administrador: garante `interface:<wan>` e `outros` dentro
        // do orçamento `consulta.limite` quando existirem na janela consultada.
        if ator.eh_administrador() && !escolhidas.is_empty() {
            let wan_nome: Option<String> = if consulta.limite >= 2
                && (consulta.por.is_none() || consulta.por == Some(TipoEntidadeRede::Interface))
            {
                let cfg = self.obter_config().await?;
                (!cfg.interface_wan.is_empty()).then_some(cfg.interface_wan)
            } else {
                None
            };

            if let Some(ref wan) = wan_nome
                && !escolhidas
                    .iter()
                    .any(|(t, r)| *t == TipoEntidadeRede::Interface && r == wan)
            {
                let sql_wan: &'static str = match consulta.grao {
                    GraoUsoRede::Minuto => {
                        "SELECT 1 FROM rede_amostras_minuto \
                          WHERE entidade_tipo = 'interface' AND entidade_ref = ?3 \
                            AND inicio BETWEEN ?1 AND ?2 LIMIT 1"
                    }
                    GraoUsoRede::Hora => {
                        "SELECT 1 FROM rede_amostras_hora \
                          WHERE entidade_tipo = 'interface' AND entidade_ref = ?3 \
                            AND inicio BETWEEN ?1 AND ?2 LIMIT 1"
                    }
                    GraoUsoRede::Dia => {
                        "SELECT 1 FROM rede_amostras_dia \
                          WHERE entidade_tipo = 'interface' AND entidade_ref = ?3 \
                            AND inicio BETWEEN ?1 AND ?2 LIMIT 1"
                    }
                };
                let existe_wan: Option<i64> = sqlx::query_scalar(sql_wan)
                    .bind(consulta.de)
                    .bind(consulta.ate)
                    .bind(wan)
                    .fetch_optional(&self.pool_eventos)
                    .await
                    .map_err(|e| mapear_erro_sqlite("consultar_uso.wan", e))?;
                if existe_wan.is_some() {
                    if escolhidas.len() >= consulta.limite {
                        if let Some(pos) = escolhidas
                            .iter()
                            .rposition(|(t, _)| *t != TipoEntidadeRede::Outros)
                        {
                            escolhidas[pos] = (TipoEntidadeRede::Interface, wan.clone());
                        }
                    } else {
                        escolhidas.push((TipoEntidadeRede::Interface, wan.clone()));
                    }
                }
            }

            let preservar_outros = (consulta.por.is_none() && consulta.limite >= 3)
                || (consulta.por == Some(TipoEntidadeRede::Outros) && consulta.limite >= 2);
            if preservar_outros
                && !escolhidas
                    .iter()
                    .any(|(t, _)| *t == TipoEntidadeRede::Outros)
            {
                let sql_outros: &'static str = match consulta.grao {
                    GraoUsoRede::Minuto => {
                        "SELECT entidade_ref FROM rede_amostras_minuto \
                          WHERE entidade_tipo = 'outros' AND inicio BETWEEN ?1 AND ?2 \
                          ORDER BY entidade_ref ASC LIMIT 1"
                    }
                    GraoUsoRede::Hora => {
                        "SELECT entidade_ref FROM rede_amostras_hora \
                          WHERE entidade_tipo = 'outros' AND inicio BETWEEN ?1 AND ?2 \
                          ORDER BY entidade_ref ASC LIMIT 1"
                    }
                    GraoUsoRede::Dia => {
                        "SELECT entidade_ref FROM rede_amostras_dia \
                          WHERE entidade_tipo = 'outros' AND inicio BETWEEN ?1 AND ?2 \
                          ORDER BY entidade_ref ASC LIMIT 1"
                    }
                };
                let outros_ref: Option<String> = sqlx::query_scalar(sql_outros)
                    .bind(consulta.de)
                    .bind(consulta.ate)
                    .fetch_optional(&self.pool_eventos)
                    .await
                    .map_err(|e| mapear_erro_sqlite("consultar_uso.outros", e))?;
                if let Some(ref_o) = outros_ref {
                    if escolhidas.len() >= consulta.limite {
                        if let Some(pos) = escolhidas.iter().rposition(|(t, r)| {
                            *t != TipoEntidadeRede::Outros
                                && !(wan_nome.as_deref() == Some(r.as_str())
                                    && *t == TipoEntidadeRede::Interface)
                        }) {
                            escolhidas[pos] = (TipoEntidadeRede::Outros, ref_o);
                        }
                    } else {
                        escolhidas.push((TipoEntidadeRede::Outros, ref_o));
                    }
                }
            }
        }

        if escolhidas.is_empty() {
            return Ok(Vec::new());
        }

        // Passo 2: busca a série temporal completa apenas para as entidades escolhidas (via
        // `idx_rede_amostras_*_ent`), sem nunca truncar silenciosamente horas recentes.
        let escolhidas_json = serde_json::to_string(
            &escolhidas
                .iter()
                .map(|(t, r)| ParEntidadeJson {
                    t: tipo_entidade_str(*t),
                    r: r.as_str(),
                })
                .collect::<Vec<_>>(),
        )
        .map_err(|e| {
            ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                format!("Falha ao serializar entidades escolhidas: {e}"),
            )
            .com_regra("C11-38")
        })?;

        let sql_series: &'static str = match consulta.grao {
            GraoUsoRede::Minuto => {
                "WITH escolhidas AS ( \
                     SELECT DISTINCT json_extract(value, '$.t') AS entidade_tipo, \
                                     json_extract(value, '$.r') AS entidade_ref \
                       FROM json_each(?3) \
                 ) \
                 SELECT a.inicio, a.entidade_tipo, a.entidade_ref, \
                        a.bytes_entrada, a.bytes_saida, a.inclui_laco \
                   FROM rede_amostras_minuto a \
                   JOIN escolhidas e \
                     ON a.entidade_tipo = e.entidade_tipo \
                    AND a.entidade_ref = e.entidade_ref \
                  WHERE a.inicio BETWEEN ?1 AND ?2 \
                  ORDER BY a.inicio ASC, a.entidade_tipo ASC, a.entidade_ref ASC \
                  LIMIT ?4"
            }
            GraoUsoRede::Hora => {
                "WITH escolhidas AS ( \
                     SELECT DISTINCT json_extract(value, '$.t') AS entidade_tipo, \
                                     json_extract(value, '$.r') AS entidade_ref \
                       FROM json_each(?3) \
                 ) \
                 SELECT a.inicio, a.entidade_tipo, a.entidade_ref, \
                        a.bytes_entrada, a.bytes_saida, a.inclui_laco \
                   FROM rede_amostras_hora a \
                   JOIN escolhidas e \
                     ON a.entidade_tipo = e.entidade_tipo \
                    AND a.entidade_ref = e.entidade_ref \
                  WHERE a.inicio BETWEEN ?1 AND ?2 \
                  ORDER BY a.inicio ASC, a.entidade_tipo ASC, a.entidade_ref ASC \
                  LIMIT ?4"
            }
            GraoUsoRede::Dia => {
                "WITH escolhidas AS ( \
                     SELECT DISTINCT json_extract(value, '$.t') AS entidade_tipo, \
                                     json_extract(value, '$.r') AS entidade_ref \
                       FROM json_each(?3) \
                 ) \
                 SELECT a.inicio, a.entidade_tipo, a.entidade_ref, \
                        a.bytes_entrada, a.bytes_saida, a.inclui_laco \
                   FROM rede_amostras_dia a \
                   JOIN escolhidas e \
                     ON a.entidade_tipo = e.entidade_tipo \
                    AND a.entidade_ref = e.entidade_ref \
                  WHERE a.inicio BETWEEN ?1 AND ?2 \
                  ORDER BY a.inicio ASC, a.entidade_tipo ASC, a.entidade_ref ASC \
                  LIMIT ?4"
            }
        };

        let linhas = sqlx::query_as::<_, LinhaAmostraTrafego>(sql_series)
            .bind(consulta.de)
            .bind(consulta.ate)
            .bind(&escolhidas_json)
            .bind(MAX_LINHAS_SERIES_CONSULTA_USO + 1)
            .fetch_all(&self.pool_eventos)
            .await
            .map_err(|e| mapear_erro_sqlite("consultar_uso.series", e))?;

        if (linhas.len() as i64) > MAX_LINHAS_SERIES_CONSULTA_USO {
            return Err(ErroC11::entrada_invalida(
                ERRO_JANELA_INVALIDA,
                "Volume de pontos na janela excede o teto de segurança da consulta.",
            )
            .com_regra("C11-38"));
        }

        let mut agrupadas: BTreeMap<(TipoEntidadeRede, String), SerieUsoRede> = BTreeMap::new();
        for l in linhas {
            let chave = (l.entidade_tipo, l.entidade_ref.clone());
            let serie = agrupadas.entry(chave).or_insert_with(|| SerieUsoRede {
                entidade_tipo: l.entidade_tipo,
                entidade_ref: l.entidade_ref,
                inclui_laco: l.inclui_laco,
                pontos: Vec::new(),
            });
            serie.inclui_laco |= l.inclui_laco;
            serie
                .pontos
                .push((l.inicio, l.bytes_entrada, l.bytes_saida));
        }

        let mut series: Vec<SerieUsoRede> = agrupadas.into_values().collect();
        series = filtrar_uso_para_ator(ator, series, donos)?;

        // Ordena por volume total exato (`u128`) decrescente.
        series.sort_by(|a, b| {
            let tot_a = a.pontos.iter().fold(0u128, |acc, &(_, e, s)| {
                acc.saturating_add(u128::from(e))
                    .saturating_add(u128::from(s))
            });
            let tot_b = b.pontos.iter().fold(0u128, |acc, &(_, e, s)| {
                acc.saturating_add(u128::from(e))
                    .saturating_add(u128::from(s))
            });
            tot_b
                .cmp(&tot_a)
                .then_with(|| a.entidade_tipo.cmp(&b.entidade_tipo))
                .then_with(|| a.entidade_ref.cmp(&b.entidade_ref))
        });
        series.truncate(consulta.limite);
        Ok(series)
    }

    /// Consolida de forma **idempotente** exatamente 1 janela de hora
    /// (`[inicio_hora, inicio_hora + 3600)`) de `rede_amostras_minuto` para `rede_amostras_hora`,
    /// substituindo atomicamente o balde destino (rodar `2×` nunca soma/dobra valores nem excede
    /// cardinalidade, `C11-10.1`, `C11-10.2`).
    pub async fn agregar_minuto_para_hora(
        &self,
        ts_hora_s: i64,
        interface_wan: Option<&str>,
    ) -> Result<usize, ErroC11> {
        let inicio_hora = alinhar_balde_utc(ts_hora_s, GraoUsoRede::Hora)?;
        let fim_hora = inicio_hora.saturating_add(3_600);
        tx_imediata!(&self.pool_eventos, |conn| {
            let linhas = sqlx::query_as::<_, LinhaAmostraTrafego>(
                "SELECT inicio, entidade_tipo, entidade_ref, bytes_entrada, bytes_saida, inclui_laco \
                 FROM rede_amostras_minuto \
                 WHERE inicio >= ?1 AND inicio < ?2 \
                 ORDER BY inicio ASC \
                 LIMIT ?3",
            )
            .bind(inicio_hora)
            .bind(fim_hora)
            .bind(MAX_LINHAS_CONSULTA_USO)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("agregar_minuto_para_hora.ler", e))?;

            if linhas.is_empty() {
                return Ok(0);
            }
            let agregadas = consolidar_amostras_saturadas(linhas);
            let reduzidas =
                aplicar_cardinalidade_balde(GraoUsoRede::Hora, interface_wan, agregadas);

            sqlx::query("DELETE FROM rede_amostras_hora WHERE inicio = ?1")
                .bind(inicio_hora)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("agregar_minuto_para_hora.limpar", e))?;

            for a in &reduzidas {
                sqlx::query(
                    "INSERT INTO rede_amostras_hora \
                        (inicio, entidade_tipo, entidade_ref, bytes_entrada, bytes_saida, inclui_laco) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .bind(inicio_hora)
                .bind(tipo_entidade_str(a.entidade_tipo))
                .bind(&a.entidade_ref)
                .bind(u64_para_i64_saturado(a.bytes_entrada))
                .bind(u64_para_i64_saturado(a.bytes_saida))
                .bind(i64::from(a.inclui_laco))
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("agregar_minuto_para_hora.inserir", e))?;
            }
            Ok(reduzidas.len())
        })
    }

    /// Consolida de forma **idempotente** exatamente 1 janela de dia
    /// (`[inicio_dia, inicio_dia + 86400)`) de `rede_amostras_hora` para `rede_amostras_dia`,
    /// substituindo atomicamente o balde destino (rodar `2×` nunca soma/dobra valores nem excede
    /// cardinalidade, `C11-10.1`, `C11-10.2`).
    pub async fn agregar_hora_para_dia(
        &self,
        ts_dia_s: i64,
        interface_wan: Option<&str>,
    ) -> Result<usize, ErroC11> {
        let inicio_dia = alinhar_balde_utc(ts_dia_s, GraoUsoRede::Dia)?;
        let fim_dia = inicio_dia.saturating_add(86_400);
        tx_imediata!(&self.pool_eventos, |conn| {
            let linhas = sqlx::query_as::<_, LinhaAmostraTrafego>(
                "SELECT inicio, entidade_tipo, entidade_ref, bytes_entrada, bytes_saida, inclui_laco \
                 FROM rede_amostras_hora \
                 WHERE inicio >= ?1 AND inicio < ?2 \
                 ORDER BY inicio ASC \
                 LIMIT ?3",
            )
            .bind(inicio_dia)
            .bind(fim_dia)
            .bind(MAX_LINHAS_CONSULTA_USO)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlite("agregar_hora_para_dia.ler", e))?;

            if linhas.is_empty() {
                return Ok(0);
            }
            let agregadas = consolidar_amostras_saturadas(linhas);
            let reduzidas = aplicar_cardinalidade_balde(GraoUsoRede::Dia, interface_wan, agregadas);

            sqlx::query("DELETE FROM rede_amostras_dia WHERE inicio = ?1")
                .bind(inicio_dia)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("agregar_hora_para_dia.limpar", e))?;

            for a in &reduzidas {
                sqlx::query(
                    "INSERT INTO rede_amostras_dia \
                        (inicio, entidade_tipo, entidade_ref, bytes_entrada, bytes_saida, inclui_laco) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .bind(inicio_dia)
                .bind(tipo_entidade_str(a.entidade_tipo))
                .bind(&a.entidade_ref)
                .bind(u64_para_i64_saturado(a.bytes_entrada))
                .bind(u64_para_i64_saturado(a.bytes_saida))
                .bind(i64::from(a.inclui_laco))
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("agregar_hora_para_dia.inserir", e))?;
            }
            Ok(reduzidas.len())
        })
    }

    /// Limpa amostras fora da janela de retenção (`48 h` minuto, `90 d` hora, `400 d` dia) pela
    /// chave primária `inicio`, em lote estritamente limitado a `<= 5.000` linhas (`C11-10.3`).
    pub async fn limpar_amostras_expiradas(
        &self,
        grao: GraoUsoRede,
        agora_s: i64,
        lote_max: usize,
    ) -> Result<u64, ErroC11> {
        let limite = i64::try_from(lote_max.clamp(1, LIMPEZA_LOTE_MAX_LINHAS))
            .unwrap_or(LIMPEZA_LOTE_MAX_LINHAS as i64);
        let retencao_s = match grao {
            GraoUsoRede::Minuto => JANELA_USO_MINUTO_MAX_S,
            GraoUsoRede::Hora => JANELA_USO_HORA_MAX_S,
            GraoUsoRede::Dia => JANELA_USO_DIA_MAX_S,
        };
        let corte = agora_s.saturating_sub(retencao_s).max(0);
        let sql_del: &'static str = match grao {
            GraoUsoRede::Minuto => {
                "DELETE FROM rede_amostras_minuto \
                  WHERE (inicio, entidade_tipo, entidade_ref) IN ( \
                      SELECT inicio, entidade_tipo, entidade_ref \
                        FROM rede_amostras_minuto \
                       WHERE inicio < ?1 \
                       ORDER BY inicio ASC \
                       LIMIT ?2 \
                  )"
            }
            GraoUsoRede::Hora => {
                "DELETE FROM rede_amostras_hora \
                  WHERE (inicio, entidade_tipo, entidade_ref) IN ( \
                      SELECT inicio, entidade_tipo, entidade_ref \
                        FROM rede_amostras_hora \
                       WHERE inicio < ?1 \
                       ORDER BY inicio ASC \
                       LIMIT ?2 \
                  )"
            }
            GraoUsoRede::Dia => {
                "DELETE FROM rede_amostras_dia \
                  WHERE (inicio, entidade_tipo, entidade_ref) IN ( \
                      SELECT inicio, entidade_tipo, entidade_ref \
                        FROM rede_amostras_dia \
                       WHERE inicio < ?1 \
                       ORDER BY inicio ASC \
                       LIMIT ?2 \
                  )"
            }
        };

        tx_imediata!(&self.pool_eventos, |conn| {
            let res = sqlx::query(sql_del)
                .bind(corte)
                .bind(limite)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("limpar_amostras_expiradas", e))?;
            Ok(res.rows_affected())
        })
    }

    /// Soma `(bytes_entrada, bytes_saida)` da interface WAN em `rede_amostras_hora` no intervalo
    /// `[inicio_em, fim_em)` usando o índice `idx_rede_amostras_hora_entidade` e aritmética saturada
    /// (zero overflow, alimentando `avaliar_cota_mensal` de `C11-12`).
    pub async fn somar_consumo_wan_horas(
        &self,
        interface_wan: &str,
        inicio_em: i64,
        fim_em: i64,
    ) -> Result<(u64, u64), ErroC11> {
        validar_interface_rede(interface_wan)?;
        if inicio_em < 0 || fim_em < inicio_em {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Intervalo inválido para soma de consumo WAN.",
            )
            .com_regra("C11-12.2"));
        }
        let linhas = sqlx::query_as::<_, LinhaAmostraTrafego>(
            "SELECT inicio, entidade_tipo, entidade_ref, bytes_entrada, bytes_saida, inclui_laco \
             FROM rede_amostras_hora \
             WHERE entidade_tipo = 'interface' \
               AND entidade_ref = ?1 \
               AND inicio >= ?2 AND inicio < ?3 \
             ORDER BY inicio ASC \
             LIMIT 2160",
        )
        .bind(interface_wan)
        .bind(inicio_em)
        .bind(fim_em)
        .fetch_all(&self.pool_eventos)
        .await
        .map_err(|e| mapear_erro_sqlite("somar_consumo_wan_horas", e))?;

        let mut total_ent = 0u64;
        let mut total_sai = 0u64;
        for l in linhas {
            total_ent = total_ent.saturating_add(l.bytes_entrada);
            total_sai = total_sai.saturating_add(l.bytes_saida);
        }
        Ok((total_ent, total_sai))
    }

    /// Registra uma nova rodada de auditoria de exposição em `eventos.db::rede_exposicao_hist`,
    /// calculando o diff contra a rodada anterior (`C11-32`, `C11-34`).
    pub async fn registrar_auditoria_exposicao(
        &self,
        verificado_em: i64,
        itens: &[ItemExposicao],
    ) -> Result<DiffExposicao, ErroC11> {
        for item in itens {
            if item.item_chave.len() < 3
                || item.item_chave.len() > 200
                || contem_controle(&item.item_chave)
            {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "item_chave de exposição deve ter entre 3 e 200 bytes sem controle.",
                )
                .com_regra("C11-40"));
            }
        }

        tx_imediata!(&self.pool_eventos, |conn| {
            let ultimo_ts: Option<i64> =
                sqlx::query_scalar("SELECT MAX(verificado_em) FROM rede_exposicao_hist")
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlite("exposicao.ultimo_ts", e))?;

            let anteriores: Vec<ItemExposicao> = match ultimo_ts {
                Some(ts) => sqlx::query_as::<_, LinhaExposicaoHist>(
                    "SELECT id, verificado_em, item_chave, situacao, novo \
                     FROM rede_exposicao_hist \
                     WHERE verificado_em = ?1 \
                     ORDER BY id ASC LIMIT 2000",
                )
                .bind(ts)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("exposicao.anteriores", e))?
                .into_iter()
                .map(|r| ItemExposicao {
                    item_chave: r.item_chave,
                    situacao: r.situacao,
                })
                .collect(),
                None => Vec::new(),
            };

            let diff = calcular_diff_exposicao(&anteriores, itens);
            let novos_chaves: std::collections::BTreeSet<&str> = diff
                .itens_novos_expostos
                .iter()
                .map(|i| i.item_chave.as_str())
                .collect();

            for item in itens {
                let eh_novo = novos_chaves.contains(item.item_chave.as_str());
                sqlx::query(
                    "INSERT INTO rede_exposicao_hist (verificado_em, item_chave, situacao, novo) \
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .bind(verificado_em)
                .bind(&item.item_chave)
                .bind(situacao_exposicao_str(item.situacao))
                .bind(i64::from(eh_novo))
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlite("exposicao.insert", e))?;
            }

            Ok(diff)
        })
    }

    /// Retorna o carimbo e os itens da última auditoria de exposição em `eventos.db`.
    pub async fn listar_ultima_exposicao(
        &self,
    ) -> Result<(Option<i64>, Vec<LinhaExposicaoHist>), ErroC11> {
        let ultimo_ts: Option<i64> =
            sqlx::query_scalar("SELECT MAX(verificado_em) FROM rede_exposicao_hist")
                .fetch_one(&self.pool_eventos)
                .await
                .map_err(|e| mapear_erro_sqlite("listar_ultima_exposicao.ts", e))?;
        let Some(ts) = ultimo_ts else {
            return Ok((None, Vec::new()));
        };
        let itens = sqlx::query_as::<_, LinhaExposicaoHist>(
            "SELECT id, verificado_em, item_chave, situacao, novo \
             FROM rede_exposicao_hist \
             WHERE verificado_em = ?1 \
             ORDER BY id ASC LIMIT 2000",
        )
        .bind(ts)
        .fetch_all(&self.pool_eventos)
        .await
        .map_err(|e| mapear_erro_sqlite("listar_ultima_exposicao.itens", e))?;
        Ok((Some(ts), itens))
    }
}

fn consolidar_amostras_saturadas(linhas: Vec<LinhaAmostraTrafego>) -> Vec<AmostraBalde> {
    let mut mapa: BTreeMap<(TipoEntidadeRede, String), AmostraBalde> = BTreeMap::new();
    for l in linhas {
        let chave = (l.entidade_tipo, l.entidade_ref.clone());
        let acc = mapa.entry(chave).or_insert_with(|| AmostraBalde {
            entidade_tipo: l.entidade_tipo,
            entidade_ref: l.entidade_ref,
            bytes_entrada: 0,
            bytes_saida: 0,
            inclui_laco: false,
        });
        acc.bytes_entrada = acc.bytes_entrada.saturating_add(l.bytes_entrada);
        acc.bytes_saida = acc.bytes_saida.saturating_add(l.bytes_saida);
        acc.inclui_laco |= l.inclui_laco;
    }
    mapa.into_values().collect()
}
