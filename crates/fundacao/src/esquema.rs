//! Esquema de dados e split de bancos SQLite (`nucleo.db`, `eventos.db`, `busca.db`),
//! migrações numeradas `sqlx` e migração compatível a partir de bancos `user_version >= 45`.
//!
//! - `nucleo.db` (versão 59): 198 tabelas transacionais de estado operacional. Até a v50, 110 (40
//!   base v46 + `webhook_fontes`, `eventos_chaves` e `gatilho_regras` da v47 + `areas` e
//!   `areas_membros` reconstruídas na forma canônica do Caderno 3 na v49 + demais 23 tabelas do
//!   Caderno 3 + `idempotencia_http`, `uploads_sessoes`, `bilhetes_app`, `push_inscricoes`,
//!   `push_preferencias`, `estados_leitura`, `eventos_outbox` e 11 tabelas operacionais `servico_*`
//!   do banco único N2c-0 + tabelas do Caderno 10 e Caderno 6 §6.1.B/C de contas de agentes, cotas,
//!   restrições de modelo e esperas de limite da v50); a migração consolidada dos cadernos de
//!   backend soma as 55 tabelas próprias de C3, C4, C6, C11, C7 e C5 (e `uploads_sessoes.ultimo_patch_em`),
//!   sem `pessoa_identidades`, sem tabelas do roteador (`coletas`, `envios`) e sem triggers FTS cross-DB.
//!   A v52 soma `prompts_prontos` (CADERNO-5 `C5-34.4`) e os seus 2 índices. A v54 (A-3a; a 053 ficou
//!   buraco) não cria tabela nem gatilho: dá área (`area_id`) a `drive_arquivos`, `wiki_projetos` e
//!   `memorias`, com um índice em cada, e põe o dado antigo na área padrão. A v55 soma as 8 tabelas
//!   dos Servidores Remotos SSH (CADERNO-13 `C13-33`). A v57 (a 056 é dos índices da S2-WIRE) soma as
//!   11 tabelas dos Clientes Nativos (CADERNO-9, promovidas da crate `clientes-nativos`), os seus
//!   índices e gatilhos de invariantes; os uploads ficam nas colunas oficiais de `uploads_sessoes` (051).
//!   A v58 soma a atestação da chave do aparelho (`aparelhos_atestacao_desafios`, `aparelhos_atestacoes`)
//!   e a origem de cada pedido de pareamento (`aparelhos_pareamento_origens`), do CADERNO-9. A v59 soma
//!   as 10 tabelas e os 33 gatilhos de instalação e atualização assinada do CADERNO-8 (P11). A v60
//!   soma `aparelhos_atestacoes.seriais_cadeia` e o gatilho que a deixa imutável.
//! - `eventos.db` (versão 11): trilha append-only (`eventos`, `registro`, `sessao_eventos`,
//!   `webhook_entregas`, `webhook_dedup`, da v3 `eventos_consumo`, `eventos_consumo_meta` e
//!   `push_entregas`, da v4 `agentes_contas_auditoria` e, da consolidada dos cadernos, as 10 trilhas
//!   próprias de C6, C11, C7 e C5; a v6 recria `auditoria_c5` com a purga de 365 dias permitida e as
//!   categorias `prompt` e `catalogo`; a v8 soma `servidores_ssh_sondas_hist` e `servidores_ssh_auditoria`
//!   do CADERNO-13; a v9 (a 007 ficou buraco) soma `eventos_seguranca_aparelhos` do CADERNO-9 e os
//!   gatilhos append-only de `push_entregas` e de UPDATE em `eventos_consumo`; a v10 recria
//!   `eventos_seguranca_aparelhos` com os tipos da atestação; a v11 soma `atualizacao_auditoria_ext` e
//!   `atualizacao_sondas_saude` do CADERNO-8), isolada para não disputar trava de escrita com o estado
//!   transacional.
//! - `busca.db` (versão 1): índices FTS5 reconstruíveis (`memorias_fts`, `wiki_paginas_fts`,
//!   `conversas_fts`), mantidos fora do backup de estado.

use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection, SqlitePool};
use sqlx::{Connection, Row};

use crate::banco::{
    Banco, InfoSnapshot, MigracaoSql, abrir_banco_com_migracoes, snapshot_antes_de_migrar,
};
use crate::recusa::Recusa;

pub use crate::banco::{
    ObjetosDaMigracao, assinatura_esquema, assinatura_esquema_pool, normalizar_sql_assinatura,
    objetos_da_migracao,
};

pub const VERSAO_ESQUEMA_LEGADO_MIN: u32 = 45;

// Migração consolidada dos cadernos de backend (C3, C4, C5, C6, C7, C11). O número é provisório
// (arbitrado pela dona do plano): para trocá-lo, mude só este bloco e renomeie os dois arquivos.
macro_rules! arquivo_migracao_cadernos_nucleo {
    () => {
        "051-cadernos-backend.sql"
    };
}
macro_rules! arquivo_migracao_cadernos_eventos {
    () => {
        "005-cadernos-backend.sql"
    };
}
/// Versão (`user_version`) da migração consolidada dos cadernos em `nucleo.db`.
pub const VERSAO_MIGRACAO_CADERNOS_NUCLEO: u32 = 51;
/// Versão (`user_version`) da migração consolidada dos cadernos em `eventos.db`.
pub const VERSAO_MIGRACAO_CADERNOS_EVENTOS: u32 = 5;
pub const NOME_MIGRACAO_CADERNOS_NUCLEO: &str = arquivo_migracao_cadernos_nucleo!();
pub const NOME_MIGRACAO_CADERNOS_EVENTOS: &str = arquivo_migracao_cadernos_eventos!();
pub const SQL_NUCLEO_CADERNOS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_cadernos_nucleo!()
));
pub const SQL_EVENTOS_CADERNOS: &str = include_str!(concat!(
    "../migracoes/eventos/",
    arquivo_migracao_cadernos_eventos!()
));

// Migração dos prompts prontos do CADERNO-5 (`C5-34.4`). O número é o da ordem de pouso: se outra
// migração chegar antes à main com o mesmo número, mude só este bloco e renomeie o arquivo.
macro_rules! arquivo_migracao_prompts_prontos_nucleo {
    () => {
        "052-prompts-prontos.sql"
    };
}
/// Versão (`user_version`) da migração dos prompts prontos (`C5-34.4`) em `nucleo.db`.
pub const VERSAO_MIGRACAO_PROMPTS_PRONTOS_NUCLEO: u32 = 52;
pub const NOME_MIGRACAO_PROMPTS_PRONTOS_NUCLEO: &str = arquivo_migracao_prompts_prontos_nucleo!();
pub const SQL_NUCLEO_PROMPTS_PRONTOS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_prompts_prontos_nucleo!()
));

// Migração da retenção e das categorias de `auditoria_c5` (CADERNO-5 §8.2, `S-38`) em `eventos.db`.
// O número é o da ordem de pouso: se outra migração chegar antes à main com o mesmo número, mude só
// este bloco e renomeie o arquivo.
macro_rules! arquivo_migracao_auditoria_c5_eventos {
    () => {
        "006-auditoria-c5-retencao.sql"
    };
}
/// Versão (`user_version`) da migração da retenção de `auditoria_c5` em `eventos.db`.
pub const VERSAO_MIGRACAO_AUDITORIA_C5_EVENTOS: u32 = 6;
pub const NOME_MIGRACAO_AUDITORIA_C5_EVENTOS: &str = arquivo_migracao_auditoria_c5_eventos!();
pub const SQL_EVENTOS_AUDITORIA_C5: &str = include_str!(concat!(
    "../migracoes/eventos/",
    arquivo_migracao_auditoria_c5_eventos!()
));

// Migração da área no domínio de Drive, Wiki e Memórias (A-3a;, "A-3 opção b").
// Numeração final: `052` de prompts prontos, `054` esta, `055` dos Servidores
// Remotos SSH (S2-WIRE), `056` dos índices da S2-WIRE e `057` da M1-WIRE. A `053` ficou buraco
// permanente: nada no executor exige número consecutivo, só crescente. Se o número mudar, mude só
// este bloco e renomeie o arquivo.
macro_rules! arquivo_migracao_areas_dominio_nucleo {
    () => {
        "054-areas-dominio.sql"
    };
}
/// Versão (`user_version`) da migração de área no domínio (A-3a) em `nucleo.db`.
pub const VERSAO_MIGRACAO_AREAS_DOMINIO_NUCLEO: u32 = 54;
pub const NOME_MIGRACAO_AREAS_DOMINIO_NUCLEO: &str = arquivo_migracao_areas_dominio_nucleo!();
pub const SQL_NUCLEO_AREAS_DOMINIO: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_areas_dominio_nucleo!()
));

/// Parte de dados da migração de áreas (o fim do arquivo `054`, texto idêntico; há teste que
/// confere): a linha de Drive, Wiki ou Memórias sem área vai para a área padrão (a expressão de
/// `nucleo_arquivos_eventos::drive::SQL_AREA_PADRAO`); a que já tem área fica como está. Roda também
/// na ADOÇÃO: banco que já estava na forma da 054 com a versão anterior (as colunas e
/// os índices presentes, linhas ainda sem área) ganha a área certa em vez de ficar nulo.
pub const SQL_NUCLEO_AREAS_DOMINIO_BACKFILL: &str = concat!(
    "UPDATE drive_arquivos SET area_id = COALESCE((SELECT id FROM areas WHERE id = 'trabalho' AND arquivada = 0), (SELECT id FROM areas WHERE arquivada = 0 ORDER BY criado_em, id LIMIT 1)) WHERE area_id IS NULL;\n",
    "UPDATE wiki_projetos SET area_id = COALESCE((SELECT id FROM areas WHERE id = 'trabalho' AND arquivada = 0), (SELECT id FROM areas WHERE arquivada = 0 ORDER BY criado_em, id LIMIT 1)) WHERE area_id IS NULL;\n",
    "UPDATE memorias SET area_id = COALESCE((SELECT id FROM areas WHERE id = 'trabalho' AND arquivada = 0), (SELECT id FROM areas WHERE arquivada = 0 ORDER BY criado_em, id LIMIT 1)) WHERE area_id IS NULL;"
);

/// SQL que o executor roda, na mesma transação que grava a versão, quando ADOTA a migração `nome`
/// (guarda de forma: o banco já tem todos os objetos dela). Só a de áreas tem parte de dados; as
/// demais adotam gravando só a versão.
pub fn sql_de_adocao(nome: &str) -> &'static str {
    if nome == NOME_MIGRACAO_AREAS_DOMINIO_NUCLEO {
        SQL_NUCLEO_AREAS_DOMINIO_BACKFILL
    } else {
        ""
    }
}

// Migrações dos Servidores Remotos SSH (CADERNO-13 v1.1, fatia S2-WIRE). Número pela ordem de pouso
// = ordem de merge (numeração final): núcleo 054 da A-3a, 056 dos índices e 057 da M1-WIRE;
// `eventos.db` 009 da M1-WIRE.
// Se a numeração mudar de novo, troque só estes dois blocos e renomeie os arquivos.
macro_rules! arquivo_migracao_servidores_nucleo {
    () => {
        "055-servidores-remotos-ssh.sql"
    };
}
macro_rules! arquivo_migracao_servidores_eventos {
    () => {
        "008-servidores-remotos-telemetria.sql"
    };
}
/// Versão (`user_version`) da migração dos Servidores Remotos SSH em `nucleo.db` (`C13-02.4`).
pub const VERSAO_MIGRACAO_SERVIDORES_NUCLEO: u32 = 55;
/// Versão (`user_version`) da migração das trilhas dos Servidores Remotos SSH em `eventos.db`.
pub const VERSAO_MIGRACAO_SERVIDORES_EVENTOS: u32 = 8;
pub const NOME_MIGRACAO_SERVIDORES_NUCLEO: &str = arquivo_migracao_servidores_nucleo!();
pub const NOME_MIGRACAO_SERVIDORES_EVENTOS: &str = arquivo_migracao_servidores_eventos!();
pub const SQL_NUCLEO_SERVIDORES: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_servidores_nucleo!()
));
pub const SQL_EVENTOS_SERVIDORES: &str = include_str!(concat!(
    "../migracoes/eventos/",
    arquivo_migracao_servidores_eventos!()
));

// Índices do agendador e de rotina por conversa (o R2-2 da S2-WIRE). Só
// `CREATE INDEX IF NOT EXISTS`, nenhuma tabela muda. Numeração: 053 buraco permanente, 054 A-3a,
// 055 S2-WIRE, esta 056, M1-WIRE 057 (eventos 009). Se o número mudar, troque só este bloco e
// renomeie o arquivo.
macro_rules! arquivo_migracao_indices_nucleo {
    () => {
        "056-indices-agendador-e-rotinas.sql"
    };
}
/// Versão (`user_version`) da migração de índices do agendador e das rotinas em `nucleo.db`.
pub const VERSAO_MIGRACAO_INDICES_NUCLEO: u32 = 56;
pub const NOME_MIGRACAO_INDICES_NUCLEO: &str = arquivo_migracao_indices_nucleo!();
pub const SQL_NUCLEO_INDICES: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_indices_nucleo!()
));

// Migração dos Clientes Nativos (CADERNO-9, M1-WIRE-0): tabelas, índices e gatilhos que moravam na
// crate `clientes-nativos` (lá numeradas 052 e 005). Numeração final: 057 / 009, no fim da
// lista. O executor só aplica `versao > user_version`, então número menor que a última já pousada
// seria pulado em banco existente; 053 e 007 ficaram buracos. Se mudar, troque só este bloco e
// renomeie os dois arquivos.
macro_rules! arquivo_migracao_clientes_nativos_nucleo {
    () => {
        "057-clientes-nativos.sql"
    };
}
macro_rules! arquivo_migracao_clientes_nativos_eventos {
    () => {
        "009-clientes-nativos-seguranca.sql"
    };
}
/// Versão (`user_version`) da migração dos Clientes Nativos (CADERNO-9) em `nucleo.db`.
pub const VERSAO_MIGRACAO_CLIENTES_NATIVOS_NUCLEO: u32 = 57;
/// Versão (`user_version`) da trilha de segurança dos Clientes Nativos (CADERNO-9) em `eventos.db`.
pub const VERSAO_MIGRACAO_CLIENTES_NATIVOS_EVENTOS: u32 = 9;
pub const NOME_MIGRACAO_CLIENTES_NATIVOS_NUCLEO: &str = arquivo_migracao_clientes_nativos_nucleo!();
pub const NOME_MIGRACAO_CLIENTES_NATIVOS_EVENTOS: &str =
    arquivo_migracao_clientes_nativos_eventos!();
pub const SQL_NUCLEO_CLIENTES_NATIVOS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_clientes_nativos_nucleo!()
));
pub const SQL_EVENTOS_CLIENTES_NATIVOS: &str = include_str!(concat!(
    "../migracoes/eventos/",
    arquivo_migracao_clientes_nativos_eventos!()
));

// Atestação da chave do aparelho e tetos do pareamento (CADERNO-9 CM-27, CM-9.3, CM-7.2; M1-WIRE-1b-b1):
// núcleo 058 (`aparelhos_atestacao_desafios`, `aparelhos_atestacoes`, `aparelhos_pareamento_origens`)
// e eventos 010 (CHECK de `eventos_seguranca_aparelhos` com os tipos da atestação, tabela recriada
// na forma da 006). Ficam no fim da lista: o executor só aplica `versao > user_version`. Se o número
// mudar, troque só este bloco e renomeie os dois arquivos.
macro_rules! arquivo_migracao_atestacao_nucleo {
    () => {
        "058-clientes-nativos-atestacao.sql"
    };
}
macro_rules! arquivo_migracao_atestacao_eventos {
    () => {
        "010-clientes-nativos-atestacao.sql"
    };
}
/// Versão (`user_version`) da migração da atestação de aparelho (CADERNO-9) em `nucleo.db`.
pub const VERSAO_MIGRACAO_ATESTACAO_NUCLEO: u32 = 58;
/// Versão (`user_version`) dos tipos de evento da atestação (CADERNO-9) em `eventos.db`.
pub const VERSAO_MIGRACAO_ATESTACAO_EVENTOS: u32 = 10;
pub const NOME_MIGRACAO_ATESTACAO_NUCLEO: &str = arquivo_migracao_atestacao_nucleo!();
pub const NOME_MIGRACAO_ATESTACAO_EVENTOS: &str = arquivo_migracao_atestacao_eventos!();
pub const SQL_NUCLEO_ATESTACAO: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_atestacao_nucleo!()
));
pub const SQL_EVENTOS_ATESTACAO: &str = include_str!(concat!(
    "../migracoes/eventos/",
    arquivo_migracao_atestacao_eventos!()
));

// Instalação e atualização assinada (CADERNO-8 P11, C8-26; fatia B3 da onda das ações): núcleo 059
// (as 10 tabelas e os 33 gatilhos do P11: `instalacao_estado`, `atualizacao_*`, `infra_receitas_execucoes`,
// `endereco_trocas`, `clis_instaladas`, `diagnostico_exportacoes`) e eventos 011
// (`atualizacao_auditoria_ext`, `atualizacao_sondas_saude`). São a 053 / 006 que o P11 reservou e que
// nunca entraram (a 053 é buraco permanente e a 006 oficial é a do C5). Ficam no fim da lista: o
// executor só aplica `versao > user_version`. Se o número mudar, troque só este bloco e renomeie os
// dois arquivos.
macro_rules! arquivo_migracao_instalacao_nucleo {
    () => {
        "059-instalacao-atualizacao-p11.sql"
    };
}
macro_rules! arquivo_migracao_instalacao_eventos {
    () => {
        "011-atualizacao-auditoria-sondas.sql"
    };
}
/// Versão (`user_version`) da migração de instalação e atualização (CADERNO-8 P11) em `nucleo.db`.
pub const VERSAO_MIGRACAO_INSTALACAO_NUCLEO: u32 = 59;
/// Versão (`user_version`) da trilha de atualização e das sondas de saúde (CADERNO-8 P11) em `eventos.db`.
pub const VERSAO_MIGRACAO_INSTALACAO_EVENTOS: u32 = 11;
pub const NOME_MIGRACAO_INSTALACAO_NUCLEO: &str = arquivo_migracao_instalacao_nucleo!();
pub const NOME_MIGRACAO_INSTALACAO_EVENTOS: &str = arquivo_migracao_instalacao_eventos!();
pub const SQL_NUCLEO_INSTALACAO: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_instalacao_nucleo!()
));
pub const SQL_EVENTOS_INSTALACAO: &str = include_str!(concat!(
    "../migracoes/eventos/",
    arquivo_migracao_instalacao_eventos!()
));

// Séries da cadeia da atestação do aparelho (CADERNO-9 CM-27; M1(b) do parecer R1 da atestação
// Android): núcleo 060 (número da coordenação), só `ALTER TABLE aparelhos_atestacoes
// ADD COLUMN seriais_cadeia` e o gatilho que a deixa imutável.
macro_rules! arquivo_migracao_atestacao_seriais_nucleo {
    () => {
        "060-aparelhos-atestacoes-seriais.sql"
    };
}
/// Versão (`user_version`) das séries da cadeia da atestação (CADERNO-9) em `nucleo.db`.
pub const VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO: u32 = 60;
pub const NOME_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO: &str =
    arquivo_migracao_atestacao_seriais_nucleo!();
pub const SQL_NUCLEO_ATESTACAO_SERIAIS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_atestacao_seriais_nucleo!()
));

// Distribuição de trabalho entre nós (fatia D3, `docs/distribuicao-entre-nos.md`): núcleo 067
// (`nos_areas`, o vínculo nó × área ligado pelo dono do nó) e 068 (`distribuicao_preferencias`, o
// "Onde roda" de cada pessoa por área). Números da coordenação (061 reservas, 062 D1-WIRE e
// 063..066 plugins têm dono). Se mudarem, troque só este bloco e renomeie os arquivos.
macro_rules! arquivo_migracao_nos_areas_nucleo {
    () => {
        "067-nos-areas.sql"
    };
}
macro_rules! arquivo_migracao_distribuicao_preferencias_nucleo {
    () => {
        "068-distribuicao-preferencias.sql"
    };
}
/// Versão (`user_version`) do vínculo nó × área da distribuição em `nucleo.db`.
pub const VERSAO_MIGRACAO_NOS_AREAS_NUCLEO: u32 = 67;
pub const NOME_MIGRACAO_NOS_AREAS_NUCLEO: &str = arquivo_migracao_nos_areas_nucleo!();
pub const SQL_NUCLEO_NOS_AREAS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_nos_areas_nucleo!()
));
/// Versão (`user_version`) da preferência "Onde roda" em `nucleo.db`.
pub const VERSAO_MIGRACAO_DISTRIBUICAO_PREFERENCIAS_NUCLEO: u32 = 68;
pub const NOME_MIGRACAO_DISTRIBUICAO_PREFERENCIAS_NUCLEO: &str =
    arquivo_migracao_distribuicao_preferencias_nucleo!();
pub const SQL_NUCLEO_DISTRIBUICAO_PREFERENCIAS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_distribuicao_preferencias_nucleo!()
));
// Distribuição entre nós (fatia D4): núcleo 069 (`distribuicao_decisoes`, a auditoria só de
// inserção de cada decisão, projetada em `servico_auditoria_outbox` por gatilho).
macro_rules! arquivo_migracao_distribuicao_decisoes_nucleo {
    () => {
        "069-distribuicao-decisoes.sql"
    };
}
/// Versão (`user_version`) da auditoria de decisões da distribuição em `nucleo.db`.
pub const VERSAO_MIGRACAO_DISTRIBUICAO_DECISOES_NUCLEO: u32 = 69;
pub const NOME_MIGRACAO_DISTRIBUICAO_DECISOES_NUCLEO: &str =
    arquivo_migracao_distribuicao_decisoes_nucleo!();
pub const SQL_NUCLEO_DISTRIBUICAO_DECISOES: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_distribuicao_decisoes_nucleo!()
));
// Contas de IA sem teto fixo (pedido do Leo; número da coordenação): núcleo 074,
// só recria `trg_ag_contas_teto_pessoal` e `trg_ag_contas_teto_time` com teto 1000 por provedor.
// 061–066 e 070–073 têm dono em outros ramos (067–069 já estão aqui): o executor só aplica
// `versao > user_version`, então quem juntar essas depois desta precisa renumerar (ver
// `docs/contas-compartilhadas.md`, "Junção").
macro_rules! arquivo_migracao_contas_tetos_nucleo {
    () => {
        "074-agentes-contas-tetos.sql"
    };
}
/// Versão (`user_version`) do teto de contas de IA em `nucleo.db`.
pub const VERSAO_MIGRACAO_CONTAS_TETOS_NUCLEO: u32 = 74;
pub const NOME_MIGRACAO_CONTAS_TETOS_NUCLEO: &str = arquivo_migracao_contas_tetos_nucleo!();
pub const SQL_NUCLEO_CONTAS_TETOS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_contas_tetos_nucleo!()
));
/// Teto de contas de IA por provedor que a 074 deixa no banco (pessoais por pessoa, e do time).
pub const TETO_BANCO_CONTAS_POR_PROVEDOR: usize = 1000;

// Compartilhar conta de IA pessoal (pedido do Leo; número da coordenação):
// núcleo 075, `agentes_contas_concessoes`, `agentes_contas_tetos_pessoa`, o ramo da concessão em
// `agentes_contas_permissao` e `agentes_contas_mantenedores` sem herdar conta pessoal pelo alcance.
// Não toca objeto da 061 (reservas de modelo): funciona com e sem ela.
macro_rules! arquivo_migracao_contas_concessoes_nucleo {
    () => {
        "075-agentes-contas-concessoes.sql"
    };
}
/// Versão (`user_version`) das concessões de uso de conta de IA em `nucleo.db`.
pub const VERSAO_MIGRACAO_CONTAS_CONCESSOES_NUCLEO: u32 = 75;
pub const NOME_MIGRACAO_CONTAS_CONCESSOES_NUCLEO: &str =
    arquivo_migracao_contas_concessoes_nucleo!();
pub const SQL_NUCLEO_CONTAS_CONCESSOES: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_contas_concessoes_nucleo!()
));

// Rascunhos da extensão do Chrome para a Caixa: núcleo 082 (número da coordenação;
// 061–081 são de outras frentes), só `CREATE TABLE chrome_rascunhos` e dois índices. O executor só
// aplica `versao > user_version`: na junção, a lista tem de ficar crescente antes de banco real subir.
macro_rules! arquivo_migracao_chrome_rascunhos_nucleo {
    () => {
        "082-chrome-rascunhos.sql"
    };
}
/// Versão (`user_version`) dos rascunhos da extensão do Chrome em `nucleo.db`.
pub const VERSAO_MIGRACAO_CHROME_RASCUNHOS_NUCLEO: u32 = 82;
pub const NOME_MIGRACAO_CHROME_RASCUNHOS_NUCLEO: &str = arquivo_migracao_chrome_rascunhos_nucleo!();
pub const SQL_NUCLEO_CHROME_RASCUNHOS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_chrome_rascunhos_nucleo!()
));
// Ações do compartilhamento de conta de IA na auditoria de contas: eventos 012, o próximo livre na
// main (a coordenação, renumera na junção se outro ramo usar o mesmo). Recria
// `agentes_contas_auditoria` com o CHECK de `acao` ampliado (a forma da 010).
macro_rules! arquivo_migracao_contas_concessoes_eventos {
    () => {
        "012-agentes-contas-concessoes-auditoria.sql"
    };
}
/// Versão (`user_version`) das ações de concessão na auditoria de contas em `eventos.db`.
pub const VERSAO_MIGRACAO_CONTAS_CONCESSOES_EVENTOS: u32 = 12;
pub const NOME_MIGRACAO_CONTAS_CONCESSOES_EVENTOS: &str =
    arquivo_migracao_contas_concessoes_eventos!();
pub const SQL_EVENTOS_CONTAS_CONCESSOES: &str = include_str!(concat!(
    "../migracoes/eventos/",
    arquivo_migracao_contas_concessoes_eventos!()
));

// Google Colab GPU/TPU efêmera: trilha append-only `colab_auditoria` em eventos.db.
macro_rules! arquivo_migracao_colab_gpu_eventos {
    () => {
        "013-colab-gpu-auditoria.sql"
    };
}
/// Versão (`user_version`) da auditoria Google Colab em `eventos.db`.
pub const VERSAO_MIGRACAO_COLAB_GPU_EVENTOS: u32 = 13;
pub const NOME_MIGRACAO_COLAB_GPU_EVENTOS: &str = arquivo_migracao_colab_gpu_eventos!();
pub const SQL_EVENTOS_COLAB_GPU: &str = include_str!(concat!(
    "../migracoes/eventos/",
    arquivo_migracao_colab_gpu_eventos!()
));

// Ação `medicao_uso` no CHECK de `agentes_contas_auditoria` em `eventos.db`.
macro_rules! arquivo_migracao_auditoria_medicao_uso_eventos {
    () => {
        "014-agentes-contas-auditoria-medicao-uso.sql"
    };
}
/// Versão (`user_version`) da auditoria com `medicao_uso` em `eventos.db`.
pub const VERSAO_MIGRACAO_AUDITORIA_MEDICAO_USO_EVENTOS: u32 = 14;
pub const NOME_MIGRACAO_AUDITORIA_MEDICAO_USO_EVENTOS: &str =
    arquivo_migracao_auditoria_medicao_uso_eventos!();
pub const SQL_EVENTOS_AUDITORIA_MEDICAO_USO: &str = include_str!(concat!(
    "../migracoes/eventos/",
    arquivo_migracao_auditoria_medicao_uso_eventos!()
));

// Índice composto em `registro(email, acao, em)` para `GET /api/orq/estado` (`aviso-concluida`).
macro_rules! arquivo_migracao_indices_registro_eventos {
    () => {
        "015-indices-registro-estado.sql"
    };
}
/// Versão (`user_version`) com índice `idx_registro_email_acao_em` em `eventos.db`.
pub const VERSAO_MIGRACAO_INDICES_REGISTRO_EVENTOS: u32 = 15;
pub const NOME_MIGRACAO_INDICES_REGISTRO_EVENTOS: &str =
    arquivo_migracao_indices_registro_eventos!();
pub const SQL_EVENTOS_INDICES_REGISTRO: &str = include_str!(concat!(
    "../migracoes/eventos/",
    arquivo_migracao_indices_registro_eventos!()
));

// Índices não-parciais em `eventos_consumo` para eliminar varreduras completas em `equipe.rs`,
// `agentes_limites.rs`, `nucleo_despachante.rs` e `banco.rs`.
macro_rules! arquivo_migracao_indices_eventos_consumo_eventos {
    () => {
        "016-indices-eventos-consumo.sql"
    };
}
/// Versão (`user_version`) com índices completos em `eventos_consumo` em `eventos.db`.
pub const VERSAO_MIGRACAO_INDICES_EVENTOS_CONSUMO_EVENTOS: u32 = 16;
pub const NOME_MIGRACAO_INDICES_EVENTOS_CONSUMO_EVENTOS: &str =
    arquivo_migracao_indices_eventos_consumo_eventos!();
pub const SQL_EVENTOS_INDICES_EVENTOS_CONSUMO: &str = include_str!(concat!(
    "../migracoes/eventos/",
    arquivo_migracao_indices_eventos_consumo_eventos!()
));

pub const VERSAO_ESQUEMA_EVENTOS: u32 = VERSAO_MIGRACAO_INDICES_EVENTOS_CONSUMO_EVENTOS;

// Cofre: modelo do item (`tipo`, `uso`, `alvos_json`, `area_id` em `chaves_cofre`) e concessões de
// uso por pessoa ou agente (`cofre_concessoes`), M-a de `docs/cofre-e-modo-codigo.md`. Números do
// a coordenação: 084 a 086, renumerando a 076–078 do ramo (083 = contas F8, 087 = rede; 061–082
// de outras frentes). O executor só aplica `versao > user_version`: na junção, a lista tem de ficar
// crescente antes de banco real subir.
macro_rules! arquivo_migracao_cofre_itens_nucleo {
    () => {
        "084-cofre-itens-e-concessoes.sql"
    };
}
/// Versão (`user_version`) do modelo do item do cofre e das concessões em `nucleo.db`.
pub const VERSAO_MIGRACAO_COFRE_ITENS_NUCLEO: u32 = 84;
pub const NOME_MIGRACAO_COFRE_ITENS_NUCLEO: &str = arquivo_migracao_cofre_itens_nucleo!();
pub const SQL_NUCLEO_COFRE_ITENS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_cofre_itens_nucleo!()
));

// Conector usa chave do cofre (`conector_chaves`), M-b. Número da coordenação: 085.
macro_rules! arquivo_migracao_conector_chaves_nucleo {
    () => {
        "085-conector-chaves.sql"
    };
}
/// Versão (`user_version`) da ligação conector → chave do cofre em `nucleo.db`.
pub const VERSAO_MIGRACAO_CONECTOR_CHAVES_NUCLEO: u32 = 85;
pub const NOME_MIGRACAO_CONECTOR_CHAVES_NUCLEO: &str = arquivo_migracao_conector_chaves_nucleo!();
pub const SQL_NUCLEO_CONECTOR_CHAVES: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_conector_chaves_nucleo!()
));

// Modo do conector, código ou direto (`conector_modos`), M-c. Número da coordenação: 086.
macro_rules! arquivo_migracao_conector_modos_nucleo {
    () => {
        "086-conector-modos.sql"
    };
}
/// Versão (`user_version`) do modo por conector, área e conversa em `nucleo.db`.
pub const VERSAO_MIGRACAO_CONECTOR_MODOS_NUCLEO: u32 = 86;
pub const NOME_MIGRACAO_CONECTOR_MODOS_NUCLEO: &str = arquivo_migracao_conector_modos_nucleo!();
pub const SQL_NUCLEO_CONECTOR_MODOS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_conector_modos_nucleo!()
));

// Repasse de conta de chave de API compartilhada (F8; número da coordenação): núcleo 087,
// `agentes_contas_perfis_repasse` e os dois gatilhos da 050 que ganham o caminho do repasse
// (`trg_ag_perfis_isolamento` e `trg_ag_perfis_origem_coerente`, recriados com o mesmo nome).
macro_rules! arquivo_migracao_contas_repasse_nucleo {
    () => {
        "087-agentes-contas-repasse.sql"
    };
}
/// Versão (`user_version`) do perfil de repasse de conta compartilhada em `nucleo.db`.
pub const VERSAO_MIGRACAO_CONTAS_REPASSE_NUCLEO: u32 = 87;
pub const NOME_MIGRACAO_CONTAS_REPASSE_NUCLEO: &str = arquivo_migracao_contas_repasse_nucleo!();
pub const SQL_NUCLEO_CONTAS_REPASSE: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_contas_repasse_nucleo!()
));

// CorpPane 0.17.1 Frente C: lembretes em conversas (088), passos únicos pós-atualização (089) e
// aparência padrão da empresa no login (090). Números reservados pela coordenação (087 = Contas F8).
// Bloco isolado: se a numeração mudar no pouso, troque só este bloco e renomeie os 3 arquivos SQL.
macro_rules! arquivo_migracao_sessoes_lembretes_nucleo {
    () => {
        "088-sessoes-lembretes.sql"
    };
}
macro_rules! arquivo_migracao_instalacao_passos_nucleo {
    () => {
        "089-instalacao-passos.sql"
    };
}
macro_rules! arquivo_migracao_aparencia_instancia_nucleo {
    () => {
        "090-aparencia-instancia.sql"
    };
}
/// Versão (`user_version`) de lembretes sem texto em conversas (`088`) em `nucleo.db`.
pub const VERSAO_MIGRACAO_SESSOES_LEMBRETES_NUCLEO: u32 = 88;
pub const NOME_MIGRACAO_SESSOES_LEMBRETES_NUCLEO: &str =
    arquivo_migracao_sessoes_lembretes_nucleo!();
pub const SQL_NUCLEO_SESSOES_LEMBRETES: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_sessoes_lembretes_nucleo!()
));
/// Versão (`user_version`) dos passos únicos pós-atualização (`089`, P11) em `nucleo.db`.
pub const VERSAO_MIGRACAO_INSTALACAO_PASSOS_NUCLEO: u32 = 89;
pub const NOME_MIGRACAO_INSTALACAO_PASSOS_NUCLEO: &str =
    arquivo_migracao_instalacao_passos_nucleo!();
pub const SQL_NUCLEO_INSTALACAO_PASSOS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_instalacao_passos_nucleo!()
));
/// Versão (`user_version`) da aparência padrão da instância (`090`) em `nucleo.db`.
pub const VERSAO_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO: u32 = 90;
pub const NOME_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO: &str =
    arquivo_migracao_aparencia_instancia_nucleo!();
pub const SQL_NUCLEO_APARENCIA_INSTANCIA: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_aparencia_instancia_nucleo!()
));

// Ideias, Rotinas Prontas e Brainstorming Personalizado: núcleo 091
// (: contígua após 088–090 CorpPane 0.17.1). Cria `ideias_rodadas`, `ideias`,
// `ideias_fabrica_estados`, seus índices e gatilhos `so_apps`.
macro_rules! arquivo_migracao_ideias_prontas_nucleo {
    () => {
        "091-ideias-prontas.sql"
    };
}
/// Versão (`user_version`) do sistema de Ideias, Rotinas Prontas e Brainstorming em `nucleo.db`.
pub const VERSAO_MIGRACAO_IDEIAS_PRONTAS_NUCLEO: u32 = 91;
pub const NOME_MIGRACAO_IDEIAS_PRONTAS_NUCLEO: &str = arquivo_migracao_ideias_prontas_nucleo!();
pub const SQL_NUCLEO_IDEIAS_PRONTAS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_ideias_prontas_nucleo!()
));

// Sincronização e armazenamento em nuvem (fatia F1, `docs/sincronizacao-nuvem.md`): núcleo
// 092 (`nuvem_destinos`, `nuvem_vinculos`, `nuvem_politicas`, `nuvem_trabalhos` + auditoria no
// outbox), contígua após 091 (Ideias).
macro_rules! arquivo_migracao_sincronizacao_nuvem_nucleo {
    () => {
        "092-sincronizacao-nuvem.sql"
    };
}
/// Versão (`user_version`) da sincronização e armazenamento em nuvem em `nucleo.db`.
pub const VERSAO_MIGRACAO_SINCRONIZACAO_NUVEM_NUCLEO: u32 = 92;
pub const NOME_MIGRACAO_SINCRONIZACAO_NUVEM_NUCLEO: &str =
    arquivo_migracao_sincronizacao_nuvem_nucleo!();
pub const SQL_NUCLEO_SINCRONIZACAO_NUVEM: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_sincronizacao_nuvem_nucleo!()
));

// Google Colab GPU/TPU efêmera: contas estritamente
// pessoais, seleção explícita por área sem rodízio, logins OAuth PKCE e execuções/anti-órfão.
// Slot reservado pela coordenação: 094 (núcleo, após 093 Caixa Paridade) + 013 (eventos).
macro_rules! arquivo_migracao_colab_gpu_nucleo {
    () => {
        "094-colab-gpu.sql"
    };
}
/// Versão (`user_version`) do provedor Google Colab GPU/TPU em `nucleo.db`.
pub const VERSAO_MIGRACAO_COLAB_GPU_NUCLEO: u32 = 94;
pub const NOME_MIGRACAO_COLAB_GPU_NUCLEO: &str = arquivo_migracao_colab_gpu_nucleo!();
pub const SQL_NUCLEO_COLAB_GPU: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_colab_gpu_nucleo!()
));

// Paridade da Caixa: tabela satélite `itens_opcoes` em `nucleo.db` (v95),
// contígua após a 094 do Colab. A 093, reservada para esta entrega no, ficou
// buraco permanente (como a 053 e a 083): a 094 pousou na main antes dela.
macro_rules! arquivo_migracao_caixa_itens_opcoes_nucleo {
    () => {
        "095-caixa-itens-opcoes.sql"
    };
}
/// Versão (`user_version`) da tabela satélite `itens_opcoes` da Caixa em `nucleo.db`.
pub const VERSAO_MIGRACAO_CAIXA_ITENS_OPCOES_NUCLEO: u32 = 95;
pub const NOME_MIGRACAO_CAIXA_ITENS_OPCOES_NUCLEO: &str =
    arquivo_migracao_caixa_itens_opcoes_nucleo!();
pub const SQL_NUCLEO_CAIXA_ITENS_OPCOES: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_caixa_itens_opcoes_nucleo!()
));

// Lista `permitidas` dos conectores explícita (F0a da frente de plugins): núcleo 097
// (números da coordenação: 097–100 na ordem das antigas 063–066; a 095 é da Caixa
// Paridade e entra antes; a 096 ficou buraco permanente: o R2 foi para a 101). Os
// vínculos que caíam no "lista vazia = libera tudo" ganham `["*"]`, e dois gatilhos só aceitam
// `permitidas` como array JSON de textos.
macro_rules! arquivo_migracao_conectores_permitidas_nucleo {
    () => {
        "097-conectores-permitidas-explicitas.sql"
    };
}
/// Versão (`user_version`) da lista `permitidas` explícita dos conectores em `nucleo.db`.
pub const VERSAO_MIGRACAO_CONECTORES_PERMITIDAS_NUCLEO: u32 = 97;
pub const NOME_MIGRACAO_CONECTORES_PERMITIDAS_NUCLEO: &str =
    arquivo_migracao_conectores_permitidas_nucleo!();
pub const SQL_NUCLEO_CONECTORES_PERMITIDAS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_conectores_permitidas_nucleo!()
));

// Plugins feitos pela pessoa ou pelo agente dela (F1 da frente de plugins): núcleo 098
// (número da coordenação): `plugins_quarentena`, `plugins_instalados`, `plugins_concessoes` e,
// pelo, `plugins_rascunhos` (A2) e `plugins_config` (chave geral, M8).
macro_rules! arquivo_migracao_plugins_nucleo {
    () => {
        "098-plugins.sql"
    };
}
/// Versão (`user_version`) dos plugins (níveis 1 e 2) em `nucleo.db`.
pub const VERSAO_MIGRACAO_PLUGINS_NUCLEO: u32 = 98;
pub const NOME_MIGRACAO_PLUGINS_NUCLEO: &str = arquivo_migracao_plugins_nucleo!();
pub const SQL_NUCLEO_PLUGINS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_plugins_nucleo!()
));

// Plugins de nível 3, com processo no servidor (F4 da frente de plugins): núcleo
// 099 (número da coordenação): `plugins_processo`, `plugins_processo_fila` e
// `plugins_processo_dados`, com os gatilhos de "só administrador" e de parar na hora.
macro_rules! arquivo_migracao_plugins_processo_nucleo {
    () => {
        "099-plugins-processo.sql"
    };
}
/// Versão (`user_version`) dos plugins de nível 3 em `nucleo.db`.
pub const VERSAO_MIGRACAO_PLUGINS_PROCESSO_NUCLEO: u32 = 99;
pub const NOME_MIGRACAO_PLUGINS_PROCESSO_NUCLEO: &str = arquivo_migracao_plugins_processo_nucleo!();
pub const SQL_NUCLEO_PLUGINS_PROCESSO: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_plugins_processo_nucleo!()
));
// Revisão de plugin pelo agente do núcleo (N2, contrato v3 seção 1.13): núcleo 100 (número
// da coordenação): `plugins_revisor`, `plugins_revisoes`, `plugins_revisao_instalada` e, pela
// R3, `plugins_revisao_config`, `plugins_revisao_liberacoes` e `plugins_rascunhos_envio`.
macro_rules! arquivo_migracao_plugins_revisao_nucleo {
    () => {
        "100-plugins-revisao.sql"
    };
}
/// Versão (`user_version`) da revisão de plugins em `nucleo.db`.
pub const VERSAO_MIGRACAO_PLUGINS_REVISAO_NUCLEO: u32 = 100;
pub const NOME_MIGRACAO_PLUGINS_REVISAO_NUCLEO: &str = arquivo_migracao_plugins_revisao_nucleo!();
pub const SQL_NUCLEO_PLUGINS_REVISAO: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_plugins_revisao_nucleo!()
));

// Borda do servidor (docs/rede-e-borda.md §5, fatia R5): núcleo 101 (número da coordenação;
// as reservas vêm depois, na 102), `borda_config` (uma linha) e `borda_mudancas` (o que um plano fez na
// Cloudflare e como desfazer). Só cria objetos, com `IF NOT EXISTS`.
macro_rules! arquivo_migracao_borda_nucleo {
    () => {
        "101-borda.sql"
    };
}
/// Versão (`user_version`) da borda em `nucleo.db`.
pub const VERSAO_MIGRACAO_BORDA_NUCLEO: u32 = 101;
pub const NOME_MIGRACAO_BORDA_NUCLEO: &str = arquivo_migracao_borda_nucleo!();
pub const SQL_NUCLEO_BORDA: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_borda_nucleo!()
));

// Reservas de modelo da equipe (M4 + M5, pedido do Leo): núcleo 102 (reservada como 062
// pela coordenação; 061 no rebase sobre bf3572c; 103 no candidato 3; 102 sobre
// a main a56be913; depois da 101 da borda). O executor só aplica
// `versao > user_version`: com produção já em 94, a 061 nunca rodaria. Só cria
// `equipe_aplicacoes`, `funcionarios_reserva` e `conversas_troca_limite`, e os dois
// índices, com `IF NOT EXISTS` (adoção de banco já na forma final); não depende da 101.
macro_rules! arquivo_migracao_equipe_reservas_nucleo {
    () => {
        "102-equipe-reservas-modelo.sql"
    };
}
/// Versão (`user_version`) das reservas de modelo da equipe em `nucleo.db`.
pub const VERSAO_MIGRACAO_EQUIPE_RESERVAS_NUCLEO: u32 = 102;
pub const NOME_MIGRACAO_EQUIPE_RESERVAS_NUCLEO: &str = arquivo_migracao_equipe_reservas_nucleo!();
pub const SQL_NUCLEO_EQUIPE_RESERVAS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_equipe_reservas_nucleo!()
));

// Estratégia de ordenação da fila de contas de IA: adiciona `estrategia` em
// `agentes_fila_config` (`menor_uso`, `renova_primeiro`, `ordem_fila`, `equilibrado`).
// Slot atribuído pela coordenação: 103 (101 = borda/rede, 102 = reservas da equipe).
macro_rules! arquivo_migracao_fila_estrategia_nucleo {
    () => {
        "103-agentes-fila-estrategia.sql"
    };
}
/// Versão (`user_version`) da estratégia de ordenação da fila de contas em `nucleo.db`.
pub const VERSAO_MIGRACAO_FILA_ESTRATEGIA_NUCLEO: u32 = 103;
pub const NOME_MIGRACAO_FILA_ESTRATEGIA_NUCLEO: &str = arquivo_migracao_fila_estrategia_nucleo!();
pub const SQL_NUCLEO_FILA_ESTRATEGIA: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_fila_estrategia_nucleo!()
));

// Mapa da sincronização incremental do Orquestrador antigo (`servico operar legado sincronizar`,
// ): `legado_mapa` (tabela, id antigo → id novo, base da fusão de três vias) e
// `legado_sincronizacoes` (relatório de cada rodada que gravou). Slot dado pela coordenação: 104.
macro_rules! arquivo_migracao_legado_mapa_nucleo {
    () => {
        "104-legado-mapa.sql"
    };
}
/// Versão (`user_version`) do mapa da sincronização do legado em `nucleo.db`.
pub const VERSAO_MIGRACAO_LEGADO_MAPA_NUCLEO: u32 = 104;
pub const NOME_MIGRACAO_LEGADO_MAPA_NUCLEO: &str = arquivo_migracao_legado_mapa_nucleo!();
pub const SQL_NUCLEO_LEGADO_MAPA: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_legado_mapa_nucleo!()
));

// Opção explícita `hospedagem_config.mesmo_site_aceito`: portal, apps e
// publicados no mesmo eTLD+1 quando os três são irmãos. Slot dado pela coordenação: 105.
macro_rules! arquivo_migracao_hospedagem_mesmo_site_nucleo {
    () => {
        "105-hospedagem-mesmo-site.sql"
    };
}
/// Versão (`user_version`) da opção `mesmo_site_aceito` da hospedagem em `nucleo.db`.
pub const VERSAO_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO: u32 = 105;
pub const NOME_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO: &str =
    arquivo_migracao_hospedagem_mesmo_site_nucleo!();
pub const SQL_NUCLEO_HOSPEDAGEM_MESMO_SITE: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_hospedagem_mesmo_site_nucleo!()
));

// Hospedagem por caminho (decisão do Leo -): `hospedagem_config.host_hospedagem`,
// um host só onde apps e publicados ficam em `/<nome>/`. NULL = modo subdomínio (o de antes).
// Slot dado pela coordenação: 106.
macro_rules! arquivo_migracao_hospedagem_por_caminho_nucleo {
    () => {
        "106-hospedagem-por-caminho.sql"
    };
}
/// Versão (`user_version`) da hospedagem por caminho em `nucleo.db`.
pub const VERSAO_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO: u32 = 106;
pub const NOME_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO: &str =
    arquivo_migracao_hospedagem_por_caminho_nucleo!();
pub const SQL_NUCLEO_HOSPEDAGEM_POR_CAMINHO: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_hospedagem_por_caminho_nucleo!()
));

// Satélites da sincronização do Orquestrador antigo, fatias 2 e 3:
// `legado_envios` (a fila `envios` que o `migrar-legado` descartou, como histórico) e
// `legado_anexos` (arquivos e transcrições trazidos do antigo, só leitura). Entra depois da 106
// (hospedagem por caminho).
macro_rules! arquivo_migracao_legado_satelites_nucleo {
    () => {
        "107-legado-satelites.sql"
    };
}
/// Versão (`user_version`) dos satélites da sincronização do legado em `nucleo.db`.
pub const VERSAO_MIGRACAO_LEGADO_SATELITES_NUCLEO: u32 = 107;
pub const NOME_MIGRACAO_LEGADO_SATELITES_NUCLEO: &str = arquivo_migracao_legado_satelites_nucleo!();
pub const SQL_NUCLEO_LEGADO_SATELITES: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_legado_satelites_nucleo!()
));

// Consumo integrado no CorpPane (Leo): histórico semanal de cotas e deduplicação
// de avisos de cota no sino (80%, 95% e sobra >= 30% a 24 h da renovação).
macro_rules! arquivo_migracao_consumo_cotas_nucleo {
    () => {
        "108-consumo-historico-avisos.sql"
    };
}
/// Versão (`user_version`) do histórico de cotas e avisos do Consumo em `nucleo.db`.
pub const VERSAO_MIGRACAO_CONSUMO_COTAS_NUCLEO: u32 = 108;
pub const NOME_MIGRACAO_CONSUMO_COTAS_NUCLEO: &str = arquivo_migracao_consumo_cotas_nucleo!();
pub const SQL_NUCLEO_CONSUMO_COTAS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_consumo_cotas_nucleo!()
));

// Unicidade de `(destino_id, chave_remota)` em `nuvem_vinculos` (achado #4).
macro_rules! arquivo_migracao_nuvem_chave_unica_nucleo {
    () => {
        "109-nuvem-chave-unica.sql"
    };
}
/// Versão (`user_version`) do índice único de `(destino_id, chave_remota)` em `nucleo.db`.
pub const VERSAO_MIGRACAO_NUVEM_CHAVE_UNICA_NUCLEO: u32 = 109;
pub const NOME_MIGRACAO_NUVEM_CHAVE_UNICA_NUCLEO: &str =
    arquivo_migracao_nuvem_chave_unica_nucleo!();
pub const SQL_NUCLEO_NUVEM_CHAVE_UNICA: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_nuvem_chave_unica_nucleo!()
));

// Tokens gerenciáveis para MCP externo (`mcp_tokens_externos`).
macro_rules! arquivo_migracao_mcp_externo_nucleo {
    () => {
        "110-mcp-externo-tokens.sql"
    };
}
/// Versão (`user_version`) da tabela `mcp_tokens_externos` em `nucleo.db`.
pub const VERSAO_MIGRACAO_MCP_EXTERNO_NUCLEO: u32 = 110;
pub const NOME_MIGRACAO_MCP_EXTERNO_NUCLEO: &str = arquivo_migracao_mcp_externo_nucleo!();
pub const SQL_NUCLEO_MCP_EXTERNO: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_mcp_externo_nucleo!()
));

// Habilitar provedor Gemini nas contas de agente.
macro_rules! arquivo_migracao_habilitar_gemini_nucleo {
    () => {
        "111-habilitar-gemini-contas.sql"
    };
}
/// Versão (`user_version`) da liberação Gemini em `nucleo.db`.
pub const VERSAO_MIGRACAO_HABILITAR_GEMINI_NUCLEO: u32 = 111;
pub const NOME_MIGRACAO_HABILITAR_GEMINI_NUCLEO: &str = arquivo_migracao_habilitar_gemini_nucleo!();
pub const SQL_NUCLEO_HABILITAR_GEMINI: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_habilitar_gemini_nucleo!()
));

// Catálogo de proxies conectados, sondas e usos (`proxies_conectados`, `proxies_usos_hist`).
macro_rules! arquivo_migracao_proxies_nucleo {
    () => {
        "112-proxies-conectados.sql"
    };
}
/// Versão (`user_version`) das tabelas de proxies conectados em `nucleo.db`.
pub const VERSAO_MIGRACAO_PROXIES_NUCLEO: u32 = 112;
pub const NOME_MIGRACAO_PROXIES_NUCLEO: &str = arquivo_migracao_proxies_nucleo!();
pub const SQL_NUCLEO_PROXIES: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_proxies_nucleo!()
));

// E-mail inteiro da conta de agente (Leo #104672): coluna `identificacao` em `agentes_contas`.
macro_rules! arquivo_migracao_contas_identificacao_nucleo {
    () => {
        "113-agentes-contas-identificacao.sql"
    };
}
/// Versão (`user_version`) da coluna `agentes_contas.identificacao` em `nucleo.db`.
pub const VERSAO_MIGRACAO_CONTAS_IDENTIFICACAO_NUCLEO: u32 = 113;
pub const NOME_MIGRACAO_CONTAS_IDENTIFICACAO_NUCLEO: &str =
    arquivo_migracao_contas_identificacao_nucleo!();
pub const SQL_NUCLEO_CONTAS_IDENTIFICACAO: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_contas_identificacao_nucleo!()
));

// Ampliação dos provedores de cofres externos (`lastpass` e `bitwarden`) em `cofres_externos`.
macro_rules! arquivo_migracao_cofres_provedores_nucleo {
    () => {
        "114-cofres-externos-provedores.sql"
    };
}
/// Versão (`user_version`) da ampliação de provedores em `cofres_externos` (`nucleo.db`).
pub const VERSAO_MIGRACAO_COFRES_PROVEDORES_NUCLEO: u32 = 114;
pub const NOME_MIGRACAO_COFRES_PROVEDORES_NUCLEO: &str =
    arquivo_migracao_cofres_provedores_nucleo!();
pub const SQL_NUCLEO_COFRES_PROVEDORES: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_cofres_provedores_nucleo!()
));

macro_rules! arquivo_migracao_config_avisos_nucleo {
    () => {
        "115-config-avisos-pessoa.sql"
    };
}
/// Versão (`user_version`) da tabela `config_avisos_pessoa` (`/config/avisos`).
pub const VERSAO_MIGRACAO_CONFIG_AVISOS_NUCLEO: u32 = 115;
pub const NOME_MIGRACAO_CONFIG_AVISOS_NUCLEO: &str = arquivo_migracao_config_avisos_nucleo!();
pub const SQL_NUCLEO_CONFIG_AVISOS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_config_avisos_nucleo!()
));

// Provedor `deepseek` (DeepSeek Harness) no CHECK das tabelas de contas de agentes da 050.
macro_rules! arquivo_migracao_agentes_deepseek_nucleo {
    () => {
        "116-agentes-provedor-deepseek.sql"
    };
}
/// Versão (`user_version`) que aceita `'deepseek'` no `CHECK (provedor ...)` das contas de agentes.
pub const VERSAO_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO: u32 = 116;
pub const NOME_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO: &str = arquivo_migracao_agentes_deepseek_nucleo!();
pub const SQL_NUCLEO_AGENTES_DEEPSEEK: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_agentes_deepseek_nucleo!()
));

// Índices aditivos para `GET /api/orq/estado` (`conversas.mae_id`, `itens`, `entregas`).
macro_rules! arquivo_migracao_indices_orq_estado_nucleo {
    () => {
        "117-indices-orq-estado.sql"
    };
}
/// Versão (`user_version`) com índices aditivos de `GET /api/orq/estado` em `nucleo.db`.
pub const VERSAO_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO: u32 = 117;
pub const NOME_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO: &str =
    arquivo_migracao_indices_orq_estado_nucleo!();
pub const SQL_NUCLEO_INDICES_ORQ_ESTADO: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_indices_orq_estado_nucleo!()
));

// Fila S-24 genérica de alterações administrativas pedidas pelo chat/Caixa (Fase 1).
macro_rules! arquivo_migracao_admin_chat_nucleo {
    () => {
        "118-admin-chat-controle.sql"
    };
}
/// Versão (`user_version`) da tabela `admin_chat_pedidos` em `nucleo.db`.
pub const VERSAO_MIGRACAO_ADMIN_CHAT_NUCLEO: u32 = 118;
pub const NOME_MIGRACAO_ADMIN_CHAT_NUCLEO: &str = arquivo_migracao_admin_chat_nucleo!();
pub const SQL_NUCLEO_ADMIN_CHAT: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_admin_chat_nucleo!()
));

// Remove o limite de 10 minutos nos pedidos S-24 (`servidores_ssh_pedidos_s24`).
macro_rules! arquivo_migracao_s24_sem_limite_nucleo {
    () => {
        "119-s24-sem-limite-10min.sql"
    };
}
/// Versão (`user_version`) que remove o limite de 600 s em `servidores_ssh_pedidos_s24`.
pub const VERSAO_MIGRACAO_S24_SEM_LIMITE_NUCLEO: u32 = 119;
pub const NOME_MIGRACAO_S24_SEM_LIMITE_NUCLEO: &str = arquivo_migracao_s24_sem_limite_nucleo!();
pub const SQL_NUCLEO_S24_SEM_LIMITE: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_s24_sem_limite_nucleo!()
));

// Suporte opcional a Cloudflare Access Service Token no cofre em `servidores_ssh` (`cloudflared_access`).
macro_rules! arquivo_migracao_servidores_cf_access_nucleo {
    () => {
        "120-servidores-cf-access-token.sql"
    };
}
/// Versão (`user_version`) que adiciona `cf_access_token_cofre_id` em `servidores_ssh`.
pub const VERSAO_MIGRACAO_SERVIDORES_CF_ACCESS_NUCLEO: u32 = 120;
pub const NOME_MIGRACAO_SERVIDORES_CF_ACCESS_NUCLEO: &str =
    arquivo_migracao_servidores_cf_access_nucleo!();
pub const SQL_NUCLEO_SERVIDORES_CF_ACCESS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_servidores_cf_access_nucleo!()
));

// Motivo `freio` em `agenda_itens.suspensa_por` (pausa com recuo +1 h, +6 h, +24 h).
macro_rules! arquivo_migracao_agenda_freio_nucleo {
    () => {
        "121-agenda-itens-suspensa-freio.sql"
    };
}
/// Versão (`user_version`) que aceita `'freio'` em `agenda_itens.suspensa_por`.
pub const VERSAO_MIGRACAO_AGENDA_FREIO_NUCLEO: u32 = 121;
pub const NOME_MIGRACAO_AGENDA_FREIO_NUCLEO: &str = arquivo_migracao_agenda_freio_nucleo!();
pub const SQL_NUCLEO_AGENDA_FREIO: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_agenda_freio_nucleo!()
));

// Política e estado de redefinição de limite (banked limit reset) por pessoa e conta (#105307).
macro_rules! arquivo_migracao_redefinicao_limite_nucleo {
    () => {
        "122-agentes-redefinicao-limite.sql"
    };
}
/// Versão (`user_version`) das colunas de redefinição em `agentes_fila_config` e da tabela
/// `agentes_redefinicoes_limite` em `nucleo.db`.
pub const VERSAO_MIGRACAO_REDEFINICAO_LIMITE_NUCLEO: u32 = 122;
pub const NOME_MIGRACAO_REDEFINICAO_LIMITE_NUCLEO: &str =
    arquivo_migracao_redefinicao_limite_nucleo!();
pub const SQL_NUCLEO_REDEFINICAO_LIMITE: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_redefinicao_limite_nucleo!()
));

// Apps usando o roteador do CorpPane com chats visíveis ou ocultos (manifesto + admin + consentimento).
macro_rules! arquivo_migracao_apps_roteador_nucleo {
    () => {
        "123-apps-roteador-chats.sql"
    };
}
/// Versão (`user_version`) das colunas de origem/visibilidade em `itens`/`conversas` e das
/// tabelas de governança do roteador para apps em `nucleo.db`.
pub const VERSAO_MIGRACAO_APPS_ROTEADOR_NUCLEO: u32 = 123;
pub const NOME_MIGRACAO_APPS_ROTEADOR_NUCLEO: &str = arquivo_migracao_apps_roteador_nucleo!();
pub const SQL_NUCLEO_APPS_ROTEADOR: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_apps_roteador_nucleo!()
));

// Campos declarados pela conversa em pedidos de chave e credenciais compostas (login/multi-campo) no cofre.
macro_rules! arquivo_migracao_chaves_campos_nucleo {
    () => {
        "124-chaves-campos-declarados.sql"
    };
}
/// Versão (`user_version`) das colunas de campos declarados em `chaves_pedidos` e
/// `campos_enc`/`campos_meta_json` em `chaves_cofre` em `nucleo.db`.
pub const VERSAO_MIGRACAO_CHAVES_CAMPOS_NUCLEO: u32 = 124;
pub const NOME_MIGRACAO_CHAVES_CAMPOS_NUCLEO: &str = arquivo_migracao_chaves_campos_nucleo!();
pub const SQL_NUCLEO_CHAVES_CAMPOS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_chaves_campos_nucleo!()
));

// Provedores externos de proxies (Proxy-Seller API v2) e vínculo por item sincronizado.
macro_rules! arquivo_migracao_proxies_provedores_nucleo {
    () => {
        "125-proxies-provedores.sql"
    };
}
/// Versão (`user_version`) das tabelas `proxies_provedores` e `proxies_provedor_itens` em `nucleo.db`.
pub const VERSAO_MIGRACAO_PROXIES_PROVEDORES_NUCLEO: u32 = 125;
pub const NOME_MIGRACAO_PROXIES_PROVEDORES_NUCLEO: &str =
    arquivo_migracao_proxies_provedores_nucleo!();
pub const SQL_NUCLEO_PROXIES_PROVEDORES: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_proxies_provedores_nucleo!()
));

// Troca inline de agente/modelo com 1 thread canônica -> N sessões de provedor (`thread_estado`, `thread_sessoes`).
macro_rules! arquivo_migracao_troca_inline_nucleo {
    () => {
        "126-troca-inline-agente.sql"
    };
}
/// Versão (`user_version`) das tabelas `thread_estado` e `thread_sessoes` em `nucleo.db`.
pub const VERSAO_MIGRACAO_TROCA_INLINE_NUCLEO: u32 = 126;
pub const NOME_MIGRACAO_TROCA_INLINE_NUCLEO: &str = arquivo_migracao_troca_inline_nucleo!();
pub const SQL_NUCLEO_TROCA_INLINE: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_troca_inline_nucleo!()
));

// Revisão semântica (`orq_estado_rev`, `servico_sessoes_gasto_rev`) e índices aditivos para
// `GET /api/orq/estado` (desacopla cache 304/delta do `PRAGMA data_version` global).
macro_rules! arquivo_migracao_orq_estado_rev_nucleo {
    () => {
        "127-orq-estado-rev.sql"
    };
}
/// Versão (`user_version`) da revisão semântica e índices de `GET /api/orq/estado` em `nucleo.db`.
pub const VERSAO_MIGRACAO_ORQ_ESTADO_REV_NUCLEO: u32 = 127;
pub const NOME_MIGRACAO_ORQ_ESTADO_REV_NUCLEO: &str = arquivo_migracao_orq_estado_rev_nucleo!();
pub const SQL_NUCLEO_ORQ_ESTADO_REV: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_orq_estado_rev_nucleo!()
));

// Tokens gerenciáveis para clientes externos do roteador de IA (`cp_rot_...`, Workers/serviços).
macro_rules! arquivo_migracao_roteador_externos_nucleo {
    () => {
        "128-roteador-clientes-externos.sql"
    };
}
/// Versão (`user_version`) da tabela `roteador_tokens_externos` em `nucleo.db`.
pub const VERSAO_MIGRACAO_ROTEADOR_EXTERNOS_NUCLEO: u32 = 128;
pub const NOME_MIGRACAO_ROTEADOR_EXTERNOS_NUCLEO: &str =
    arquivo_migracao_roteador_externos_nucleo!();
pub const SQL_NUCLEO_ROTEADOR_EXTERNOS: &str = include_str!(concat!(
    "../migracoes/nucleo/",
    arquivo_migracao_roteador_externos_nucleo!()
));

pub const VERSAO_ESQUEMA_NUCLEO: u32 = VERSAO_MIGRACAO_ROTEADOR_EXTERNOS_NUCLEO;
pub const VERSAO_ESQUEMA_BUSCA: u32 = 1;

/// Migrações oficiais sujeitas à guarda de forma do executor (`C3-40.1`): as consolidadas dos
/// cadernos e as que vieram depois delas. Migração oficial nova entra aqui.
pub const MIGRACOES_COM_GUARDA_DE_FORMA: &[&str] = &[
    NOME_MIGRACAO_CADERNOS_NUCLEO,
    NOME_MIGRACAO_CADERNOS_EVENTOS,
    NOME_MIGRACAO_PROMPTS_PRONTOS_NUCLEO,
    NOME_MIGRACAO_AUDITORIA_C5_EVENTOS,
    NOME_MIGRACAO_AREAS_DOMINIO_NUCLEO,
    NOME_MIGRACAO_SERVIDORES_NUCLEO,
    NOME_MIGRACAO_SERVIDORES_EVENTOS,
    NOME_MIGRACAO_INDICES_NUCLEO,
    NOME_MIGRACAO_CLIENTES_NATIVOS_NUCLEO,
    NOME_MIGRACAO_CLIENTES_NATIVOS_EVENTOS,
    NOME_MIGRACAO_ATESTACAO_NUCLEO,
    NOME_MIGRACAO_ATESTACAO_EVENTOS,
    NOME_MIGRACAO_INSTALACAO_NUCLEO,
    NOME_MIGRACAO_INSTALACAO_EVENTOS,
    NOME_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO,
    NOME_MIGRACAO_NOS_AREAS_NUCLEO,
    NOME_MIGRACAO_DISTRIBUICAO_PREFERENCIAS_NUCLEO,
    NOME_MIGRACAO_DISTRIBUICAO_DECISOES_NUCLEO,
    NOME_MIGRACAO_CONTAS_TETOS_NUCLEO,
    NOME_MIGRACAO_CONTAS_CONCESSOES_NUCLEO,
    NOME_MIGRACAO_CONTAS_CONCESSOES_EVENTOS,
    NOME_MIGRACAO_CHROME_RASCUNHOS_NUCLEO,
    NOME_MIGRACAO_COFRE_ITENS_NUCLEO,
    NOME_MIGRACAO_CONECTOR_CHAVES_NUCLEO,
    NOME_MIGRACAO_CONECTOR_MODOS_NUCLEO,
    NOME_MIGRACAO_CONTAS_REPASSE_NUCLEO,
    NOME_MIGRACAO_SESSOES_LEMBRETES_NUCLEO,
    NOME_MIGRACAO_INSTALACAO_PASSOS_NUCLEO,
    NOME_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO,
    NOME_MIGRACAO_IDEIAS_PRONTAS_NUCLEO,
    NOME_MIGRACAO_SINCRONIZACAO_NUVEM_NUCLEO,
    NOME_MIGRACAO_COLAB_GPU_NUCLEO,
    NOME_MIGRACAO_COLAB_GPU_EVENTOS,
    NOME_MIGRACAO_AUDITORIA_MEDICAO_USO_EVENTOS,
    NOME_MIGRACAO_CAIXA_ITENS_OPCOES_NUCLEO,
    NOME_MIGRACAO_CONECTORES_PERMITIDAS_NUCLEO,
    NOME_MIGRACAO_PLUGINS_NUCLEO,
    NOME_MIGRACAO_PLUGINS_PROCESSO_NUCLEO,
    NOME_MIGRACAO_PLUGINS_REVISAO_NUCLEO,
    NOME_MIGRACAO_BORDA_NUCLEO,
    NOME_MIGRACAO_EQUIPE_RESERVAS_NUCLEO,
    NOME_MIGRACAO_FILA_ESTRATEGIA_NUCLEO,
    NOME_MIGRACAO_LEGADO_MAPA_NUCLEO,
    NOME_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO,
    NOME_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO,
    NOME_MIGRACAO_LEGADO_SATELITES_NUCLEO,
    NOME_MIGRACAO_CONSUMO_COTAS_NUCLEO,
    NOME_MIGRACAO_NUVEM_CHAVE_UNICA_NUCLEO,
    NOME_MIGRACAO_MCP_EXTERNO_NUCLEO,
    NOME_MIGRACAO_HABILITAR_GEMINI_NUCLEO,
    NOME_MIGRACAO_PROXIES_NUCLEO,
    NOME_MIGRACAO_CONTAS_IDENTIFICACAO_NUCLEO,
    NOME_MIGRACAO_COFRES_PROVEDORES_NUCLEO,
    NOME_MIGRACAO_CONFIG_AVISOS_NUCLEO,
    NOME_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO,
    NOME_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO,
    NOME_MIGRACAO_ADMIN_CHAT_NUCLEO,
    NOME_MIGRACAO_S24_SEM_LIMITE_NUCLEO,
    NOME_MIGRACAO_SERVIDORES_CF_ACCESS_NUCLEO,
    NOME_MIGRACAO_AGENDA_FREIO_NUCLEO,
    NOME_MIGRACAO_REDEFINICAO_LIMITE_NUCLEO,
    NOME_MIGRACAO_APPS_ROTEADOR_NUCLEO,
    NOME_MIGRACAO_CHAVES_CAMPOS_NUCLEO,
    NOME_MIGRACAO_PROXIES_PROVEDORES_NUCLEO,
    NOME_MIGRACAO_TROCA_INLINE_NUCLEO,
    NOME_MIGRACAO_ORQ_ESTADO_REV_NUCLEO,
    NOME_MIGRACAO_ROTEADOR_EXTERNOS_NUCLEO,
    NOME_MIGRACAO_INDICES_REGISTRO_EVENTOS,
    NOME_MIGRACAO_INDICES_EVENTOS_CONSUMO_EVENTOS,
];

/// Diz se `nome` é migração sujeita à guarda de forma ([`MIGRACOES_COM_GUARDA_DE_FORMA`]). O nome
/// ficou o da I-1 porque é o que `banco.rs` chama.
pub fn eh_migracao_consolidada_cadernos(nome: &str) -> bool {
    MIGRACOES_COM_GUARDA_DE_FORMA.contains(&nome)
}

pub const SQL_NUCLEO_046: &str = include_str!("../migracoes/nucleo/046-esquema-nucleo.sql");
pub const SQL_NUCLEO_047: &str = include_str!("../migracoes/nucleo/047-gatilhos-webhooks.sql");
pub const SQL_NUCLEO_048: &str = include_str!("../migracoes/nucleo/048-areas-reais.sql");
pub const SQL_NUCLEO_049: &str = include_str!("../migracoes/nucleo/049-banco-unico.sql");
pub const SQL_NUCLEO_050: &str =
    include_str!("../migracoes/nucleo/050-agentes-contas-e-limites.sql");
pub const SQL_EVENTOS_001: &str = include_str!("../migracoes/eventos/001-esquema-eventos.sql");
pub const SQL_EVENTOS_002: &str = include_str!("../migracoes/eventos/002-webhook-entregas.sql");
pub const SQL_EVENTOS_003: &str = include_str!("../migracoes/eventos/003-eventos-consumo.sql");
pub const SQL_EVENTOS_004: &str =
    include_str!("../migracoes/eventos/004-agentes-contas-auditoria.sql");
pub const SQL_BUSCA_001: &str = include_str!("../migracoes/busca/001-esquema-busca.sql");

pub const MIGRACOES_NUCLEO: &[MigracaoSql<'static>] = &[
    MigracaoSql {
        versao: 46,
        nome: "046-esquema-nucleo.sql",
        sql: SQL_NUCLEO_046,
    },
    MigracaoSql {
        versao: 47,
        nome: "047-gatilhos-webhooks.sql",
        sql: SQL_NUCLEO_047,
    },
    MigracaoSql {
        versao: 48,
        nome: "048-areas-reais.sql",
        sql: SQL_NUCLEO_048,
    },
    MigracaoSql {
        versao: 49,
        nome: "049-banco-unico.sql",
        sql: SQL_NUCLEO_049,
    },
    MigracaoSql {
        versao: 50,
        nome: "050-agentes-contas-e-limites.sql",
        sql: SQL_NUCLEO_050,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CADERNOS_NUCLEO,
        nome: NOME_MIGRACAO_CADERNOS_NUCLEO,
        sql: SQL_NUCLEO_CADERNOS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_PROMPTS_PRONTOS_NUCLEO,
        nome: NOME_MIGRACAO_PROMPTS_PRONTOS_NUCLEO,
        sql: SQL_NUCLEO_PROMPTS_PRONTOS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_AREAS_DOMINIO_NUCLEO,
        nome: NOME_MIGRACAO_AREAS_DOMINIO_NUCLEO,
        sql: SQL_NUCLEO_AREAS_DOMINIO,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_SERVIDORES_NUCLEO,
        nome: NOME_MIGRACAO_SERVIDORES_NUCLEO,
        sql: SQL_NUCLEO_SERVIDORES,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_INDICES_NUCLEO,
        nome: NOME_MIGRACAO_INDICES_NUCLEO,
        sql: SQL_NUCLEO_INDICES,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CLIENTES_NATIVOS_NUCLEO,
        nome: NOME_MIGRACAO_CLIENTES_NATIVOS_NUCLEO,
        sql: SQL_NUCLEO_CLIENTES_NATIVOS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_ATESTACAO_NUCLEO,
        nome: NOME_MIGRACAO_ATESTACAO_NUCLEO,
        sql: SQL_NUCLEO_ATESTACAO,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_INSTALACAO_NUCLEO,
        nome: NOME_MIGRACAO_INSTALACAO_NUCLEO,
        sql: SQL_NUCLEO_INSTALACAO,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO,
        nome: NOME_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO,
        sql: SQL_NUCLEO_ATESTACAO_SERIAIS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_NOS_AREAS_NUCLEO,
        nome: NOME_MIGRACAO_NOS_AREAS_NUCLEO,
        sql: SQL_NUCLEO_NOS_AREAS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_DISTRIBUICAO_PREFERENCIAS_NUCLEO,
        nome: NOME_MIGRACAO_DISTRIBUICAO_PREFERENCIAS_NUCLEO,
        sql: SQL_NUCLEO_DISTRIBUICAO_PREFERENCIAS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_DISTRIBUICAO_DECISOES_NUCLEO,
        nome: NOME_MIGRACAO_DISTRIBUICAO_DECISOES_NUCLEO,
        sql: SQL_NUCLEO_DISTRIBUICAO_DECISOES,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CONTAS_TETOS_NUCLEO,
        nome: NOME_MIGRACAO_CONTAS_TETOS_NUCLEO,
        sql: SQL_NUCLEO_CONTAS_TETOS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CONTAS_CONCESSOES_NUCLEO,
        nome: NOME_MIGRACAO_CONTAS_CONCESSOES_NUCLEO,
        sql: SQL_NUCLEO_CONTAS_CONCESSOES,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CHROME_RASCUNHOS_NUCLEO,
        nome: NOME_MIGRACAO_CHROME_RASCUNHOS_NUCLEO,
        sql: SQL_NUCLEO_CHROME_RASCUNHOS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_COFRE_ITENS_NUCLEO,
        nome: NOME_MIGRACAO_COFRE_ITENS_NUCLEO,
        sql: SQL_NUCLEO_COFRE_ITENS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CONECTOR_CHAVES_NUCLEO,
        nome: NOME_MIGRACAO_CONECTOR_CHAVES_NUCLEO,
        sql: SQL_NUCLEO_CONECTOR_CHAVES,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CONECTOR_MODOS_NUCLEO,
        nome: NOME_MIGRACAO_CONECTOR_MODOS_NUCLEO,
        sql: SQL_NUCLEO_CONECTOR_MODOS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CONTAS_REPASSE_NUCLEO,
        nome: NOME_MIGRACAO_CONTAS_REPASSE_NUCLEO,
        sql: SQL_NUCLEO_CONTAS_REPASSE,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_SESSOES_LEMBRETES_NUCLEO,
        nome: NOME_MIGRACAO_SESSOES_LEMBRETES_NUCLEO,
        sql: SQL_NUCLEO_SESSOES_LEMBRETES,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_INSTALACAO_PASSOS_NUCLEO,
        nome: NOME_MIGRACAO_INSTALACAO_PASSOS_NUCLEO,
        sql: SQL_NUCLEO_INSTALACAO_PASSOS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO,
        nome: NOME_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO,
        sql: SQL_NUCLEO_APARENCIA_INSTANCIA,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_IDEIAS_PRONTAS_NUCLEO,
        nome: NOME_MIGRACAO_IDEIAS_PRONTAS_NUCLEO,
        sql: SQL_NUCLEO_IDEIAS_PRONTAS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_SINCRONIZACAO_NUVEM_NUCLEO,
        nome: NOME_MIGRACAO_SINCRONIZACAO_NUVEM_NUCLEO,
        sql: SQL_NUCLEO_SINCRONIZACAO_NUVEM,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_COLAB_GPU_NUCLEO,
        nome: NOME_MIGRACAO_COLAB_GPU_NUCLEO,
        sql: SQL_NUCLEO_COLAB_GPU,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CAIXA_ITENS_OPCOES_NUCLEO,
        nome: NOME_MIGRACAO_CAIXA_ITENS_OPCOES_NUCLEO,
        sql: SQL_NUCLEO_CAIXA_ITENS_OPCOES,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CONECTORES_PERMITIDAS_NUCLEO,
        nome: NOME_MIGRACAO_CONECTORES_PERMITIDAS_NUCLEO,
        sql: SQL_NUCLEO_CONECTORES_PERMITIDAS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_PLUGINS_NUCLEO,
        nome: NOME_MIGRACAO_PLUGINS_NUCLEO,
        sql: SQL_NUCLEO_PLUGINS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_PLUGINS_PROCESSO_NUCLEO,
        nome: NOME_MIGRACAO_PLUGINS_PROCESSO_NUCLEO,
        sql: SQL_NUCLEO_PLUGINS_PROCESSO,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_PLUGINS_REVISAO_NUCLEO,
        nome: NOME_MIGRACAO_PLUGINS_REVISAO_NUCLEO,
        sql: SQL_NUCLEO_PLUGINS_REVISAO,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_BORDA_NUCLEO,
        nome: NOME_MIGRACAO_BORDA_NUCLEO,
        sql: SQL_NUCLEO_BORDA,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_EQUIPE_RESERVAS_NUCLEO,
        nome: NOME_MIGRACAO_EQUIPE_RESERVAS_NUCLEO,
        sql: SQL_NUCLEO_EQUIPE_RESERVAS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_FILA_ESTRATEGIA_NUCLEO,
        nome: NOME_MIGRACAO_FILA_ESTRATEGIA_NUCLEO,
        sql: SQL_NUCLEO_FILA_ESTRATEGIA,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_LEGADO_MAPA_NUCLEO,
        nome: NOME_MIGRACAO_LEGADO_MAPA_NUCLEO,
        sql: SQL_NUCLEO_LEGADO_MAPA,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO,
        nome: NOME_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO,
        sql: SQL_NUCLEO_HOSPEDAGEM_MESMO_SITE,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO,
        nome: NOME_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO,
        sql: SQL_NUCLEO_HOSPEDAGEM_POR_CAMINHO,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_LEGADO_SATELITES_NUCLEO,
        nome: NOME_MIGRACAO_LEGADO_SATELITES_NUCLEO,
        sql: SQL_NUCLEO_LEGADO_SATELITES,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CONSUMO_COTAS_NUCLEO,
        nome: NOME_MIGRACAO_CONSUMO_COTAS_NUCLEO,
        sql: SQL_NUCLEO_CONSUMO_COTAS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_NUVEM_CHAVE_UNICA_NUCLEO,
        nome: NOME_MIGRACAO_NUVEM_CHAVE_UNICA_NUCLEO,
        sql: SQL_NUCLEO_NUVEM_CHAVE_UNICA,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_MCP_EXTERNO_NUCLEO,
        nome: NOME_MIGRACAO_MCP_EXTERNO_NUCLEO,
        sql: SQL_NUCLEO_MCP_EXTERNO,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_HABILITAR_GEMINI_NUCLEO,
        nome: NOME_MIGRACAO_HABILITAR_GEMINI_NUCLEO,
        sql: SQL_NUCLEO_HABILITAR_GEMINI,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_PROXIES_NUCLEO,
        nome: NOME_MIGRACAO_PROXIES_NUCLEO,
        sql: SQL_NUCLEO_PROXIES,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CONTAS_IDENTIFICACAO_NUCLEO,
        nome: NOME_MIGRACAO_CONTAS_IDENTIFICACAO_NUCLEO,
        sql: SQL_NUCLEO_CONTAS_IDENTIFICACAO,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_COFRES_PROVEDORES_NUCLEO,
        nome: NOME_MIGRACAO_COFRES_PROVEDORES_NUCLEO,
        sql: SQL_NUCLEO_COFRES_PROVEDORES,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CONFIG_AVISOS_NUCLEO,
        nome: NOME_MIGRACAO_CONFIG_AVISOS_NUCLEO,
        sql: SQL_NUCLEO_CONFIG_AVISOS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO,
        nome: NOME_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO,
        sql: SQL_NUCLEO_AGENTES_DEEPSEEK,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO,
        nome: NOME_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO,
        sql: SQL_NUCLEO_INDICES_ORQ_ESTADO,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_ADMIN_CHAT_NUCLEO,
        nome: NOME_MIGRACAO_ADMIN_CHAT_NUCLEO,
        sql: SQL_NUCLEO_ADMIN_CHAT,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_S24_SEM_LIMITE_NUCLEO,
        nome: NOME_MIGRACAO_S24_SEM_LIMITE_NUCLEO,
        sql: SQL_NUCLEO_S24_SEM_LIMITE,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_SERVIDORES_CF_ACCESS_NUCLEO,
        nome: NOME_MIGRACAO_SERVIDORES_CF_ACCESS_NUCLEO,
        sql: SQL_NUCLEO_SERVIDORES_CF_ACCESS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_AGENDA_FREIO_NUCLEO,
        nome: NOME_MIGRACAO_AGENDA_FREIO_NUCLEO,
        sql: SQL_NUCLEO_AGENDA_FREIO,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_REDEFINICAO_LIMITE_NUCLEO,
        nome: NOME_MIGRACAO_REDEFINICAO_LIMITE_NUCLEO,
        sql: SQL_NUCLEO_REDEFINICAO_LIMITE,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_APPS_ROTEADOR_NUCLEO,
        nome: NOME_MIGRACAO_APPS_ROTEADOR_NUCLEO,
        sql: SQL_NUCLEO_APPS_ROTEADOR,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CHAVES_CAMPOS_NUCLEO,
        nome: NOME_MIGRACAO_CHAVES_CAMPOS_NUCLEO,
        sql: SQL_NUCLEO_CHAVES_CAMPOS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_PROXIES_PROVEDORES_NUCLEO,
        nome: NOME_MIGRACAO_PROXIES_PROVEDORES_NUCLEO,
        sql: SQL_NUCLEO_PROXIES_PROVEDORES,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_TROCA_INLINE_NUCLEO,
        nome: NOME_MIGRACAO_TROCA_INLINE_NUCLEO,
        sql: SQL_NUCLEO_TROCA_INLINE,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_ORQ_ESTADO_REV_NUCLEO,
        nome: NOME_MIGRACAO_ORQ_ESTADO_REV_NUCLEO,
        sql: SQL_NUCLEO_ORQ_ESTADO_REV,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_ROTEADOR_EXTERNOS_NUCLEO,
        nome: NOME_MIGRACAO_ROTEADOR_EXTERNOS_NUCLEO,
        sql: SQL_NUCLEO_ROTEADOR_EXTERNOS,
    },
];

pub const MIGRACOES_EVENTOS: &[MigracaoSql<'static>] = &[
    MigracaoSql {
        versao: 1,
        nome: "001-esquema-eventos.sql",
        sql: SQL_EVENTOS_001,
    },
    MigracaoSql {
        versao: 2,
        nome: "002-webhook-entregas.sql",
        sql: SQL_EVENTOS_002,
    },
    MigracaoSql {
        versao: 3,
        nome: "003-eventos-consumo.sql",
        sql: SQL_EVENTOS_003,
    },
    MigracaoSql {
        versao: 4,
        nome: "004-agentes-contas-auditoria.sql",
        sql: SQL_EVENTOS_004,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CADERNOS_EVENTOS,
        nome: NOME_MIGRACAO_CADERNOS_EVENTOS,
        sql: SQL_EVENTOS_CADERNOS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_AUDITORIA_C5_EVENTOS,
        nome: NOME_MIGRACAO_AUDITORIA_C5_EVENTOS,
        sql: SQL_EVENTOS_AUDITORIA_C5,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_SERVIDORES_EVENTOS,
        nome: NOME_MIGRACAO_SERVIDORES_EVENTOS,
        sql: SQL_EVENTOS_SERVIDORES,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CLIENTES_NATIVOS_EVENTOS,
        nome: NOME_MIGRACAO_CLIENTES_NATIVOS_EVENTOS,
        sql: SQL_EVENTOS_CLIENTES_NATIVOS,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_ATESTACAO_EVENTOS,
        nome: NOME_MIGRACAO_ATESTACAO_EVENTOS,
        sql: SQL_EVENTOS_ATESTACAO,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_INSTALACAO_EVENTOS,
        nome: NOME_MIGRACAO_INSTALACAO_EVENTOS,
        sql: SQL_EVENTOS_INSTALACAO,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_CONTAS_CONCESSOES_EVENTOS,
        nome: NOME_MIGRACAO_CONTAS_CONCESSOES_EVENTOS,
        sql: SQL_EVENTOS_CONTAS_CONCESSOES,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_COLAB_GPU_EVENTOS,
        nome: NOME_MIGRACAO_COLAB_GPU_EVENTOS,
        sql: SQL_EVENTOS_COLAB_GPU,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_AUDITORIA_MEDICAO_USO_EVENTOS,
        nome: NOME_MIGRACAO_AUDITORIA_MEDICAO_USO_EVENTOS,
        sql: SQL_EVENTOS_AUDITORIA_MEDICAO_USO,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_INDICES_REGISTRO_EVENTOS,
        nome: NOME_MIGRACAO_INDICES_REGISTRO_EVENTOS,
        sql: SQL_EVENTOS_INDICES_REGISTRO,
    },
    MigracaoSql {
        versao: VERSAO_MIGRACAO_INDICES_EVENTOS_CONSUMO_EVENTOS,
        nome: NOME_MIGRACAO_INDICES_EVENTOS_CONSUMO_EVENTOS,
        sql: SQL_EVENTOS_INDICES_EVENTOS_CONSUMO,
    },
];

/// Objeto que uma migração oficial deixa no banco (`tipo`/`nome` como em `sqlite_master`, o nome
/// comparado sem diferenciar caixa; com `trecho`, o `sql` do objeto também precisa conter o trecho,
/// sem diferenciar caixa, para a migração que só recria objeto com o mesmo nome). Marca que aquela
/// migração passou pelo banco: o número em `user_version` sozinho não basta, porque as listas
/// congeladas do redesenho e dos clientes nativos reusam números (`052-clientes-nativos.sql`,
/// `053-instalacao-atualizacao-p11.sql` e `054-servidores-remotos-ssh.sql` no núcleo,
/// `005-clientes-nativos-eventos.sql` nos eventos) sem as oficiais de 050 em diante e de 004 em
/// diante. As sentinelas que separam esses bancos são as dessas migrações, objetos que só elas criam;
/// as das migrações de base (046–049, 001–003) também existem nas listas congeladas e ficam
/// declaradas só para que toda migração oficial tenha a sua: o teste
/// `toda_migracao_oficial_tem_sentinela_criada_por_ela` falha se alguém acrescentar migração sem
/// sentinela (ou com sentinela que a própria migração não deixa).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SentinelaMigracao {
    pub versao: u32,
    pub tipo: &'static str,
    pub nome: &'static str,
    pub trecho: Option<&'static str>,
}

const fn sentinela(versao: u32, tipo: &'static str, nome: &'static str) -> SentinelaMigracao {
    SentinelaMigracao {
        versao,
        tipo,
        nome,
        trecho: None,
    }
}

impl SentinelaMigracao {
    /// `tipo:nome` (e o trecho exigido, se houver), para mensagem de erro.
    pub fn descricao(&self) -> String {
        match self.trecho {
            Some(t) => format!("{}:{} com {t}", self.tipo, self.nome),
            None => format!("{}:{}", self.tipo, self.nome),
        }
    }
}

/// Diz se a sentinela `s` está no banco.
pub async fn sentinela_presente(pool: &SqlitePool, s: &SentinelaMigracao) -> Result<bool, Recusa> {
    let tem: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = ?1 AND lower(name) = lower(?2) \
          AND (?3 IS NULL OR instr(lower(sql), lower(?3)) > 0)",
    )
    .bind(s.tipo)
    .bind(s.nome)
    .bind(s.trecho)
    .fetch_one(pool)
    .await
    .map_err(|e| Recusa::erro_interno(format!("falha ao procurar sentinela de migração: {e}")))?;
    Ok(tem > 0)
}

/// Uma sentinela por migração de [`MIGRACOES_NUCLEO`], na mesma ordem.
pub const SENTINELAS_NUCLEO: &[SentinelaMigracao] = &[
    sentinela(46, "table", "conversas"),
    sentinela(47, "table", "webhook_fontes"),
    sentinela(48, "table", "areas"),
    sentinela(49, "table", "auth_contas"),
    sentinela(50, "table", "cofres_externos"),
    sentinela(
        VERSAO_MIGRACAO_CADERNOS_NUCLEO,
        "table",
        "arquivos_estado_previa",
    ),
    sentinela(
        VERSAO_MIGRACAO_PROMPTS_PRONTOS_NUCLEO,
        "table",
        "prompts_prontos",
    ),
    sentinela(
        VERSAO_MIGRACAO_AREAS_DOMINIO_NUCLEO,
        "index",
        "idx_drive_arquivos_area",
    ),
    // S2-WIRE (CADERNO-13): `servidores_ssh` só existe a partir da 055, e o domínio dos
    // servidores, que também aplica a 055, cria a mesma tabela; serve como está.
    sentinela(VERSAO_MIGRACAO_SERVIDORES_NUCLEO, "table", "servidores_ssh"),
    // A 056 cria dois índices; o do agendador é a prova de que ela rodou.
    sentinela(
        VERSAO_MIGRACAO_INDICES_NUCLEO,
        "index",
        "agendados_vencidos",
    ),
    // M1-WIRE (CADERNO-9): tabela que só a 057 cria (a lista congelada da crate a chamava de 052).
    sentinela(
        VERSAO_MIGRACAO_CLIENTES_NATIVOS_NUCLEO,
        "table",
        "dpop_jti_usados",
    ),
    // M1-WIRE-1b-b1 (CADERNO-9): tabela que só a 058 cria.
    sentinela(
        VERSAO_MIGRACAO_ATESTACAO_NUCLEO,
        "table",
        "aparelhos_atestacoes",
    ),
    // B3 (CADERNO-8 P11): tabela que só a 059 cria. A lista congelada do redesenho cria a mesma
    // tabela sob o número 053, mas não tem as sentinelas de 054 a 058, então não passa por aqui.
    sentinela(
        VERSAO_MIGRACAO_INSTALACAO_NUCLEO,
        "table",
        "atualizacao_estado",
    ),
    // M1(b) da atestação Android (CADERNO-9): gatilho que só a 060 cria.
    sentinela(
        VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO,
        "trigger",
        "trg_ap_atest_seriais_imutavel_upd",
    ),
    // Distribuição entre nós (D3): tabelas que só a 067 e a 068 criam.
    sentinela(VERSAO_MIGRACAO_NOS_AREAS_NUCLEO, "table", "nos_areas"),
    sentinela(
        VERSAO_MIGRACAO_DISTRIBUICAO_PREFERENCIAS_NUCLEO,
        "table",
        "distribuicao_preferencias",
    ),
    sentinela(
        VERSAO_MIGRACAO_DISTRIBUICAO_DECISOES_NUCLEO,
        "table",
        "distribuicao_decisoes",
    ),
    // Contas de IA sem teto fixo: a 074 só recria o gatilho com o mesmo nome; o que muda é o teto.
    SentinelaMigracao {
        versao: VERSAO_MIGRACAO_CONTAS_TETOS_NUCLEO,
        tipo: "trigger",
        nome: "trg_ag_contas_teto_pessoal",
        trecho: Some(">= 1000"),
    },
    // Compartilhar conta de IA: tabela que só a 075 cria.
    sentinela(
        VERSAO_MIGRACAO_CONTAS_CONCESSOES_NUCLEO,
        "table",
        "agentes_contas_concessoes",
    ),
    // Rascunhos da extensão do Chrome: tabela que só a 082 cria.
    sentinela(
        VERSAO_MIGRACAO_CHROME_RASCUNHOS_NUCLEO,
        "table",
        "chrome_rascunhos",
    ),
    // Cofre (M-a, M-b, M-c): a tabela que cada uma cria.
    sentinela(
        VERSAO_MIGRACAO_COFRE_ITENS_NUCLEO,
        "table",
        "cofre_concessoes",
    ),
    sentinela(
        VERSAO_MIGRACAO_CONECTOR_CHAVES_NUCLEO,
        "table",
        "conector_chaves",
    ),
    sentinela(
        VERSAO_MIGRACAO_CONECTOR_MODOS_NUCLEO,
        "table",
        "conector_modos",
    ),
    // Repasse de conta compartilhada: tabela que só a 087 cria.
    sentinela(
        VERSAO_MIGRACAO_CONTAS_REPASSE_NUCLEO,
        "table",
        "agentes_contas_perfis_repasse",
    ),
    // CorpPane 0.17.1 Frente C: índice de lembretes por conversa (088), passos pós-atualização
    // (089) e aparência padrão da empresa no login (090).
    sentinela(
        VERSAO_MIGRACAO_SESSOES_LEMBRETES_NUCLEO,
        "index",
        "idx_agendados_email_conv_estado",
    ),
    sentinela(
        VERSAO_MIGRACAO_INSTALACAO_PASSOS_NUCLEO,
        "table",
        "instalacao_passos_aplicados",
    ),
    sentinela(
        VERSAO_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO,
        "table",
        "aparencia_instancia",
    ),
    // Ideias, Rotinas Prontas e Brainstorming: tabela que só a 091 cria.
    sentinela(VERSAO_MIGRACAO_IDEIAS_PRONTAS_NUCLEO, "table", "ideias"),
    // Sincronização em nuvem: tabela que só a 092 cria.
    sentinela(
        VERSAO_MIGRACAO_SINCRONIZACAO_NUVEM_NUCLEO,
        "table",
        "nuvem_destinos",
    ),
    // Google Colab GPU/TPU: tabela principal criada pela 094.
    sentinela(VERSAO_MIGRACAO_COLAB_GPU_NUCLEO, "table", "colab_contas"),
    // Paridade da Caixa: tabela satélite que só a 095 cria.
    sentinela(
        VERSAO_MIGRACAO_CAIXA_ITENS_OPCOES_NUCLEO,
        "table",
        "itens_opcoes",
    ),
    // F0a da frente de plugins: gatilho de forma de `permitidas` que só a 097 cria.
    sentinela(
        VERSAO_MIGRACAO_CONECTORES_PERMITIDAS_NUCLEO,
        "trigger",
        "trg_conectores_funcionario_permitidas_ins",
    ),
    // F1 da frente de plugins: tabela que só a 098 cria.
    sentinela(
        VERSAO_MIGRACAO_PLUGINS_NUCLEO,
        "table",
        "plugins_instalados",
    ),
    // F4 da frente de plugins: tabela que só a 099 cria.
    sentinela(
        VERSAO_MIGRACAO_PLUGINS_PROCESSO_NUCLEO,
        "table",
        "plugins_processo",
    ),
    //  N2: tabela que só a 100 cria.
    sentinela(
        VERSAO_MIGRACAO_PLUGINS_REVISAO_NUCLEO,
        "table",
        "plugins_revisoes",
    ),
    // Borda (R5): tabela que só a 101 cria.
    sentinela(VERSAO_MIGRACAO_BORDA_NUCLEO, "table", "borda_mudancas"),
    // M4 + M5 (reservas de modelo da equipe): tabela que só a 102 cria.
    sentinela(
        VERSAO_MIGRACAO_EQUIPE_RESERVAS_NUCLEO,
        "table",
        "funcionarios_reserva",
    ),
    // Estratégia de ordenação da fila de contas: coluna `estrategia` em `agentes_fila_config` (103).
    SentinelaMigracao {
        versao: VERSAO_MIGRACAO_FILA_ESTRATEGIA_NUCLEO,
        tipo: "table",
        nome: "agentes_fila_config",
        trecho: Some("estrategia"),
    },
    // Mapa da sincronização do legado: `legado_mapa` (104).
    sentinela(VERSAO_MIGRACAO_LEGADO_MAPA_NUCLEO, "table", "legado_mapa"),
    // Opção `mesmo_site_aceito` da hospedagem: coluna em `hospedagem_config` (105).
    SentinelaMigracao {
        versao: VERSAO_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO,
        tipo: "table",
        nome: "hospedagem_config",
        trecho: Some("mesmo_site_aceito"),
    },
    // Hospedagem por caminho: coluna `host_hospedagem` em `hospedagem_config` (106).
    SentinelaMigracao {
        versao: VERSAO_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO,
        tipo: "table",
        nome: "hospedagem_config",
        trecho: Some("host_hospedagem"),
    },
    // Satélites da sincronização do legado: `legado_anexos` (107).
    sentinela(
        VERSAO_MIGRACAO_LEGADO_SATELITES_NUCLEO,
        "table",
        "legado_anexos",
    ),
    // Consumo integrado no CorpPane: histórico semanal e avisos no sino (108).
    sentinela(
        VERSAO_MIGRACAO_CONSUMO_COTAS_NUCLEO,
        "table",
        "agentes_cotas_semanas",
    ),
    // Unicidade de `(destino_id, chave_remota)` em `nuvem_vinculos` (achado #4, 109).
    sentinela(
        VERSAO_MIGRACAO_NUVEM_CHAVE_UNICA_NUCLEO,
        "index",
        "idx_nuvem_vinculos_destino_chave",
    ),
    // Tokens gerenciáveis para MCP externo (`mcp_tokens_externos`, 110).
    sentinela(
        VERSAO_MIGRACAO_MCP_EXTERNO_NUCLEO,
        "table",
        "mcp_tokens_externos",
    ),
    // Liberação do provedor Gemini nas contas de agente (`v_ag_contas_gemini_habilitado`, 111).
    sentinela(
        VERSAO_MIGRACAO_HABILITAR_GEMINI_NUCLEO,
        "view",
        "v_ag_contas_gemini_habilitado",
    ),
    // Catálogo de proxies conectados e histórico (`proxies_conectados`, 112).
    sentinela(
        VERSAO_MIGRACAO_PROXIES_NUCLEO,
        "table",
        "proxies_conectados",
    ),
    // E-mail inteiro da conta de agente (#104672): coluna `identificacao` em `agentes_contas` (113).
    // O trecho tem o espaço: `identificacao_mascarada TEXT` (050) não casa com ele.
    SentinelaMigracao {
        versao: VERSAO_MIGRACAO_CONTAS_IDENTIFICACAO_NUCLEO,
        tipo: "table",
        nome: "agentes_contas",
        trecho: Some("identificacao TEXT"),
    },
    // Provedores LastPass e Bitwarden no CHECK de `cofres_externos` (114).
    SentinelaMigracao {
        versao: VERSAO_MIGRACAO_COFRES_PROVEDORES_NUCLEO,
        tipo: "table",
        nome: "cofres_externos",
        trecho: Some("'bitwarden'"),
    },
    // Preferências da tela `/config/avisos` (115).
    SentinelaMigracao {
        versao: VERSAO_MIGRACAO_CONFIG_AVISOS_NUCLEO,
        tipo: "table",
        nome: "config_avisos_pessoa",
        trecho: None,
    },
    // Provedor `deepseek` no CHECK das contas de agentes (116). A 050 não o traz.
    SentinelaMigracao {
        versao: VERSAO_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO,
        tipo: "table",
        nome: "agentes_contas",
        trecho: Some("'deepseek'"),
    },
    // Índices aditivos de `GET /api/orq/estado` (117).
    sentinela(
        VERSAO_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO,
        "index",
        "idx_conversas_mae_id",
    ),
    // Fila S-24 genérica de controle administrativo pelo chat/Caixa (118).
    sentinela(
        VERSAO_MIGRACAO_ADMIN_CHAT_NUCLEO,
        "table",
        "admin_chat_pedidos",
    ),
    // Remoção do teto de 600 s em `servidores_ssh_pedidos_s24` (119).
    SentinelaMigracao {
        versao: VERSAO_MIGRACAO_S24_SEM_LIMITE_NUCLEO,
        tipo: "table",
        nome: "servidores_ssh_pedidos_s24",
        trecho: Some("315360000"),
    },
    // Suporte opcional a Service Token Cloudflare Access no cofre em `servidores_ssh` (120).
    SentinelaMigracao {
        versao: VERSAO_MIGRACAO_SERVIDORES_CF_ACCESS_NUCLEO,
        tipo: "table",
        nome: "servidores_ssh",
        trecho: Some("cf_access_token_cofre_id"),
    },
    // Motivo `freio` em `agenda_itens.suspensa_por` (121).
    SentinelaMigracao {
        versao: VERSAO_MIGRACAO_AGENDA_FREIO_NUCLEO,
        tipo: "table",
        nome: "agenda_itens",
        trecho: Some("'freio'"),
    },
    // Política e estado de redefinição de limite (banked limit reset, 122).
    sentinela(
        VERSAO_MIGRACAO_REDEFINICAO_LIMITE_NUCLEO,
        "table",
        "agentes_redefinicoes_limite",
    ),
    // Apps usando o roteador do CorpPane com chats visíveis ou ocultos (123).
    sentinela(
        VERSAO_MIGRACAO_APPS_ROTEADOR_NUCLEO,
        "table",
        "apps_roteador_consentimentos",
    ),
    // Campos declarados em pedidos de chave e credenciais compostas no cofre (124).
    SentinelaMigracao {
        versao: VERSAO_MIGRACAO_CHAVES_CAMPOS_NUCLEO,
        tipo: "table",
        nome: "chaves_cofre",
        trecho: Some("campos_meta_json"),
    },
    // Provedores externos de proxies (Proxy-Seller API v2, 125).
    sentinela(
        VERSAO_MIGRACAO_PROXIES_PROVEDORES_NUCLEO,
        "table",
        "proxies_provedores",
    ),
    // Troca inline de agente/modelo com 1 thread -> N sessões (126).
    sentinela(
        VERSAO_MIGRACAO_TROCA_INLINE_NUCLEO,
        "table",
        "thread_sessoes",
    ),
    // Revisão semântica e índices para `GET /api/orq/estado` (127).
    sentinela(
        VERSAO_MIGRACAO_ORQ_ESTADO_REV_NUCLEO,
        "table",
        "orq_estado_rev",
    ),
    // Tokens de clientes externos do roteador de IA (128).
    sentinela(
        VERSAO_MIGRACAO_ROTEADOR_EXTERNOS_NUCLEO,
        "table",
        "roteador_tokens_externos",
    ),
];

/// Uma sentinela por migração de [`MIGRACOES_EVENTOS`], na mesma ordem.
pub const SENTINELAS_EVENTOS: &[SentinelaMigracao] = &[
    sentinela(1, "table", "eventos"),
    sentinela(2, "table", "webhook_entregas"),
    sentinela(3, "table", "eventos_consumo"),
    sentinela(4, "table", "agentes_contas_auditoria"),
    sentinela(
        VERSAO_MIGRACAO_CADERNOS_EVENTOS,
        "table",
        "agenda_execucoes_log",
    ),
    // A 006 só recria `auditoria_c5` com o mesmo nome: o que muda é a categoria `catalogo` no CHECK.
    SentinelaMigracao {
        versao: VERSAO_MIGRACAO_AUDITORIA_C5_EVENTOS,
        tipo: "table",
        nome: "auditoria_c5",
        trecho: Some("'catalogo'"),
    },
    // S2-WIRE (CADERNO-13): a trilha de auditoria só existe a partir da 008; serve como está.
    sentinela(
        VERSAO_MIGRACAO_SERVIDORES_EVENTOS,
        "table",
        "servidores_ssh_auditoria",
    ),
    // M1-WIRE (CADERNO-9): trilha que só a 009 cria (a lista congelada da crate a chamava de 005).
    sentinela(
        VERSAO_MIGRACAO_CLIENTES_NATIVOS_EVENTOS,
        "table",
        "eventos_seguranca_aparelhos",
    ),
    // M1-WIRE-1b-b1: a 010 só recria `eventos_seguranca_aparelhos` com o mesmo nome; o que muda é o
    // CHECK com os tipos da atestação.
    SentinelaMigracao {
        versao: VERSAO_MIGRACAO_ATESTACAO_EVENTOS,
        tipo: "table",
        nome: "eventos_seguranca_aparelhos",
        trecho: Some("'atestacao_registrada'"),
    },
    // B3 (CADERNO-8 P11): trilha que só a 011 cria (a lista congelada do redesenho a chamava de 006).
    sentinela(
        VERSAO_MIGRACAO_INSTALACAO_EVENTOS,
        "table",
        "atualizacao_auditoria_ext",
    ),
    // A 012 só recria `agentes_contas_auditoria` com o mesmo nome; o que muda é o CHECK de `acao`.
    SentinelaMigracao {
        versao: VERSAO_MIGRACAO_CONTAS_CONCESSOES_EVENTOS,
        tipo: "table",
        nome: "agentes_contas_auditoria",
        trecho: Some("'concessao_criada'"),
    },
    // Google Colab GPU/TPU: trilha append-only criada pela 013.
    sentinela(
        VERSAO_MIGRACAO_COLAB_GPU_EVENTOS,
        "table",
        "colab_auditoria",
    ),
    // Ação `medicao_uso` no CHECK de `agentes_contas_auditoria` (014).
    SentinelaMigracao {
        versao: VERSAO_MIGRACAO_AUDITORIA_MEDICAO_USO_EVENTOS,
        tipo: "table",
        nome: "agentes_contas_auditoria",
        trecho: Some("'medicao_uso'"),
    },
    // Índice composto `idx_registro_email_acao_em` em `registro` (015).
    sentinela(
        VERSAO_MIGRACAO_INDICES_REGISTRO_EVENTOS,
        "index",
        "idx_registro_email_acao_em",
    ),
    // Índices completos em `eventos_consumo` (016).
    sentinela(
        VERSAO_MIGRACAO_INDICES_EVENTOS_CONSUMO_EVENTOS,
        "index",
        "idx_ev_consumo_sessao_nome_ev",
    ),
];

pub const MIGRACOES_BUSCA: &[MigracaoSql<'static>] = &[MigracaoSql {
    versao: VERSAO_ESQUEMA_BUSCA,
    nome: "001-esquema-busca.sql",
    sql: SQL_BUSCA_001,
}];

/// Destino de cada tabela no split de três arquivos SQLite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinoBanco {
    Nucleo,
    Eventos,
    Busca,
    DescartadaRoteador,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistroTabela {
    pub nome: &'static str,
    pub destino: DestinoBanco,
    pub origem_ts: bool,
    pub observacao: &'static str,
}

/// Inventário completo das 46 tabelas da v45 TS mais as 2 novas tabelas do split (`sessao_eventos`, `conversas_fts`),
/// as tabelas criadas pelas migrações oficiais seguintes e as próprias dos cadernos de backend.
pub const INVENTARIO_TABELAS: &[RegistroTabela] = &[
    // nucleo.db (40 tabelas transacionais)
    RegistroTabela {
        nome: "pessoas",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "coluna de área higienizada para area_trabalho",
    },
    RegistroTabela {
        nome: "startups",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "coluna de área higienizada para area_trabalho",
    },
    RegistroTabela {
        nome: "setores",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "departamentos por startup ou transversais",
    },
    RegistroTabela {
        nome: "funcionarios",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "agentes especializados e escopo de escrita",
    },
    RegistroTabela {
        nome: "benchmarks",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "catálogo de modelos por especialidade",
    },
    RegistroTabela {
        nome: "empresa_config",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "configurações chave-valor globais",
    },
    RegistroTabela {
        nome: "memorias",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "indexada em busca.db (memorias_fts); area_id desde a v54 (A-3a)",
    },
    RegistroTabela {
        nome: "trocas",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "consultas, repasses e revisões",
    },
    RegistroTabela {
        nome: "conversas",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "coluna de área higienizada para area_trabalho; indexada em conversas_fts",
    },
    RegistroTabela {
        nome: "itens",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "pedidos da Caixa; coluna de área higienizada para area_trabalho",
    },
    RegistroTabela {
        nome: "duvidas",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "dúvidas de conversas/rotinas; coluna de área higienizada para area_trabalho",
    },
    RegistroTabela {
        nome: "entregas",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "branches prontos para subida e revisão de risco",
    },
    RegistroTabela {
        nome: "lotes",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "agrupamento de entregas por produto",
    },
    RegistroTabela {
        nome: "retomadas",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "política e histórico de retomadas",
    },
    RegistroTabela {
        nome: "agendados",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "agendamentos por horário/evento; coluna de área higienizada para area_trabalho",
    },
    RegistroTabela {
        nome: "rotinas_so",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "rotinas de agente/script + propostas; coluna de área higienizada para area_trabalho",
    },
    RegistroTabela {
        nome: "rotinas_execucoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "histórico recente de execuções por rotina",
    },
    RegistroTabela {
        nome: "drive_arquivos",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "catálogo de arquivos versionados do Drive; area_id desde a v54 (A-3a)",
    },
    RegistroTabela {
        nome: "drive_versoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "histórico de versões do Drive",
    },
    RegistroTabela {
        nome: "conectores",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "servidores MCP externos e segredos cifrados pelo cofre",
    },
    RegistroTabela {
        nome: "conectores_funcionario",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "permissões de conector por funcionário",
    },
    RegistroTabela {
        nome: "conector_chamadas",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "auditoria e fila de aprovação de chamadas de conector",
    },
    RegistroTabela {
        nome: "computadores",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "estado de navegador por funcionário",
    },
    RegistroTabela {
        nome: "navegadores_site",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "perfis isolados por site",
    },
    RegistroTabela {
        nome: "nuvem_chaves",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "pool de chaves de navegador em nuvem (cifradas)",
    },
    RegistroTabela {
        nome: "nuvem_logins",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "contextos de login na nuvem",
    },
    RegistroTabela {
        nome: "nuvem_sessoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "sessões e tarefas em navegador na nuvem",
    },
    RegistroTabela {
        nome: "desktop_nos",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "nós pareados e capacidades",
    },
    RegistroTabela {
        nome: "desktop_pareamentos",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "códigos curtos de pareamento de nó",
    },
    RegistroTabela {
        nome: "desktop_tarefas",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "fila de tarefas despachadas para nós",
    },
    RegistroTabela {
        nome: "desktop_sessoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "espelho de sessões executadas em nós",
    },
    RegistroTabela {
        nome: "desktop_sessao_mensagens",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "mensagens espelhadas das sessões de nó",
    },
    RegistroTabela {
        nome: "chrome_sessoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "extensões Chrome pareadas",
    },
    RegistroTabela {
        nome: "chrome_pareamentos",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "códigos curtos de pareamento da extensão",
    },
    RegistroTabela {
        nome: "chrome_comandos",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "fila e histórico de comandos da extensão",
    },
    RegistroTabela {
        nome: "wiki_projetos",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "projetos de base de conhecimento; area_id desde a v54 (A-3a)",
    },
    RegistroTabela {
        nome: "wiki_fontes",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "fontes brutas de ingestão da Wiki",
    },
    RegistroTabela {
        nome: "wiki_paginas",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "páginas compiladas; indexada em busca.db (wiki_paginas_fts)",
    },
    RegistroTabela {
        nome: "wiki_revisoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "fila de revisão humana da Wiki",
    },
    RegistroTabela {
        nome: "wiki_ingestoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: true,
        observacao: "fila persistente de ingestão em dois passos",
    },
    RegistroTabela {
        nome: "webhook_fontes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "fontes de webhook entrante (Bearer, URL-token e HMAC) com fan-out",
    },
    RegistroTabela {
        nome: "eventos_chaves",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "chaves de API escopadas para ingestão de eventos externo.*",
    },
    RegistroTabela {
        nome: "gatilho_regras",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "regras de fan-out para tarefa, Caixa e webhook de saída (SSRF R12)",
    },
    RegistroTabela {
        nome: "areas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "áreas reais de trabalho no formato canônico do Caderno 3 §7.1 (v49)",
    },
    RegistroTabela {
        nome: "areas_membros",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "membros e papel por área com FK para auth_contas(pessoa) (Caderno 3 §7.1, v49)",
    },
    // Caderno 3 §7.1 + N2c-0 (v49)
    RegistroTabela {
        nome: "auth_instalacao_estado",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "estado global de segurança e política da instalação (C3 §7.1, v49)",
    },
    RegistroTabela {
        nome: "auth_contas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "contas locais e identidade canônica S-4 (substitui CONTAS do redb e pessoa_identidades, v49)",
    },
    RegistroTabela {
        nome: "auth_passkeys",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "credenciais Passkey/WebAuthn cifradas (C3 §7.1, v49)",
    },
    RegistroTabela {
        nome: "auth_codigos_recuperacao",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "códigos descartáveis de recuperação 2FA (C3 §7.1, v49)",
    },
    RegistroTabela {
        nome: "auth_desafios",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "desafios curtos de autenticação, Nível 3 e reauth titular (C3 §7.1, v49)",
    },
    RegistroTabela {
        nome: "auth_recuperacao_senha",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "tokens de recuperação de senha (C3 §7.1, v49)",
    },
    RegistroTabela {
        nome: "auth_convites",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "convites de pessoas e bootstrap do 1º admin (C3 §7.1, v49)",
    },
    RegistroTabela {
        nome: "sessoes_web",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "sessões web __Host-motor_web (substitui SESSOES_WEB do redb, v49)",
    },
    RegistroTabela {
        nome: "auth_aparelhos_confiaveis",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "aparelhos lembrados para 2FA web (C3 §7.1, v49)",
    },
    RegistroTabela {
        nome: "auth_origens_conhecidas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "origens conhecidas para alertas ENT-05 (C3 §7.1, v49)",
    },
    RegistroTabela {
        nome: "auth_tentativas_conta",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "contadores persistentes por conta real fora de LRU (CM-7.1, v49)",
    },
    RegistroTabela {
        nome: "sessoes_dispositivo",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "dispositivos pareados Desktop/Mobile/PWA (CM-8, v49)",
    },
    RegistroTabela {
        nome: "aparelhos_tokens_acesso",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "access tokens curtos vinculados a aparelho (CM-11, v49)",
    },
    RegistroTabela {
        nome: "aparelhos_tokens_refresh",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "famílias de refresh token rotativo (CM-12, v49)",
    },
    RegistroTabela {
        nome: "aparelhos_tokens_avisos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "tokens somente leitura avisos:ler (CM-24.3, v49)",
    },
    RegistroTabela {
        nome: "aparelhos_pareamento_desafios",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "desafios de pareamento QR/código curto/SAS (CM-9/CM-10, v49)",
    },
    RegistroTabela {
        nome: "pessoas_apps_acesso",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "acesso granular por pessoa e app hospedado (C3 §7.1, v49)",
    },
    RegistroTabela {
        nome: "nos_usuarios_so",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "isolamento de nós por usuário de SO (A7/CM-4, v49)",
    },
    RegistroTabela {
        nome: "nos_autorizados_so",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "pessoas autorizadas por nó sob isolamento de SO (A7/CM-4, v49)",
    },
    RegistroTabela {
        nome: "ajudante_operacoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "trilha transacional e idempotência do ajudante (C3 §7.1, v49)",
    },
    RegistroTabela {
        nome: "backup_config",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "configuração de backup cifrado R2 (C3 §7.1, v49)",
    },
    RegistroTabela {
        nome: "backup_execucoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "execuções de backup unificado (C3 §7.1, v49)",
    },
    RegistroTabela {
        nome: "diario_seguranca_a5",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "diário append-only encadeado HMAC-SHA256 pré-rollback A5 (C3 §7.1, v49)",
    },
    RegistroTabela {
        nome: "idempotencia_http",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "idempotência HTTP unificada 7 dias (CM-31 / C5 §8.1, v49)",
    },
    RegistroTabela {
        nome: "uploads_sessoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "sessões de upload resumível tus (CM-32 / C5 §8.1, v49)",
    },
    RegistroTabela {
        nome: "bilhetes_app",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "bilhetes One-Time POST Exchange para apps/publicados/prévias (CM-19 / C4 §8, v49)",
    },
    RegistroTabela {
        nome: "push_inscricoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "inscrições de push APNs/FCM/Web Push (CM-25, v49)",
    },
    RegistroTabela {
        nome: "push_preferencias",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "preferências de push e janela de silêncio por pessoa (CM-26, v49)",
    },
    RegistroTabela {
        nome: "estados_leitura",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "cursores de leitura por recurso em seq_global (CM-25.3, v49)",
    },
    RegistroTabela {
        nome: "eventos_outbox",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "outbox transacional de eventos copiados para eventos_consumo em eventos.db (CM-2.4, v49)",
    },
    RegistroTabela {
        nome: "servico_meta",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "metadados do servico (substitui META do estado.redb, v49)",
    },
    RegistroTabela {
        nome: "servico_nos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "nós pareados e cursores do contrato (substitui NOS do estado.redb, v49)",
    },
    RegistroTabela {
        nome: "servico_pareamento_codigos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "códigos de pareamento de nó por resumo (substitui CODIGOS do estado.redb, v49)",
    },
    RegistroTabela {
        nome: "servico_pareamento_tentativas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "tentativas de pareamento de nó (substitui TENTATIVAS do estado.redb, v49)",
    },
    RegistroTabela {
        nome: "servico_sessoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "projeção de sessões do contrato (substitui SESSOES do estado.redb, v49)",
    },
    RegistroTabela {
        nome: "servico_sessoes_filhas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "índice mãe→filha de equipes de sessões (substitui EQUIPE_FILHAS do estado.redb, v49)",
    },
    RegistroTabela {
        nome: "servico_permissoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "projeção de pedidos de permissão pendentes (substitui PERMISSOES do estado.redb, v49)",
    },
    RegistroTabela {
        nome: "servico_ferramentas_credenciais",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "credenciais temporárias de servidores de ferramentas (substitui CREDENCIAIS do estado.redb, v49)",
    },
    RegistroTabela {
        nome: "servico_eventos_dedup",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "deduplicação atômica (no, epoca, seq) -> (evento_id, seq_global) na mesma transação do outbox (v49)",
    },
    RegistroTabela {
        nome: "servico_auditoria_outbox",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "outbox transacional de auditoria copiado para registro em eventos.db (v49)",
    },
    RegistroTabela {
        nome: "servico_migracao_redb",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "marca idempotente de importação concluída do redb (CM-2.3, v49)",
    },
    // N2d C1 + C2 (v50): pré-requisitos C5 §8.1 + C6 v1.5 §6.1.B/C + C10 v1.6 §7.1.B
    RegistroTabela {
        nome: "cofres_externos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "cofres locais e externos para chaves gerenciadas (C5 §8.1, v50)",
    },
    RegistroTabela {
        nome: "cofres_acessos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "membros com acesso a cofres restritos (C5 §8.1, v50)",
    },
    RegistroTabela {
        nome: "chaves_cofre",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "chaves cifradas via HKDF-v2 ou referências externas (C5 §8.1, v50)",
    },
    RegistroTabela {
        nome: "agenda_itens",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "registro unificado de agendamentos (C6 §6.1.B, v50)",
    },
    RegistroTabela {
        nome: "agenda_leases",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "lease atômico com fencing_token monotônico (C6 §6.1.B, v50)",
    },
    RegistroTabela {
        nome: "avisos_central",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "central unificada de avisos deduplicados (C6 §6.1.B, v50)",
    },
    RegistroTabela {
        nome: "avisos_contadores",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "contadores O(1) de avisos não lidos por pessoa (C6 §6.1.B, v50)",
    },
    RegistroTabela {
        nome: "agentes_cotas_estado",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "estado de cota independente por (provedor, conta_id, grupo_cota) (C6 v1.5 §6.1.B, v50)",
    },
    RegistroTabela {
        nome: "agenda_esperas_limite",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "espera e retomada automática no limite + limitado_modelo (C6 v1.5 §6.1.B, v50)",
    },
    RegistroTabela {
        nome: "agenda_esperas_no",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "espera por nó pareado sob isolamento A7 (C6 §6.1.B, v50)",
    },
    RegistroTabela {
        nome: "agentes_contas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "cadastro canônico de contas de agentes pessoais e do time (C10 v1.6 §7.1.B, v50)",
    },
    RegistroTabela {
        nome: "agentes_contas_perfis",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "materialização de conta por nó (C10 v1.6 §7.1.B, v50)",
    },
    RegistroTabela {
        nome: "agentes_provedores_nos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "estado de bloqueio/liberação de provedor por nó (C10 v1.6 §7.1.B, v50)",
    },
    RegistroTabela {
        nome: "agentes_contas_acessos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "lista de pessoas autorizadas em conta do time (C10 v1.6 §7.1.B, v50)",
    },
    RegistroTabela {
        nome: "agentes_contas_concessoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "uso de conta pessoal liberado pelo dono a outra pessoa, com revogação (075)",
    },
    RegistroTabela {
        nome: "agentes_contas_perfis_repasse",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "marca do perfil sem chave de quem recebe conta compartilhada, por concessão (087)",
    },
    RegistroTabela {
        nome: "agentes_contas_tetos_pessoa",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "teto diário por pessoa numa conta compartilhada ou do time (075)",
    },
    RegistroTabela {
        nome: "agentes_contas_regras",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "regra por pessoa e provedor (so_propria/sempre_time/propria_senao_time) (C10 §7.1.B, v50)",
    },
    RegistroTabela {
        nome: "agentes_contas_padrao",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "conta padrão por pessoa e provedor (C10 §7.1.B, v50)",
    },
    RegistroTabela {
        nome: "agentes_contas_conversas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "vínculo de conta por conversa/sessão do motor (C10 §7.1.B, v50)",
    },
    RegistroTabela {
        nome: "agentes_contas_logins",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "máquina de estados de login conduzido sem segredos (C10 §7.1.B, v50)",
    },
    RegistroTabela {
        nome: "agentes_fila_config",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "política de contingência no limite por pessoa (C10 §7.1.B, v50)",
    },
    RegistroTabela {
        nome: "agentes_fila_itens",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "ordem de contas na contingência de limite (C10 §7.1.B, v50)",
    },
    RegistroTabela {
        nome: "agentes_consumo_diario",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "contadores diários de consumo mantidos na escrita (C10 §7.1.B, v50)",
    },
    RegistroTabela {
        nome: "agentes_consumo_sessoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "deduplicação diária de contagem de sessões no consumo (C10 §7.1.B, v50)",
    },
    RegistroTabela {
        nome: "agentes_alcance_sinais",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "tabela transitória de disparo único de limpeza de alcance (C10 §7.1.B, v50)",
    },
    RegistroTabela {
        nome: "agentes_modelos_restricoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "restrições por modelo individual credito_aparte/limitado_modelo (C6 v1.5 §6.1.C, v50)",
    },
    RegistroTabela {
        nome: "agentes_redefinicoes_limite",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "estado e histórico de redefinição gratuita de limite (banked reset) por conta (v119)",
    },
    // eventos.db (2 migradas do TS + 7 novas)
    RegistroTabela {
        nome: "agentes_contas_auditoria",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "trilha append-only de contas de agentes, logins e perfis sem segredos (C10 §7.2, v4)",
    },
    RegistroTabela {
        nome: "eventos",
        destino: DestinoBanco::Eventos,
        origem_ts: true,
        observacao: "eventos de domínio/externos movidos para eventos.db",
    },
    RegistroTabela {
        nome: "registro",
        destino: DestinoBanco::Eventos,
        origem_ts: true,
        observacao: "trilha append-only movida para eventos.db",
    },
    RegistroTabela {
        nome: "sessao_eventos",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "log append-only de eventos de sessão por época e sequência",
    },
    RegistroTabela {
        nome: "webhook_entregas",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "trilha append-only de entregas de webhook e dados extraídos para reenvio",
    },
    RegistroTabela {
        nome: "webhook_dedup",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "deduplicação atômica UNIQUE(fonte_id, chave_entrega) por janela de tempo",
    },
    RegistroTabela {
        nome: "eventos_consumo",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "linha do tempo pública unificada com cursor versionado seq_global (CM-29, v3)",
    },
    RegistroTabela {
        nome: "eventos_consumo_meta",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "contadores O(1) mantidos por gatilho para retenção e evento_id (v3)",
    },
    RegistroTabela {
        nome: "push_entregas",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "trilha append-only de entregas de push (CM-2.1, v3)",
    },
    // busca.db (2 FTS5 migradas + 1 nova)
    RegistroTabela {
        nome: "memorias_fts",
        destino: DestinoBanco::Busca,
        origem_ts: true,
        observacao: "FTS5 reconstruível desacoplado de triggers cross-DB",
    },
    RegistroTabela {
        nome: "wiki_paginas_fts",
        destino: DestinoBanco::Busca,
        origem_ts: true,
        observacao: "FTS5 reconstruível desacoplado de triggers cross-DB",
    },
    RegistroTabela {
        nome: "conversas_fts",
        destino: DestinoBanco::Busca,
        origem_ts: false,
        observacao: "FTS5 reconstruível de conversas",
    },
    // Descartadas (exclusivas do roteador de transição)
    RegistroTabela {
        nome: "coletas",
        destino: DestinoBanco::DescartadaRoteador,
        origem_ts: true,
        observacao: "retrato periódico do cron roteador; aposentada com o motor nativo",
    },
    RegistroTabela {
        nome: "envios",
        destino: DestinoBanco::DescartadaRoteador,
        origem_ts: true,
        observacao: "fila de conferência por varredura de arquivo; substituída por entrega idempotente do motor",
    },
    // Tabelas próprias dos cadernos de backend (migração consolidada 051 / 005).
    RegistroTabela {
        nome: "oidc_estados",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C3 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "arquivos_estado_previa",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "hospedagem_config",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "apps_hospedados",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "apps_publicacoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "apps_despublicacao_confirmacoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "apps_papeis_pessoa",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "apps_atalhos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "apps_manuais",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "apps_fixados_pessoa",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "apps_sessoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "apps_rascunhos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "apps_mcp_vinculos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "apps_avisos_nonces",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "publicados",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "publicados_tentativas_senha",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "apps_cartoes_confirmacao",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "apps_mcp_provas_humanas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C4 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "agenda_scripts",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C6 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "agenda_execucoes_hist",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C6 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "agenda_migracao_estado",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C6 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "rede_config",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "rede_politica_versoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "rede_alteracoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "rede_portas_restritas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "rede_portas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "rede_faixas_reservadas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "rede_protegidos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "rede_bloqueios",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "rede_contadores",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "rede_classes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "rede_limites",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "rede_marcos_interface",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "rede_escudo_resumos_emitidos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "navegador_perfis",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C7 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "navegador_contadores",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C7 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "navegador_ajudas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C7 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "navegador_sessoes_cdp",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C7 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "proxy_warp_config",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C7 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "proxy_warp_ajudante_ops",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C7 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "navegador_rotas_saida",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C7 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "no_proxy_preferencias",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C7 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "no_proxy_consentimentos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C7 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "no_proxy_pedidos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C7 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "no_proxy_credenciais",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C7 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "chrome_sessoes_ext_v3",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C7 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "versoes_sync_config",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C5 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "versoes_marcas_turno",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C5 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "terminal_sessoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C5 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "instrucoes_geradas_estado",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C5 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "habilidades_instaladas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C5 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "habilidades_quarentena",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C5 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "ditado_config",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C5 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "ditado_glossario",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C5 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "chaves_pedidos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C5 — migração consolidada dos cadernos (051)",
    },
    RegistroTabela {
        nome: "prompts_prontos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C5 — prompts prontos customizados (C5-34.4, migração 052)",
    },
    RegistroTabela {
        nome: "dpop_jti_usados",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C9 — Clientes Nativos, anti-replay de provas DPoP por aparelho (CM-11) (057)",
    },
    RegistroTabela {
        nome: "aparelhos_pareamento_meta",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C9 — Clientes Nativos, Commit-then-Reveal do pareamento (CM-10) (057)",
    },
    RegistroTabela {
        nome: "aparelhos_refresh_graca",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C9 — Clientes Nativos, graça de 30 s na rotação do refresh (CM-12.3) (057)",
    },
    RegistroTabela {
        nome: "desafios_nivel3_itens",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C9 — Clientes Nativos, itens canônicos do Nível 3 / lote A5 (CM-27) (057)",
    },
    RegistroTabela {
        nome: "a4_entregas_cursor",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C9 — Clientes Nativos, cursor monotônico da Guarda A4 (CM-28.3) (057)",
    },
    RegistroTabela {
        nome: "avisos_refs_push",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C9 — Clientes Nativos, refs opacas de avisos (#897, CM-24.3) (057)",
    },
    RegistroTabela {
        nome: "push_inscricoes_estado",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C9 — Clientes Nativos, backoff e quarentena 410 do push (CM-25) (057)",
    },
    RegistroTabela {
        nome: "push_foco_ativo",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C9 — Clientes Nativos, foco ativo que suprime push (CM-25.2) (057)",
    },
    RegistroTabela {
        nome: "push_dedup_chaves",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C9 — Clientes Nativos, dedup de envio de push (057)",
    },
    RegistroTabela {
        nome: "midias_objetos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C9 — Clientes Nativos, objetos de mídia com ETag forte para Range 206 (CM-34.5) (057)",
    },
    RegistroTabela {
        nome: "webauthn_challenges_consumidos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C9 — Clientes Nativos, uso único de challenge WebAuthn (057)",
    },
    RegistroTabela {
        nome: "aparelhos_atestacao_desafios",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C9 — Clientes Nativos, nonce de uso único da atestação do aparelho (CM-27) (058)",
    },
    RegistroTabela {
        nome: "aparelhos_atestacoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C9 — Clientes Nativos, atestação aceita da chave do aparelho (CM-27) (058; séries da cadeia na 060)",
    },
    RegistroTabela {
        nome: "aparelhos_pareamento_origens",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C9 — Clientes Nativos, origem de cada pedido de pareamento (CM-9.3) (058)",
    },
    RegistroTabela {
        nome: "instalacao_estado",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C8 — estado da instalação local, singleton (059)",
    },
    RegistroTabela {
        nome: "atualizacao_estado",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C8 — estado da atualização assinada e marca d'água anti-downgrade, singleton (059)",
    },
    RegistroTabela {
        nome: "atualizacao_chaves_revogadas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C8 — chaves Minisign revogadas, irreversível (059)",
    },
    RegistroTabela {
        nome: "atualizacao_quarentena",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C8 — quarentena de versões que falharam (059)",
    },
    RegistroTabela {
        nome: "atualizacao_historico",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C8 — histórico de atualizações e rollbacks (059)",
    },
    RegistroTabela {
        nome: "atualizacao_componentes_estado",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C8 — drenagem e versão de cada componente (ADM-07) (059)",
    },
    RegistroTabela {
        nome: "infra_receitas_execucoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C8 — execuções das 6 receitas idempotentes (059)",
    },
    RegistroTabela {
        nome: "endereco_trocas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C8 — troca de endereço com rollback em 180 s (059)",
    },
    RegistroTabela {
        nome: "clis_instaladas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C8 — CLIs de agente pinadas (AGT-08) (059)",
    },
    RegistroTabela {
        nome: "diagnostico_exportacoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C8 — exportações de diagnóstico sem segredo (F20) (059)",
    },
    RegistroTabela {
        nome: "chrome_rascunhos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C7 — rascunhos de uso único da Caixa da extensão do Chrome (#3770) (082)",
    },
    RegistroTabela {
        nome: "ideias_rodadas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C5 — rodadas de brainstorming personalizado de ideias (#4465/#4467) (091)",
    },
    RegistroTabela {
        nome: "ideias",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C5 — ideias personalizadas e customizadas com blocos incluídos e vínculos reais (#4465/#4467) (091)",
    },
    RegistroTabela {
        nome: "ideias_fabrica_estados",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C5 — estado e vínculos por pessoa/área dos itens imutáveis de fábrica fab_ideia_* (#4465/#4467) (091)",
    },
    RegistroTabela {
        nome: "itens_opcoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "Caixa — opções de execução (anexos_ids, no_id, pasta, conta_id, modo, contexto_tela) dos itens (#4755/#5413) (095)",
    },
    RegistroTabela {
        nome: "servidores_ssh",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C13 — cadastro, pin de host key e estado (055)",
    },
    RegistroTabela {
        nome: "servidores_ssh_contadores",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C13 — contadores O(1) do painel e do teto de 256 (055)",
    },
    RegistroTabela {
        nome: "servidores_ssh_permissoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C13 — matriz por funcionário (055)",
    },
    RegistroTabela {
        nome: "servidores_ssh_pessoas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C13 — matriz por pessoa, sem so_apps (055)",
    },
    RegistroTabela {
        nome: "servidores_ssh_terminais",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C13 — metadados de terminais SSH, sem teclas nem saída (055)",
    },
    RegistroTabela {
        nome: "servidores_ssh_tarefas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C13 — tarefas remotas desanexadas, comando já redigido (055)",
    },
    RegistroTabela {
        nome: "servidores_ssh_tuneis",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C13 — túneis locais uds/tcp_loopback (055)",
    },
    RegistroTabela {
        nome: "servidores_ssh_pedidos_s24",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C13 — fila S-24 sp24_* com carga imutável (055)",
    },
    RegistroTabela {
        nome: "agenda_execucoes_log",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "C6 — migração consolidada dos cadernos (005)",
    },
    RegistroTabela {
        nome: "agenda_wrappers_telemetria",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "C6 — migração consolidada dos cadernos (005)",
    },
    RegistroTabela {
        nome: "rede_amostras_minuto",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (005)",
    },
    RegistroTabela {
        nome: "rede_amostras_hora",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (005)",
    },
    RegistroTabela {
        nome: "rede_amostras_dia",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (005)",
    },
    RegistroTabela {
        nome: "rede_exposicao_hist",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "C11 — migração consolidada dos cadernos (005)",
    },
    RegistroTabela {
        nome: "navegador_auditoria_ext",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "C7 — migração consolidada dos cadernos (005)",
    },
    RegistroTabela {
        nome: "proxy_sondas_hist",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "C7 — migração consolidada dos cadernos (005)",
    },
    RegistroTabela {
        nome: "obscura_execucoes_log",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "C7 — migração consolidada dos cadernos (005)",
    },
    RegistroTabela {
        nome: "auditoria_c5",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "C5 — migração consolidada dos cadernos (005)",
    },
    RegistroTabela {
        nome: "eventos_seguranca_aparelhos",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "C9 — trilha append-only de segurança dos aparelhos (009)",
    },
    RegistroTabela {
        nome: "servidores_ssh_sondas_hist",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "C13 — telemetria das sondas, retenção 30 dias (008)",
    },
    RegistroTabela {
        nome: "servidores_ssh_auditoria",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "C13 — auditoria somente acréscimo, 365 dias (008)",
    },
    RegistroTabela {
        nome: "atualizacao_auditoria_ext",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "C8 — trilha append-only de atualização, receitas, endereço, CLIs e diagnóstico (011)",
    },
    RegistroTabela {
        nome: "atualizacao_sondas_saude",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "C8 — sondas de saúde pós-troca, janela de 30 s (011)",
    },
    RegistroTabela {
        nome: "nos_areas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "Distribuição entre nós — vínculo nó × área ligado pelo dono do nó (067)",
    },
    RegistroTabela {
        nome: "distribuicao_preferencias",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "Distribuição entre nós — \"Onde roda\" de cada pessoa por área (068)",
    },
    RegistroTabela {
        nome: "distribuicao_decisoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "Distribuição entre nós — auditoria só de inserção de cada decisão (069)",
    },
    RegistroTabela {
        nome: "cofre_concessoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "cofre — concessão de uso de item a pessoa ou agente (migração 084)",
    },
    RegistroTabela {
        nome: "conector_chaves",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "cofre — item que o conector usa no cabeçalho ou na consulta (migração 085)",
    },
    RegistroTabela {
        nome: "conector_modos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "conectores — modo código ou direto por conector, área ou conversa (migração 086)",
    },
    RegistroTabela {
        nome: "conversas_lembretes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C6 — carimbo lembrado_em de lembretes sem texto em conversas (088)",
    },
    RegistroTabela {
        nome: "instalacao_passos_aplicados",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "P11 — registro de passos únicos aplicados pós-atualização (089)",
    },
    RegistroTabela {
        nome: "aparencia_instancia",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "C3 — aparência padrão da empresa na tela de login (090)",
    },
    RegistroTabela {
        nome: "nuvem_destinos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "Sincronização em nuvem — destinos R2, Google Drive e GitHub com cofre_ref (092)",
    },
    RegistroTabela {
        nome: "nuvem_vinculos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "Sincronização em nuvem — vínculos persistentes Área/Drive ↔ objeto remoto (092)",
    },
    RegistroTabela {
        nome: "nuvem_politicas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "Sincronização em nuvem — políticas opt-in de envio/descarregamento por prefixo (092)",
    },
    RegistroTabela {
        nome: "nuvem_trabalhos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "Sincronização em nuvem — fila durável de envios, hidratações e indexações (092)",
    },
    RegistroTabela {
        nome: "colab_contas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "Google Colab GPU/TPU — contas pessoais do titular (migração 094, #4553)",
    },
    RegistroTabela {
        nome: "colab_padroes_area",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "Google Colab GPU/TPU — seleção explícita de conta padrão por área, sem rodízio (migração 094)",
    },
    RegistroTabela {
        nome: "colab_logins",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "Google Colab GPU/TPU — sessões efêmeras OAuth LinkCodigoColado PKCE (migração 094)",
    },
    RegistroTabela {
        nome: "colab_execucoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "Google Colab GPU/TPU — execuções, sessões ativas e anti-órfão (migração 094)",
    },
    RegistroTabela {
        nome: "colab_auditoria",
        destino: DestinoBanco::Eventos,
        origem_ts: false,
        observacao: "Google Colab GPU/TPU — trilha append-only de auditoria (migração 013, #4553)",
    },
    RegistroTabela {
        nome: "plugins_quarentena",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "plugins — estágio de inspeção com resumo e validade, por pessoa (098)",
    },
    RegistroTabela {
        nome: "plugins_instalados",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "plugins — pacote instalado, identidade imutável e nível (098)",
    },
    RegistroTabela {
        nome: "plugins_concessoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "plugins — permissões concedidas, só as declaradas no manifesto (098)",
    },
    RegistroTabela {
        nome: "plugins_rascunhos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "plugins — rascunho da ponte guardado por id, um aberto por plugin (098)",
    },
    RegistroTabela {
        nome: "plugins_config",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "plugins — chave geral da instalação por nível, sem linha = desligada (098; #4420 N4)",
    },
    RegistroTabela {
        nome: "plugins_revisor",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "plugins — conta de agente que revisa pacotes, marcada pelo administrador (100)",
    },
    RegistroTabela {
        nome: "plugins_revisoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "plugins — parecer do revisor por resumo e política, final imutável (100)",
    },
    RegistroTabela {
        nome: "plugins_revisao_instalada",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "plugins — parecer aprovado que valeu na instalação de cada plugin (100)",
    },
    RegistroTabela {
        nome: "plugins_revisao_config",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "plugins — revisão só por conta de modelo local, sem linha = qualquer (100; R3)",
    },
    RegistroTabela {
        nome: "plugins_revisao_liberacoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "plugins — administrador libera quem passou do teto de recusas (100; R3)",
    },
    RegistroTabela {
        nome: "plugins_rascunhos_envio",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "plugins — desde quando o rascunho está em envio, para recuperar (100; R3)",
    },
    RegistroTabela {
        nome: "borda_config",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "Borda do servidor: tipo e alvo, uma linha (101)",
    },
    RegistroTabela {
        nome: "borda_mudancas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "Borda do servidor: passos aplicados na Cloudflare e como desfazer (101)",
    },
    RegistroTabela {
        nome: "plugins_processo",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "plugins nível 3 — processo do plugin, só de quem administra (099)",
    },
    RegistroTabela {
        nome: "plugins_processo_fila",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "plugins nível 3 — fila do drenador (parar, remover) enchida pelos gatilhos (099)",
    },
    RegistroTabela {
        nome: "plugins_processo_dados",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "plugins nível 3 — dados persistentes do app com cota (099)",
    },
    RegistroTabela {
        nome: "equipe_aplicacoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "M5 — prévia e aplicação em massa das reservas pelo benchmark, por dono (102)",
    },
    RegistroTabela {
        nome: "funcionarios_reserva",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "M4 — lista explícita de modelos do funcionário: o primeiro e a reserva (102)",
    },
    RegistroTabela {
        nome: "conversas_troca_limite",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "M2 — a última troca de modelo ou conta por limite de cada conversa (102)",
    },
    RegistroTabela {
        nome: "legado_mapa",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "sincronização do Orquestrador antigo: id antigo → id novo e base da fusão de três vias (104)",
    },
    RegistroTabela {
        nome: "legado_sincronizacoes",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "sincronização do Orquestrador antigo: relatório de cada rodada que gravou (104)",
    },
    RegistroTabela {
        nome: "legado_envios",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "sincronização do Orquestrador antigo: a fila `envios` descartada no 10/12, como histórico só leitura (107)",
    },
    RegistroTabela {
        nome: "legado_anexos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "sincronização do Orquestrador antigo: arquivos e transcrições trazidos, base da fusão por arquivo (107)",
    },
    RegistroTabela {
        nome: "agentes_cotas_semanas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "histórico semanal de pico de cota e tokens por conta e grupo (108)",
    },
    RegistroTabela {
        nome: "agentes_cotas_avisos",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "deduplicação de avisos de cota no sino por janela/semana da conta (108)",
    },
    RegistroTabela {
        nome: "agentes_consumo_origem_diario",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "consumo diário de IA agrupado por origem (chat, rotina, script, subchat) (108)",
    },
    RegistroTabela {
        nome: "nos_metricas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "amostras de 7 dias de CPU, RAM, disco e rede reportadas pelos nós (108)",
    },
    RegistroTabela {
        nome: "consumo_importado_diario",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "controle idempotente da importação de tokens diários do consumo.db legado (108)",
    },
    RegistroTabela {
        nome: "consumo_historico_conversas",
        destino: DestinoBanco::Nucleo,
        origem_ts: false,
        observacao: "totais numéricos por conversa importados do consumo.db legado, sem texto (108)",
    },
];

const TABELAS_COM_AREA_LEGADA: &[&str] = &[
    "pessoas",
    "startups",
    "conversas",
    "itens",
    "duvidas",
    "agendados",
    "rotinas_so",
];

const TRIGGERS_FTS_LEGADOS: &[&str] = &[
    "memorias_ai",
    "memorias_ad",
    "memorias_au",
    "wiki_paginas_ai",
    "wiki_paginas_ad",
    "wiki_paginas_au",
];

#[derive(Debug, Clone)]
pub struct ConjuntoBancos {
    pub nucleo: Banco,
    pub eventos: Banco,
    pub busca: Banco,
}

impl ConjuntoBancos {
    pub async fn fechar(self) {
        self.nucleo.pool.close().await;
        self.eventos.pool.close().await;
        self.busca.pool.close().await;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumoReconstrucaoBusca {
    pub memorias: u64,
    pub wiki_paginas: u64,
    pub conversas: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumoMigracaoSplit {
    pub versao_origem: u32,
    pub versao_nucleo: u32,
    pub eventos_copiados: u64,
    pub registros_copiados: u64,
    pub busca: ResumoReconstrucaoBusca,
    pub snapshot_pre_mig: InfoSnapshot,
}

fn garantir_dir_dados(dir: &Path) -> Result<(), Recusa> {
    match fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut b = fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)]
            b.mode(0o700);
            b.create(dir).map_err(|err| {
                Recusa::erro_interno(format!(
                    "falha ao criar pasta de dados {}: {err}",
                    dir.display()
                ))
            })?;
        }
        Err(e) => {
            return Err(Recusa::erro_interno(format!(
                "falha ao inspecionar pasta de dados {}: {e}",
                dir.display()
            )));
        }
    }
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        Recusa::erro_interno(format!(
            "falha ao inspecionar pasta de dados {}: {e}",
            dir.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(Recusa::erro_interno(format!(
            "pasta de dados recusada (não é diretório comum): {}",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        // S-37 / TC3-02: a pasta dos bancos (`bancos/`) é privada do usuário do servidor (0700);
        // afrouxá-la para 0750 derruba a conferência `pasta_privada` na próxima partida do serviço.
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            Recusa::erro_interno(format!(
                "falha ao ajustar permissão 0700 em {}: {e}",
                dir.display()
            ))
        })?;
    }
    Ok(())
}

fn caminho_sidecar(caminho: &Path, sufixo: &str) -> PathBuf {
    let mut os = caminho.as_os_str().to_os_string();
    os.push(sufixo);
    PathBuf::from(os)
}

fn remover_arquivo_regular_se_existir(caminho: &Path) {
    if let Ok(meta) = fs::symlink_metadata(caminho)
        && !meta.file_type().is_symlink()
        && meta.is_file()
    {
        let _ = fs::remove_file(caminho);
    }
}

fn remover_arquivos_split(caminhos: &[&Path]) {
    for arq in caminhos {
        remover_arquivo_regular_se_existir(arq);
        for sufixo in ["-wal", "-shm"] {
            let sidecar = caminho_sidecar(arq, sufixo);
            remover_arquivo_regular_se_existir(&sidecar);
        }
    }
}

fn ajustar_permissao_arquivo_db(caminho: &Path) -> Result<(), Recusa> {
    let meta = fs::symlink_metadata(caminho).map_err(|e| {
        Recusa::erro_interno(format!(
            "falha ao inspecionar banco {}: {e}",
            caminho.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Recusa::erro_interno(format!(
            "caminho de banco recusado (não é arquivo regular): {}",
            caminho.display()
        )));
    }
    #[cfg(unix)]
    {
        fs::set_permissions(caminho, fs::Permissions::from_mode(0o600)).map_err(|e| {
            Recusa::erro_interno(format!(
                "falha ao ajustar permissão 0600 em {}: {e}",
                caminho.display()
            ))
        })?;
    }

    for sufixo in ["-wal", "-shm"] {
        let sidecar = caminho_sidecar(caminho, sufixo);
        match fs::symlink_metadata(&sidecar) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Ok(m) if !m.file_type().is_symlink() && m.is_file() => {
                #[cfg(unix)]
                {
                    if let Err(e) = fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600))
                        && e.kind() != io::ErrorKind::NotFound
                    {
                        return Err(Recusa::erro_interno(format!(
                            "falha ao ajustar permissão 0600 em {}: {e}",
                            sidecar.display()
                        )));
                    }
                }
            }
            Ok(_) => {
                return Err(Recusa::erro_interno(format!(
                    "sidecar de banco recusado (não é arquivo regular): {}",
                    sidecar.display()
                )));
            }
            Err(e) => {
                return Err(Recusa::erro_interno(format!(
                    "falha ao inspecionar sidecar {}: {e}",
                    sidecar.display()
                )));
            }
        }
    }
    Ok(())
}

fn validar_caminho_nao_symlink(caminho: &Path) -> Result<(), Recusa> {
    match fs::symlink_metadata(caminho) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(m) if !m.file_type().is_symlink() && m.is_file() => Ok(()),
        Ok(_) => Err(Recusa::erro_interno(format!(
            "caminho de banco recusado (symlink ou não-arquivo): {}",
            caminho.display()
        ))),
        Err(e) => Err(Recusa::erro_interno(format!(
            "falha ao inspecionar {}: {e}",
            caminho.display()
        ))),
    }
}

/// Verifica `PRAGMA quick_check` e `PRAGMA foreign_key_check` no pool fornecido.
pub async fn conferir_integridade(pool: &SqlitePool) -> Result<(), Recusa> {
    let qc: String = sqlx::query("PRAGMA quick_check")
        .fetch_one(pool)
        .await
        .and_then(|r| r.try_get(0))
        .map_err(|e| Recusa::erro_interno(format!("PRAGMA quick_check falhou: {e}")))?;
    if qc != "ok" {
        return Err(Recusa::erro_interno(format!(
            "integridade SQLite falhou (quick_check={qc})"
        )));
    }

    let fk = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(pool)
        .await
        .map_err(|e| Recusa::erro_interno(format!("PRAGMA foreign_key_check falhou: {e}")))?;
    if !fk.is_empty() {
        return Err(Recusa::erro_interno(format!(
            "integridade referencial falhou ({} violações em foreign_key_check)",
            fk.len()
        )));
    }
    Ok(())
}

/// Lê `PRAGMA user_version` de um pool (`0` = banco que nenhuma migração oficial tocou).
pub async fn ler_versao_esquema(pool: &SqlitePool) -> Result<u32, Recusa> {
    let v: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(pool)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao ler PRAGMA user_version: {e}")))?;
    u32::try_from(v).map_err(|_| Recusa::erro_interno(format!("user_version negativo: {v}")))
}

/// Tabelas que só o caminho oficial cria (`conversas`, da `046` do núcleo; `eventos`, da `001` dos
/// eventos) e que nenhum DDL embutido de caderno cria: marcam banco oficial mesmo com
/// `user_version = 0` (versão rebaixada ou zerada).
pub const TABELAS_SENTINELA_ESQUEMA_OFICIAL: [&str; 2] = ["conversas", "eventos"];

/// Diz por que o banco é do esquema oficial (`user_version != 0` ou uma tabela de
/// [`TABELAS_SENTINELA_ESQUEMA_OFICIAL`] presente), ou `None` se não é. Os repositórios dos cadernos
/// usam isto para recusar o DDL embutido, que só vale para teste isolado em banco vazio.
pub async fn motivo_banco_oficial(pool: &SqlitePool) -> Result<Option<String>, Recusa> {
    let versao = ler_versao_esquema(pool).await?;
    if versao != 0 {
        return Ok(Some(format!("user_version={versao}")));
    }
    let sentinela: Option<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND lower(name) IN (?1, ?2) \
          ORDER BY name LIMIT 1",
    )
    .bind(TABELAS_SENTINELA_ESQUEMA_OFICIAL[0])
    .bind(TABELAS_SENTINELA_ESQUEMA_OFICIAL[1])
    .fetch_optional(pool)
    .await
    .map_err(|e| Recusa::erro_interno(format!("falha ao procurar tabela sentinela: {e}")))?;
    Ok(sentinela.map(|t| format!("user_version=0 com a tabela oficial {t}")))
}

async fn conferir_sentinelas(
    pool: &SqlitePool,
    arquivo: &str,
    versao: u32,
    sentinelas: &[SentinelaMigracao],
) -> Result<(), Recusa> {
    for s in sentinelas.iter().filter(|s| s.versao <= versao) {
        if !sentinela_presente(pool, s).await? {
            return Err(Recusa::conflito(format!(
                "esquema oficial incompleto: {arquivo} user_version={versao} sem {} da migração oficial {:03} \
                 (banco de outra lista de migrações com o mesmo número?)",
                s.descricao(),
                s.versao
            )));
        }
    }
    Ok(())
}

/// Confere que `nucleo.db` (e, se dado, `eventos.db`) estão exatamente na versão do esquema oficial
/// ([`VERSAO_ESQUEMA_NUCLEO`] / [`VERSAO_ESQUEMA_EVENTOS`]) e que cada migração oficial deixou a
/// sua sentinela ([`SENTINELAS_NUCLEO`] / [`SENTINELAS_EVENTOS`]): banco de lista congelada com o
/// mesmo número de versão é recusado. Os repositórios dos cadernos chamam isto no construtor de
/// produção e falham fechado: banco fora da versão não é usado nem migrado.
pub async fn conferir_esquema_oficial(
    nucleo: &SqlitePool,
    eventos: Option<&SqlitePool>,
) -> Result<(), Recusa> {
    let v_nucleo = ler_versao_esquema(nucleo).await?;
    if v_nucleo != VERSAO_ESQUEMA_NUCLEO {
        return Err(Recusa::conflito(format!(
            "esquema oficial fora da versão esperada: nucleo.db user_version={v_nucleo} (esperado {VERSAO_ESQUEMA_NUCLEO})"
        )));
    }
    if let Some(ev) = eventos {
        let v_eventos = ler_versao_esquema(ev).await?;
        if v_eventos != VERSAO_ESQUEMA_EVENTOS {
            return Err(Recusa::conflito(format!(
                "esquema oficial fora da versão esperada: eventos.db user_version={v_eventos} (esperado {VERSAO_ESQUEMA_EVENTOS})"
            )));
        }
    }
    conferir_sentinelas(nucleo, "nucleo.db", v_nucleo, SENTINELAS_NUCLEO).await?;
    if let Some(ev) = eventos {
        conferir_sentinelas(ev, "eventos.db", VERSAO_ESQUEMA_EVENTOS, SENTINELAS_EVENTOS).await?;
    }
    Ok(())
}

/// Abre (ou cria do zero, de forma idempotente) o conjunto de três bancos SQLite em `dir_dados`:
/// `nucleo.db`, `eventos.db` e `busca.db`.
pub async fn abrir_conjunto_bancos(dir_dados: &Path) -> Result<ConjuntoBancos, Recusa> {
    abrir_conjunto_bancos_com_raiz(dir_dados, None).await
}

/// Igual a [`abrir_conjunto_bancos`], recebendo a raiz configurada das áreas para eventual
/// reconstrução `048 -> 049` (`C3-40.5`).
pub async fn abrir_conjunto_bancos_com_raiz(
    dir_dados: &Path,
    raiz_areas: Option<&Path>,
) -> Result<ConjuntoBancos, Recusa> {
    abrir_conjunto_bancos_com_raiz_e_integridade(dir_dados, raiz_areas, true).await
}

/// Abre o conjunto de bancos permitindo adiar `PRAGMA quick_check` + `foreign_key_check` para
/// segundo plano (`conferir_no_boot = false`) em reinícios limpos do serviço.
///
/// Quando `conferir_no_boot = false`, a conferência síncrona no boot roda **por banco**: apenas
/// para o banco que acabou de ser criado ou que acabou de aplicar migrações (`!snapshots.is_empty()`),
/// evitando varrer `eventos.db` (multi-GiB) no boot quando somente `nucleo.db` migrou.
pub async fn abrir_conjunto_bancos_com_raiz_e_integridade(
    dir_dados: &Path,
    raiz_areas: Option<&Path>,
    conferir_no_boot: bool,
) -> Result<ConjuntoBancos, Recusa> {
    garantir_dir_dados(dir_dados)?;
    let arq_nucleo = dir_dados.join("nucleo.db");
    let arq_eventos = dir_dados.join("eventos.db");
    let arq_busca = dir_dados.join("busca.db");

    for arq in [&arq_nucleo, &arq_eventos, &arq_busca] {
        validar_caminho_nao_symlink(arq)?;
    }

    let existia_nao_vazio = |p: &Path| {
        std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file() && m.len() > 0)
    };
    let existia_nucleo = existia_nao_vazio(&arq_nucleo);
    let existia_eventos = existia_nao_vazio(&arq_eventos);
    let existia_busca = existia_nao_vazio(&arq_busca);

    let s_nucleo = arq_nucleo
        .to_str()
        .ok_or_else(|| Recusa::erro_interno("caminho nucleo.db contém UTF-8 inválido"))?;
    let s_eventos = arq_eventos
        .to_str()
        .ok_or_else(|| Recusa::erro_interno("caminho eventos.db contém UTF-8 inválido"))?;
    let s_busca = arq_busca
        .to_str()
        .ok_or_else(|| Recusa::erro_interno("caminho busca.db contém UTF-8 inválido"))?;

    let nucleo =
        crate::banco::abrir_banco_com_migracoes_e_raiz(s_nucleo, 16, MIGRACOES_NUCLEO, raiz_areas)
            .await?;
    let eventos = abrir_banco_com_migracoes(s_eventos, 8, MIGRACOES_EVENTOS).await?;
    let busca = abrir_banco_com_migracoes(s_busca, 4, MIGRACOES_BUSCA).await?;

    for arq in [&arq_nucleo, &arq_eventos, &arq_busca] {
        ajustar_permissao_arquivo_db(arq)?;
    }
    if conferir_no_boot || !existia_nucleo || !nucleo.snapshots.is_empty() {
        conferir_integridade(&nucleo.pool).await?;
    }
    if conferir_no_boot || !existia_eventos || !eventos.snapshots.is_empty() {
        conferir_integridade(&eventos.pool).await?;
    }
    if conferir_no_boot || !existia_busca || !busca.snapshots.is_empty() {
        conferir_integridade(&busca.pool).await?;
    }

    Ok(ConjuntoBancos {
        nucleo,
        eventos,
        busca,
    })
}

/// Reconstrói os três índices FTS5 de `busca.db` a partir do estado atual de `nucleo.db`.
pub async fn reconstruir_busca(
    nucleo: &SqlitePool,
    busca: &SqlitePool,
) -> Result<ResumoReconstrucaoBusca, Recusa> {
    let mems = sqlx::query(
        "SELECT id, escopo, escopo_id, titulo, conteudo FROM memorias WHERE estado != 'arquivada'",
    )
    .fetch_all(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("falha ao ler memorias para busca: {e}")))?;

    let pags = sqlx::query(
        "SELECT id, projeto_id, caminho, titulo, resumo, tags_json, conteudo FROM wiki_paginas",
    )
    .fetch_all(nucleo)
    .await
    .map_err(|e| Recusa::erro_interno(format!("falha ao ler wiki_paginas para busca: {e}")))?;

    let convs = sqlx::query("SELECT id, email, area, titulo, resumo, inicio FROM conversas")
        .fetch_all(nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao ler conversas para busca: {e}")))?;

    let mut tx = busca.begin().await.map_err(|e| {
        Recusa::erro_interno(format!("falha ao iniciar transação em busca.db: {e}"))
    })?;

    sqlx::query("DELETE FROM memorias_fts")
        .execute(&mut *tx)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao limpar memorias_fts: {e}")))?;
    sqlx::query("DELETE FROM wiki_paginas_fts")
        .execute(&mut *tx)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao limpar wiki_paginas_fts: {e}")))?;
    sqlx::query("DELETE FROM conversas_fts")
        .execute(&mut *tx)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao limpar conversas_fts: {e}")))?;

    for row in &mems {
        let id: i64 = row
            .try_get("id")
            .map_err(|e| Recusa::erro_interno(format!("coluna memorias.id: {e}")))?;
        let escopo: String = row
            .try_get("escopo")
            .map_err(|e| Recusa::erro_interno(format!("coluna memorias.escopo: {e}")))?;
        let escopo_id: String = row
            .try_get("escopo_id")
            .map_err(|e| Recusa::erro_interno(format!("coluna memorias.escopo_id: {e}")))?;
        let titulo: String = row
            .try_get("titulo")
            .map_err(|e| Recusa::erro_interno(format!("coluna memorias.titulo: {e}")))?;
        let conteudo: String = row
            .try_get("conteudo")
            .map_err(|e| Recusa::erro_interno(format!("coluna memorias.conteudo: {e}")))?;
        sqlx::query(
            "INSERT INTO memorias_fts (memoria_id, escopo, escopo_id, titulo, conteudo) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(escopo)
        .bind(escopo_id)
        .bind(titulo)
        .bind(conteudo)
        .execute(&mut *tx)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao indexar memoria {id}: {e}")))?;
    }

    for row in &pags {
        let id: i64 = row
            .try_get("id")
            .map_err(|e| Recusa::erro_interno(format!("coluna wiki_paginas.id: {e}")))?;
        let projeto_id: i64 = row
            .try_get("projeto_id")
            .map_err(|e| Recusa::erro_interno(format!("coluna wiki_paginas.projeto_id: {e}")))?;
        let caminho: String = row
            .try_get("caminho")
            .map_err(|e| Recusa::erro_interno(format!("coluna wiki_paginas.caminho: {e}")))?;
        let titulo: String = row
            .try_get("titulo")
            .map_err(|e| Recusa::erro_interno(format!("coluna wiki_paginas.titulo: {e}")))?;
        let resumo: String = row
            .try_get("resumo")
            .map_err(|e| Recusa::erro_interno(format!("coluna wiki_paginas.resumo: {e}")))?;
        let tags_json: String = row
            .try_get("tags_json")
            .map_err(|e| Recusa::erro_interno(format!("coluna wiki_paginas.tags_json: {e}")))?;
        let conteudo: String = row
            .try_get("conteudo")
            .map_err(|e| Recusa::erro_interno(format!("coluna wiki_paginas.conteudo: {e}")))?;
        sqlx::query(
            "INSERT INTO wiki_paginas_fts (pagina_id, projeto_id, caminho, titulo, resumo, tags_json, conteudo) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(projeto_id)
        .bind(caminho)
        .bind(titulo)
        .bind(resumo)
        .bind(tags_json)
        .bind(conteudo)
        .execute(&mut *tx)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao indexar wiki_pagina {id}: {e}")))?;
    }

    for row in &convs {
        let id: i64 = row
            .try_get("id")
            .map_err(|e| Recusa::erro_interno(format!("coluna conversas.id: {e}")))?;
        let email: String = row
            .try_get("email")
            .map_err(|e| Recusa::erro_interno(format!("coluna conversas.email: {e}")))?;
        let area: String = row
            .try_get("area")
            .map_err(|e| Recusa::erro_interno(format!("coluna conversas.area: {e}")))?;
        let titulo: String = row
            .try_get("titulo")
            .map_err(|e| Recusa::erro_interno(format!("coluna conversas.titulo: {e}")))?;
        let resumo: String = row
            .try_get("resumo")
            .map_err(|e| Recusa::erro_interno(format!("coluna conversas.resumo: {e}")))?;
        let inicio: String = row
            .try_get("inicio")
            .map_err(|e| Recusa::erro_interno(format!("coluna conversas.inicio: {e}")))?;
        sqlx::query(
            "INSERT INTO conversas_fts (conversa_id, email, area, titulo, resumo, inicio) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(email)
        .bind(area)
        .bind(titulo)
        .bind(resumo)
        .bind(inicio)
        .execute(&mut *tx)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao indexar conversa {id}: {e}")))?;
    }

    tx.commit()
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao confirmar busca.db: {e}")))?;

    Ok(ResumoReconstrucaoBusca {
        memorias: mems.len() as u64,
        wiki_paginas: pags.len() as u64,
        conversas: convs.len() as u64,
    })
}

fn sufixo_hex_aleatorio() -> Result<String, Recusa> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes)
        .map_err(|e| Recusa::erro_interno(format!("falha de entropia ao gerar temporário: {e}")))?;
    let mut s = String::with_capacity(16);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    Ok(s)
}

async fn copiar_banco_via_vacuum_into(origem: &Path, destino: &Path) -> Result<u32, Recusa> {
    let meta_orig = fs::symlink_metadata(origem).map_err(|e| {
        Recusa::erro_interno(format!(
            "falha ao inspecionar banco legado {}: {e}",
            origem.display()
        ))
    })?;
    if meta_orig.file_type().is_symlink() || !meta_orig.is_file() {
        return Err(Recusa::entrada_invalida(format!(
            "origem da migração deve ser arquivo regular: {}",
            origem.display()
        )));
    }
    match fs::symlink_metadata(destino) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(Recusa::conflito(format!(
                "destino já existe em {}",
                destino.display()
            )));
        }
        Err(e) => {
            return Err(Recusa::erro_interno(format!(
                "falha ao verificar destino {}: {e}",
                destino.display()
            )));
        }
    }

    let pai = destino
        .parent()
        .ok_or_else(|| Recusa::erro_interno("destino sem diretório pai"))?;
    let tmp = pai.join(format!(".tmp-mig-{}.db", sufixo_hex_aleatorio()?));
    let tmp_str = tmp
        .to_str()
        .ok_or_else(|| Recusa::erro_interno("caminho temporário com UTF-8 inválido"))?;

    let opts = SqliteConnectOptions::new().filename(origem).read_only(true);
    let mut conn = SqliteConnection::connect_with(&opts)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao abrir origem somente leitura: {e}")))?;

    let versao_raw: i64 = sqlx::query("PRAGMA user_version")
        .fetch_one(&mut conn)
        .await
        .and_then(|r| r.try_get(0))
        .map_err(|e| Recusa::erro_interno(format!("falha ao ler user_version da origem: {e}")))?;
    let versao = u32::try_from(versao_raw)
        .map_err(|_| Recusa::entrada_invalida(format!("user_version inválido: {versao_raw}")))?;
    if versao < VERSAO_ESQUEMA_LEGADO_MIN {
        let _ = conn.close().await;
        return Err(Recusa::entrada_invalida(format!(
            "banco legado em user_version={versao} (mínimo suportado: {VERSAO_ESQUEMA_LEGADO_MIN})"
        )));
    }

    let qc: String = sqlx::query("PRAGMA quick_check")
        .fetch_one(&mut conn)
        .await
        .and_then(|r| r.try_get(0))
        .map_err(|e| Recusa::erro_interno(format!("quick_check na origem falhou: {e}")))?;
    if qc != "ok" {
        let _ = conn.close().await;
        return Err(Recusa::entrada_invalida(format!(
            "banco de origem falhou em quick_check: {qc}"
        )));
    }

    let vac = sqlx::query("VACUUM INTO ?")
        .bind(tmp_str)
        .execute(&mut conn)
        .await;
    let _ = conn.close().await;
    if let Err(e) = vac {
        let _ = fs::remove_file(&tmp);
        return Err(Recusa::erro_interno(format!(
            "VACUUM INTO a partir da origem falhou: {e}"
        )));
    }

    if let Err(e) = ajustar_permissao_arquivo_db(&tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::hard_link(&tmp, destino) {
        let _ = fs::remove_file(&tmp);
        return Err(if e.kind() == io::ErrorKind::AlreadyExists {
            Recusa::conflito(format!(
                "destino da migração já contém {}",
                destino.display()
            ))
        } else {
            Recusa::erro_interno(format!(
                "falha ao vincular cópia limpa em {}: {e}",
                destino.display()
            ))
        });
    }
    if let Err(e) = fs::remove_file(&tmp) {
        let _ = fs::remove_file(destino);
        return Err(Recusa::erro_interno(format!(
            "falha ao remover temporário {}: {e}",
            tmp.display()
        )));
    }
    Ok(versao)
}

fn identificador_sql_simples(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

async fn tabela_existe(conn: &mut SqliteConnection, nome: &str) -> Result<bool, Recusa> {
    let achou: Option<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?")
            .bind(nome)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| Recusa::erro_interno(format!("falha ao consultar sqlite_master: {e}")))?;
    Ok(achou.is_some())
}

async fn copiar_trilha_para_eventos_db(
    conn_nucleo: &mut SqliteConnection,
    pool_eventos: &SqlitePool,
) -> Result<(u64, u64), Recusa> {
    let mut eventos_copiados = 0u64;
    let mut registros_copiados = 0u64;

    let mut tx = pool_eventos
        .begin()
        .await
        .map_err(|e| Recusa::erro_interno(format!("transação eventos.db falhou: {e}")))?;

    if tabela_existe(&mut *conn_nucleo, "eventos").await? {
        let linhas = sqlx::query(
            "SELECT id, email, nome, dados, origem, conversa_id, disparos, em FROM eventos ORDER BY id",
        )
        .fetch_all(&mut *conn_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao ler eventos legados: {e}")))?;
        for r in &linhas {
            let id: i64 = r
                .try_get("id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let email: String = r
                .try_get("email")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let nome: String = r
                .try_get("nome")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let dados: String = r
                .try_get("dados")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let origem: String = r
                .try_get("origem")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let conversa_id: Option<i64> = r
                .try_get("conversa_id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let disparos: i64 = r
                .try_get("disparos")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let em: i64 = r
                .try_get("em")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            sqlx::query(
                "INSERT INTO eventos (id, email, nome, dados, origem, conversa_id, disparos, em) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(id)
            .bind(email)
            .bind(nome)
            .bind(dados)
            .bind(origem)
            .bind(conversa_id)
            .bind(disparos)
            .bind(em)
            .execute(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(format!("falha ao copiar evento {id}: {e}")))?;
            eventos_copiados += 1;
        }
    }

    if tabela_existe(&mut *conn_nucleo, "registro").await? {
        let linhas =
            sqlx::query("SELECT id, email, via, acao, alvo, detalhe, em FROM registro ORDER BY id")
                .fetch_all(&mut *conn_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(format!("falha ao ler registro legado: {e}")))?;
        for r in &linhas {
            let id: i64 = r
                .try_get("id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let email: String = r
                .try_get("email")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let via: String = r
                .try_get("via")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let acao: String = r
                .try_get("acao")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let alvo: String = r
                .try_get("alvo")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let detalhe: String = r
                .try_get("detalhe")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let em: i64 = r
                .try_get("em")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            sqlx::query(
                "INSERT INTO registro (id, email, via, acao, alvo, detalhe, em) VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(id)
            .bind(email)
            .bind(via)
            .bind(acao)
            // A trilha antiga guardava código de pareamento em claro (`chrome-codigo`,
            // `desktop-codigo`, `*-reconectar`); a guarda da 005 de eventos recusa essas linhas.
            // A linha entra com o código trocado por `[redigido]`, em vez de abortar a migração.
            .bind(redigir_codigos_pareamento(&alvo))
            .bind(redigir_codigos_pareamento(&detalhe))
            .bind(em)
            .execute(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(format!("falha ao copiar registro {id}: {e}")))?;
            registros_copiados += 1;
        }
    }

    tx.commit()
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao confirmar eventos.db: {e}")))?;

    Ok((eventos_copiados, registros_copiados))
}

/// Alfabeto do código `ORQ-XXXX-XXXX` (Crockford, sem I, L, O e U), igual ao `GLOB` da guarda.
fn letra_orq(b: u8) -> bool {
    b.is_ascii_digit() || (b.is_ascii_uppercase() && !matches!(b, b'I' | b'L' | b'O' | b'U'))
}

/// Tamanho em bytes do segredo que começa em `i`, ou 0. Espelha as três condições dos gatilhos
/// `trg_registro_bloqueia_segredo_chrome_*` (eventos 005): `orqchrome:` em qualquer caixa,
/// `CHR-XXXX-XXXX` em qualquer caixa e `ORQ-XXXX-XXXX` no alfabeto do código.
fn tamanho_segredo_pareamento(b: &[u8], i: usize) -> usize {
    let resto = &b[i..];
    const ESQUEMA: &[u8] = b"orqchrome:";
    if resto.len() >= ESQUEMA.len() && resto[..ESQUEMA.len()].eq_ignore_ascii_case(ESQUEMA) {
        let cauda = resto[ESQUEMA.len()..]
            .iter()
            .take_while(|c| c.is_ascii_alphanumeric() || b"-_.~+/=%:".contains(*c))
            .count();
        return ESQUEMA.len() + cauda;
    }
    if resto.len() < 13 || resto[8] != b'-' {
        return 0;
    }
    let grupos = |aceita: fn(u8) -> bool| {
        resto[4..8].iter().all(|c| aceita(*c)) && resto[9..13].iter().all(|c| aceita(*c))
    };
    if resto[..4].eq_ignore_ascii_case(b"CHR-") && grupos(|c| c.is_ascii_alphanumeric()) {
        return 13;
    }
    if &resto[..4] == b"ORQ-" && grupos(letra_orq) {
        return 13;
    }
    0
}

/// `true` se a guarda de `registro` (`trg_registro_bloqueia_segredo_chrome_*`, eventos 005)
/// recusaria uma linha com este texto em `alvo` ou `detalhe`.
///
/// Quem guarda linha de auditoria fora de `eventos.db` para copiar depois confere antes: a linha
/// recusada na cópia travaria o dreno de `servico_auditoria_outbox`.
pub fn guarda_do_registro_recusa(texto: &str) -> bool {
    let b = texto.as_bytes();
    (0..b.len()).any(|i| tamanho_segredo_pareamento(b, i) != 0)
}

/// Troca por `[redigido]` todo código de pareamento que a guarda da trilha recusaria.
fn redigir_codigos_pareamento(texto: &str) -> String {
    let b = texto.as_bytes();
    let mut saida = String::with_capacity(texto.len());
    let (mut i, mut inicio) = (0, 0);
    while i < b.len() {
        // O segredo começa e termina em byte ASCII, então os cortes caem em fronteira de caractere.
        let n = tamanho_segredo_pareamento(b, i);
        if n == 0 {
            i += 1;
            continue;
        }
        saida.push_str(&texto[inicio..i]);
        saida.push_str("[redigido]");
        i += n;
        inicio = i;
    }
    saida.push_str(&texto[inicio..]);
    saida
}

async fn normalizar_colunas_area(conn: &mut SqliteConnection) -> Result<(), Recusa> {
    for &tabela in TABELAS_COM_AREA_LEGADA {
        if !tabela_existe(&mut *conn, tabela).await? {
            continue;
        }
        let rows = sqlx::raw_sql(&format!("PRAGMA table_info(\"{tabela}\")"))
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| Recusa::erro_interno(format!("table_info({tabela}) falhou: {e}")))?;
        let mut colunas: Vec<String> = Vec::with_capacity(rows.len());
        for r in rows {
            let nome: String = r
                .try_get("name")
                .map_err(|e| Recusa::erro_interno(format!("table_info.name: {e}")))?;
            colunas.push(nome);
        }
        if colunas.iter().any(|c| c == "area_trabalho") {
            continue;
        }
        if let Some(legada) = colunas
            .iter()
            .find(|c| c.starts_with("area_") && c.as_str() != "area_trabalho")
        {
            if !identificador_sql_simples(legada) {
                return Err(Recusa::erro_interno(format!(
                    "identificador de coluna inesperado em {tabela}: {legada}"
                )));
            }
            sqlx::raw_sql(&format!(
                "ALTER TABLE \"{tabela}\" RENAME COLUMN \"{legada}\" TO area_trabalho"
            ))
            .execute(&mut *conn)
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!("falha ao renomear coluna em {tabela}: {e}"))
            })?;
        } else {
            sqlx::raw_sql(&format!(
                "ALTER TABLE \"{tabela}\" ADD COLUMN area_trabalho TEXT NOT NULL DEFAULT ''"
            ))
            .execute(&mut *conn)
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!("falha ao adicionar area_trabalho em {tabela}: {e}"))
            })?;
        }
    }
    Ok(())
}

/// Migra um banco monolítico compatível (`user_version >= 45`) para o split de três arquivos
/// em `dir_destino` (`nucleo.db` e `eventos.db` na versão oficial corrente, `busca.db` v1):
/// 1. Copia a origem via `VACUUM INTO` (capturando 100% do WAL, sem nunca tocar na origem).
/// 2. Gera snapshot R7 pré-migração (`0o600`/`0o700`) em `dir_destino/backups/`.
/// 3. Move `eventos` e `registro` para `eventos.db` e reconstrói `busca.db` (FTS5).
/// 4. Promove `nucleo.db` para `user_version = 46`, renomeia colunas de área para `area_trabalho`,
///    remove triggers FTS cross-DB e tabelas do roteador (`coletas`, `envios`).
/// 5. Valida `PRAGMA quick_check` e `PRAGMA foreign_key_check` nos três bancos.
pub async fn migrar_legado_para_split(
    origem_legado: &Path,
    dir_destino: &Path,
) -> Result<(ConjuntoBancos, ResumoMigracaoSplit), Recusa> {
    garantir_dir_dados(dir_destino)?;
    let arq_nucleo: PathBuf = dir_destino.join("nucleo.db");
    let arq_eventos: PathBuf = dir_destino.join("eventos.db");
    let arq_busca: PathBuf = dir_destino.join("busca.db");

    for arq in [&arq_nucleo, &arq_eventos, &arq_busca] {
        if fs::symlink_metadata(arq).is_ok() {
            return Err(Recusa::conflito(format!(
                "destino da migração já contém {}",
                arq.display()
            )));
        }
    }

    let versao_origem = copiar_banco_via_vacuum_into(origem_legado, &arq_nucleo).await?;
    let versao_alvo = versao_origem.max(VERSAO_ESQUEMA_NUCLEO);

    let mut nucleo_aberto: Option<Banco> = None;
    let mut eventos_aberto: Option<Banco> = None;
    let mut busca_aberto: Option<Banco> = None;

    let resultado: Result<ResumoMigracaoSplit, Recusa> = async {
        let s_nucleo = arq_nucleo
            .to_str()
            .ok_or_else(|| Recusa::erro_interno("caminho nucleo.db inválido"))?;
        let s_eventos = arq_eventos
            .to_str()
            .ok_or_else(|| Recusa::erro_interno("caminho eventos.db inválido"))?;
        let s_busca = arq_busca
            .to_str()
            .ok_or_else(|| Recusa::erro_interno("caminho busca.db inválido"))?;

        let eventos = abrir_banco_com_migracoes(s_eventos, 2, MIGRACOES_EVENTOS).await?;
        eventos_aberto = Some(eventos);
        let busca = abrir_banco_com_migracoes(s_busca, 2, MIGRACOES_BUSCA).await?;
        busca_aberto = Some(busca);
        let nucleo = abrir_banco_com_migracoes(s_nucleo, 4, &[]).await?;
        nucleo_aberto = Some(nucleo);

        let nucleo_ref = nucleo_aberto
            .as_mut()
            .ok_or_else(|| Recusa::erro_interno("nucleo.db indisponível durante migração"))?;
        let eventos_ref = eventos_aberto
            .as_ref()
            .ok_or_else(|| Recusa::erro_interno("eventos.db indisponível durante migração"))?;
        let busca_ref = busca_aberto
            .as_ref()
            .ok_or_else(|| Recusa::erro_interno("busca.db indisponível durante migração"))?;

        let mut conn = nucleo_ref.pool.acquire().await.map_err(|e| {
            Recusa::erro_interno(format!("falha ao adquirir conexão nucleo.db: {e}"))
        })?;

        let snap =
            snapshot_antes_de_migrar(&mut conn, &arq_nucleo, versao_origem, versao_alvo).await?;
        nucleo_ref.snapshots.push(snap.clone());

        let (eventos_copiados, registros_copiados) =
            copiar_trilha_para_eventos_db(&mut conn, &eventos_ref.pool).await?;

        // M1 (revisão R1): valida órfãs de `agentes_cotas_estado` antes de qualquer gravação no legado.
        crate::banco::verificar_orfas_agentes_cotas_estado(
            &mut conn,
            "050-agentes-contas-e-limites.sql",
        )
        .await?;

        sqlx::raw_sql("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(|e| Recusa::erro_interno(format!("BEGIN IMMEDIATE falhou: {e}")))?;

        let promocao: Result<(), Recusa> = async {
            for &trg in TRIGGERS_FTS_LEGADOS {
                sqlx::raw_sql(&format!("DROP TRIGGER IF EXISTS \"{trg}\""))
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| {
                        Recusa::erro_interno(format!("falha ao remover trigger {trg}: {e}"))
                    })?;
            }
            for tabela_remover in [
                "memorias_fts",
                "wiki_paginas_fts",
                "eventos",
                "registro",
                "coletas",
                "envios",
            ] {
                sqlx::raw_sql(&format!("DROP TABLE IF EXISTS \"{tabela_remover}\""))
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| {
                        Recusa::erro_interno(format!("falha ao remover {tabela_remover}: {e}"))
                    })?;
            }
            normalizar_colunas_area(&mut conn).await?;
            sqlx::raw_sql(SQL_NUCLEO_046)
                .execute(&mut *conn)
                .await
                .map_err(|e| Recusa::erro_interno(format!("falha ao aplicar esquema 046: {e}")))?;
            sqlx::raw_sql(SQL_NUCLEO_047)
                .execute(&mut *conn)
                .await
                .map_err(|e| Recusa::erro_interno(format!("falha ao aplicar esquema 047: {e}")))?;
            // Aplica 049 diretamente (sem 048 intermediária): bancos legados v45/v46 nunca tiveram
            // `areas`/`areas_membros` v48 nem `pessoa_identidades`, nascendo já na forma canônica C3 §7.1.
            sqlx::raw_sql(SQL_NUCLEO_049)
                .execute(&mut *conn)
                .await
                .map_err(|e| Recusa::erro_interno(format!("falha ao aplicar esquema 049: {e}")))?;
            sqlx::raw_sql("PRAGMA user_version = 49")
                .execute(&mut *conn)
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!("falha ao atualizar user_version 49: {e}"))
                })?;
            sqlx::raw_sql("COMMIT")
                .execute(&mut *conn)
                .await
                .map_err(|e| Recusa::erro_interno(format!("COMMIT da migração falhou: {e}")))?;
            Ok(())
        }
        .await;

        if let Err(e) = promocao {
            let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await;
            return Err(e);
        }

        // Reutiliza a rotina canônica `aplicar_migracao_050` (guarda de órfãos TC10-37, rebuild
        // C8-26.4 se v1.4 e PRAGMA table_info para colunas v1.5) em vez de executar SQL_NUCLEO_050 cru.
        crate::banco::aplicar_migracao_050(
            &mut conn,
            &MigracaoSql {
                versao: 50,
                nome: "050-agentes-contas-e-limites.sql",
                sql: SQL_NUCLEO_050,
            },
        )
        .await?;
        // Demais migrações oficiais (a consolidada dos cadernos, com a guarda de forma) pelo
        // executor canônico; o snapshot R7 desta migração já foi tirado acima.
        crate::banco::aplicar_migracoes_pendentes_sem_snapshot(&mut conn, MIGRACOES_NUCLEO).await?;
        if versao_alvo > VERSAO_ESQUEMA_NUCLEO {
            sqlx::raw_sql(&format!("PRAGMA user_version = {versao_alvo}"))
                .execute(&mut *conn)
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!(
                        "falha ao atualizar user_version {versao_alvo}: {e}"
                    ))
                })?;
        }
        drop(conn);

        let resumo_busca = reconstruir_busca(&nucleo_ref.pool, &busca_ref.pool).await?;

        for arq in [&arq_nucleo, &arq_eventos, &arq_busca] {
            ajustar_permissao_arquivo_db(arq)?;
        }
        conferir_integridade(&nucleo_ref.pool).await?;
        conferir_integridade(&eventos_ref.pool).await?;
        conferir_integridade(&busca_ref.pool).await?;

        Ok(ResumoMigracaoSplit {
            versao_origem,
            versao_nucleo: versao_alvo,
            eventos_copiados,
            registros_copiados,
            busca: resumo_busca,
            snapshot_pre_mig: snap,
        })
    }
    .await;

    match resultado {
        Ok(resumo) => {
            let (Some(nucleo), Some(eventos), Some(busca)) =
                (nucleo_aberto, eventos_aberto, busca_aberto)
            else {
                remover_arquivos_split(&[&arq_nucleo, &arq_eventos, &arq_busca]);
                return Err(Recusa::erro_interno(
                    "estado inconsistente de bancos ao finalizar migração",
                ));
            };
            Ok((
                ConjuntoBancos {
                    nucleo,
                    eventos,
                    busca,
                },
                resumo,
            ))
        }
        Err(e) => {
            if let Some(b) = nucleo_aberto {
                b.pool.close().await;
            }
            if let Some(b) = eventos_aberto {
                b.pool.close().await;
            }
            if let Some(b) = busca_aberto {
                b.pool.close().await;
            }
            remover_arquivos_split(&[&arq_nucleo, &arq_eventos, &arq_busca]);
            Err(e)
        }
    }
}
