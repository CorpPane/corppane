//! Provas da migração consolidada dos cadernos de backend (núcleo + eventos), integração I-1:
//! instalação nova chega à versão oficial; banco na versão anterior com dados sobe com snapshot e
//! dados preservados; reabrir não faz nada; objeto pré-existente em forma divergente aborta sem
//! gravar nada (em forma idêntica é adotado, e o banco inteiro já na forma posterior só ganha a
//! versão); o conjunto de objetos criados/alterados é o esperado.

use std::collections::BTreeMap;
use std::path::Path;

use nucleo_fundacao::esquema::{
    MIGRACOES_BUSCA, MIGRACOES_COM_GUARDA_DE_FORMA, MIGRACOES_EVENTOS, MIGRACOES_NUCLEO,
    NOME_MIGRACAO_AUDITORIA_C5_EVENTOS, NOME_MIGRACAO_CLIENTES_NATIVOS_EVENTOS,
    NOME_MIGRACAO_CLIENTES_NATIVOS_NUCLEO, NOME_MIGRACAO_PROMPTS_PRONTOS_NUCLEO,
    SQL_EVENTOS_CLIENTES_NATIVOS, SQL_NUCLEO_CLIENTES_NATIVOS, VERSAO_ESQUEMA_BUSCA,
    VERSAO_ESQUEMA_EVENTOS, VERSAO_ESQUEMA_NUCLEO, VERSAO_MIGRACAO_AREAS_DOMINIO_NUCLEO,
    VERSAO_MIGRACAO_AUDITORIA_C5_EVENTOS, VERSAO_MIGRACAO_CADERNOS_EVENTOS,
    VERSAO_MIGRACAO_CADERNOS_NUCLEO, VERSAO_MIGRACAO_CLIENTES_NATIVOS_EVENTOS,
    VERSAO_MIGRACAO_CLIENTES_NATIVOS_NUCLEO, VERSAO_MIGRACAO_PROMPTS_PRONTOS_NUCLEO,
    abrir_conjunto_bancos, assinatura_esquema_pool, conferir_esquema_oficial,
    eh_migracao_consolidada_cadernos, ler_versao_esquema, objetos_da_migracao,
};
use nucleo_fundacao::{MigracaoSql, abrir_banco_com_migracoes};
use sqlx::SqlitePool;

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SENHA: &str = "$argon2id$v=19$m=19456,t=2,p=1$salteste12345678$hashteste1234567890";

fn anteriores(lista: &[MigracaoSql<'static>], alvo: u32) -> Vec<MigracaoSql<'static>> {
    lista.iter().copied().filter(|m| m.versao < alvo).collect()
}

fn alvo(lista: &[MigracaoSql<'static>], versao: u32) -> Res<MigracaoSql<'static>> {
    Ok(*lista
        .iter()
        .find(|m| m.versao == versao)
        .ok_or("migração consolidada ausente da lista oficial")?)
}

/// Cria `nucleo.db` e `eventos.db` em `dir` na versão imediatamente anterior à consolidada.
async fn criar_bancos_na_versao_anterior(dir: &Path) -> Res<(SqlitePool, SqlitePool)> {
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_CADERNOS_NUCLEO);
    let ae = anteriores(MIGRACOES_EVENTOS, VERSAO_MIGRACAO_CADERNOS_EVENTOS);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    let e = abrir_banco_com_migracoes(dir.join("eventos.db").to_str().ok_or("caminho")?, 2, &ae)
        .await?;
    assert_eq!(
        ler_versao_esquema(&n.pool).await?,
        VERSAO_MIGRACAO_CADERNOS_NUCLEO - 1
    );
    assert_eq!(
        ler_versao_esquema(&e.pool).await?,
        VERSAO_MIGRACAO_CADERNOS_EVENTOS - 1
    );
    Ok((n.pool, e.pool))
}

async fn semear_dados(n: &SqlitePool, e: &SqlitePool) -> Res {
    sqlx::query(
        "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, \
         senha_hash, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.invalid', 'Ana', 'administrador', 'completo', 'ativa', 'local', ?1, 1000, 1000)",
    )
    .bind(SENHA)
    .execute(n)
    .await?;
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, criado_em, atualizado_em) \
         VALUES ('trabalho', 'Trabalho', 'areas/trabalho', 1000, 1000)",
    )
    .execute(n)
    .await?;
    sqlx::query(
        "INSERT INTO uploads_sessoes (upload_id, pessoa, destino, mime, tamanho_bytes, criado_em, expira_em) \
         VALUES ('up-1', 'ana', 'anexo', 'text/plain', 10, 1000, 2000)",
    )
    .execute(n)
    .await?;
    sqlx::query(
        "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
         VALUES ('ana@exemplo.invalid', 'teste', 'acao', '', '', 1000)",
    )
    .execute(e)
    .await?;
    Ok(())
}

async fn mestre(pool: &SqlitePool) -> Res<Vec<(String, String, Option<String>)>> {
    Ok(
        sqlx::query_as("SELECT type, name, sql FROM sqlite_master ORDER BY type, name")
            .fetch_all(pool)
            .await?,
    )
}

fn arquivos_em(dir: &Path) -> Res<Vec<String>> {
    let mut v = Vec::new();
    if dir.exists() {
        for ent in std::fs::read_dir(dir)? {
            v.push(ent?.file_name().to_string_lossy().into_owned());
        }
    }
    v.sort();
    Ok(v)
}

#[tokio::test]
async fn objetos_criados_e_alterados_sao_os_esperados() -> Res {
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_CADERNOS_NUCLEO)?;
    let me = alvo(MIGRACOES_EVENTOS, VERSAO_MIGRACAO_CADERNOS_EVENTOS)?;
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    let oe = objetos_da_migracao(MIGRACOES_EVENTOS, &me).await?;
    let conta =
        |m: &BTreeMap<String, String>, p: &str| m.keys().filter(|k| k.starts_with(p)).count();
    assert_eq!(conta(&on.criados, "table:"), 55);
    assert_eq!(conta(&on.criados, "trigger:"), 131);
    assert_eq!(conta(&oe.criados, "table:"), 10);
    assert_eq!(conta(&oe.criados, "trigger:"), 7);
    // Única alteração de tabela oficial: `uploads_sessoes.ultimo_patch_em` (C5, upload resumível).
    assert_eq!(
        on.alterados.keys().cloned().collect::<Vec<_>>(),
        vec!["table:uploads_sessoes".to_owned()]
    );
    assert!(oe.alterados.is_empty());
    Ok(())
}

#[tokio::test]
async fn migracao_052_cria_so_prompts_prontos_e_os_dois_indices() -> Res {
    let m = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_PROMPTS_PRONTOS_NUCLEO)?;
    assert_eq!(m.nome, NOME_MIGRACAO_PROMPTS_PRONTOS_NUCLEO);
    assert!(eh_migracao_consolidada_cadernos(m.nome));
    let o = objetos_da_migracao(MIGRACOES_NUCLEO, &m).await?;
    assert_eq!(
        o.criados.keys().cloned().collect::<Vec<_>>(),
        vec![
            "index:idx_prompts_escopo_area".to_owned(),
            "index:idx_prompts_unico_escopo".to_owned(),
            "table:prompts_prontos".to_owned(),
        ]
    );
    assert!(o.alterados.is_empty());
    Ok(())
}

#[tokio::test]
async fn instalacao_nova_chega_na_versao_oficial_com_sementes() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("dados")).await?;
    // Depois da consolidada dos cadernos (51) vêm as oficiais seguintes, na ordem de pouso: 052 de
    // prompts prontos, 054 de área no domínio (A-3a), 055 / 008 dos Servidores Remotos SSH
    // (CADERNO-13, S2-WIRE) e 057 / 009 dos Clientes Nativos (CADERNO-9, M1-WIRE). A cadeia
    // tem buracos permanentes (053, 007; a 056 é dos índices da S2-WIRE).
    assert_eq!(
        Some(VERSAO_ESQUEMA_NUCLEO),
        MIGRACOES_NUCLEO.last().map(|m| m.versao)
    );
    // A 058 / 010 da atestação (CADERNO-9, M1-WIRE-1b-b1) vêm depois da 057 / 009; a 059 / 011 da
    // instalação e atualização (CADERNO-8 P11, B3) vêm depois delas; depois a 060 das séries da
    // cadeia da atestação (M1(b)); depois a 067–069 da distribuição entre nós (D3/D4); depois a 074
    // do teto de contas de IA, a 075 do compartilhamento, a 082 dos rascunhos da extensão do Chrome
    // , as do cofre (084, 085, 086), a 087 do repasse de conta compartilhada (F8), as
    // 088..090 da Frente C (lembretes em conversas, passos pós-atualização e aparência da instância),
    // a 091 das Ideias, Rotinas Prontas e Brainstorming, a 092 da sincronização
    // em nuvem, a 094 do Google Colab GPU/TPU e a 095 das opções de itens da Caixa
    // (a 093, reservada para ela, ficou buraco permanente); depois (096 buraco
    // permanente) a 097 da lista `permitidas` explícita (F0a dos plugins), a 098 dos plugins
    // (F1), a 099 dos plugins de nível 3 (F4) e a 100 da revisão de plugins (N2) (números
    // dados pela coordenação); depois a 101 da borda (R5), a 102 das reservas de modelo
    // da equipe (M4 + M5), a 103 da estratégia de fila de contas e a 104 do
    // mapa da sincronização do legado; depois a 105 da opção `mesmo_site_aceito` da
    // hospedagem, a 106 da hospedagem por caminho, a 107 dos satélites da
    // sincronização do legado, a 108 do histórico semanal e avisos do Consumo
    // a 108 do histórico semanal e avisos do Consumo, a 109 da chave única por destino em
    // nuvem_vinculos (achado #4), a 110 dos tokens de MCP externo, a 111 da liberação Gemini, a
    // 112 dos proxies conectados, a 113 da coluna `identificacao` em `agentes_contas`, a 114 dos
    // provedores de cofres externos, a 115 das preferências de `/config/avisos`, a 116 do provedor
    // `deepseek` nas contas de agentes, a 117 dos índices de `GET /api/orq/estado`, a 118 da fila
    // S-24 genérica (`admin_chat_pedidos`), a 119 da remoção do limite de 10 min em S-24, a 120
    // do Service Token Cloudflare Access no cofre em `servidores_ssh`, a 121 do motivo `'freio'`
    // em `agenda_itens.suspensa_por`, a 122 das redefinições de limite, a 123 do roteador de apps,
    // a 124 dos campos declarados no cofre, a 125 dos provedores externos de proxies (Proxy-Seller)
    // a 126 da troca inline de agente/modelo (`thread_estado`/`thread_sessoes`), a 127 da
    // revisão semântica + índices de `GET /api/orq/estado` (`orq_estado_rev`) e a 128 dos
    // tokens de clientes externos do roteador de IA (`roteador_tokens_externos`), última do núcleo.
    assert_eq!(
        VERSAO_ESQUEMA_NUCLEO,
        nucleo_fundacao::esquema::VERSAO_MIGRACAO_ROTEADOR_EXTERNOS_NUCLEO
    );
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_TROCA_INLINE_NUCLEO < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_PROXIES_PROVEDORES_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_CHAVES_CAMPOS_NUCLEO < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(nucleo_fundacao::esquema::VERSAO_MIGRACAO_ADMIN_CHAT_NUCLEO < VERSAO_ESQUEMA_NUCLEO)
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_S24_SEM_LIMITE_NUCLEO < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(nucleo_fundacao::esquema::VERSAO_MIGRACAO_ADMIN_CHAT_NUCLEO < VERSAO_ESQUEMA_NUCLEO)
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONFIG_AVISOS_NUCLEO < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_COFRES_PROVEDORES_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONTAS_IDENTIFICACAO_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const { assert!(nucleo_fundacao::esquema::VERSAO_MIGRACAO_PROXIES_NUCLEO < VERSAO_ESQUEMA_NUCLEO) };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_HABILITAR_GEMINI_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_MCP_EXTERNO_NUCLEO < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_NUVEM_CHAVE_UNICA_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONSUMO_COTAS_NUCLEO < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_LEGADO_SATELITES_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_LEGADO_MAPA_NUCLEO < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_FILA_ESTRATEGIA_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_EQUIPE_RESERVAS_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const { assert!(nucleo_fundacao::esquema::VERSAO_MIGRACAO_BORDA_NUCLEO < VERSAO_ESQUEMA_NUCLEO) };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_PLUGINS_REVISAO_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const { assert!(nucleo_fundacao::esquema::VERSAO_MIGRACAO_COLAB_GPU_NUCLEO < VERSAO_ESQUEMA_NUCLEO) };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_SINCRONIZACAO_NUVEM_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_CAIXA_ITENS_OPCOES_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const { assert!(nucleo_fundacao::esquema::VERSAO_MIGRACAO_PLUGINS_NUCLEO < VERSAO_ESQUEMA_NUCLEO) };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONECTORES_PERMITIDAS_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_IDEIAS_PRONTAS_NUCLEO < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONTAS_REPASSE_NUCLEO < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONECTOR_MODOS_NUCLEO < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_CHROME_RASCUNHOS_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONECTOR_MODOS_NUCLEO
                < nucleo_fundacao::esquema::VERSAO_MIGRACAO_SESSOES_LEMBRETES_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONTAS_TETOS_NUCLEO < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONTAS_CONCESSOES_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO
                < nucleo_fundacao::esquema::VERSAO_MIGRACAO_NOS_AREAS_NUCLEO
        );
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_DISTRIBUICAO_DECISOES_NUCLEO
                < nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONTAS_TETOS_NUCLEO
        );
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONTAS_TETOS_NUCLEO
                < nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONTAS_CONCESSOES_NUCLEO
        );
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONTAS_CONCESSOES_NUCLEO
                < nucleo_fundacao::esquema::VERSAO_MIGRACAO_SESSOES_LEMBRETES_NUCLEO
        );
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_SESSOES_LEMBRETES_NUCLEO
                < nucleo_fundacao::esquema::VERSAO_MIGRACAO_INSTALACAO_PASSOS_NUCLEO
        );
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_INSTALACAO_PASSOS_NUCLEO
                < nucleo_fundacao::esquema::VERSAO_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO
        );
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO
                < nucleo_fundacao::esquema::VERSAO_MIGRACAO_IDEIAS_PRONTAS_NUCLEO
        );
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_IDEIAS_PRONTAS_NUCLEO
                < nucleo_fundacao::esquema::VERSAO_MIGRACAO_SINCRONIZACAO_NUVEM_NUCLEO
        );
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_COFRE_ITENS_NUCLEO < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO
                < VERSAO_ESQUEMA_NUCLEO
        )
    };
    const {
        assert!(nucleo_fundacao::esquema::VERSAO_MIGRACAO_INSTALACAO_NUCLEO < VERSAO_ESQUEMA_NUCLEO)
    };
    // Em eventos, a 012 das ações de concessão vem depois da 011, a 013 da auditoria Colab
    // GPU/TPU vem depois da 012, a 014 (`medicao_uso` em `agentes_contas_auditoria`) depois da 013
    // e a 015 (`idx_registro_email_acao_em`), seguida da 016 (`idx_ev_consumo_sessao_nome_ev`), última.
    assert_eq!(
        VERSAO_ESQUEMA_EVENTOS,
        nucleo_fundacao::esquema::VERSAO_MIGRACAO_INDICES_EVENTOS_CONSUMO_EVENTOS
    );
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_INDICES_REGISTRO_EVENTOS
                < VERSAO_ESQUEMA_EVENTOS
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_AUDITORIA_MEDICAO_USO_EVENTOS
                < VERSAO_ESQUEMA_EVENTOS
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_COLAB_GPU_EVENTOS < VERSAO_ESQUEMA_EVENTOS
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONTAS_CONCESSOES_EVENTOS
                < VERSAO_ESQUEMA_EVENTOS
        )
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_INSTALACAO_EVENTOS < VERSAO_ESQUEMA_EVENTOS
        )
    };
    const { assert!(nucleo_fundacao::esquema::VERSAO_MIGRACAO_ATESTACAO_NUCLEO < VERSAO_ESQUEMA_NUCLEO) };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_ATESTACAO_EVENTOS < VERSAO_ESQUEMA_EVENTOS
        )
    };
    const { assert!(VERSAO_MIGRACAO_CLIENTES_NATIVOS_NUCLEO < VERSAO_ESQUEMA_NUCLEO) };
    const { assert!(VERSAO_MIGRACAO_CLIENTES_NATIVOS_EVENTOS < VERSAO_ESQUEMA_EVENTOS) };
    const { assert!(VERSAO_MIGRACAO_AREAS_DOMINIO_NUCLEO > VERSAO_MIGRACAO_PROMPTS_PRONTOS_NUCLEO) };
    const { assert!(VERSAO_MIGRACAO_AREAS_DOMINIO_NUCLEO < VERSAO_ESQUEMA_NUCLEO) };
    const { assert!(VERSAO_MIGRACAO_AUDITORIA_C5_EVENTOS < VERSAO_ESQUEMA_EVENTOS) };
    const {
        assert!(nucleo_fundacao::esquema::VERSAO_MIGRACAO_SERVIDORES_NUCLEO < VERSAO_ESQUEMA_NUCLEO)
    };
    const {
        assert!(
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_SERVIDORES_EVENTOS < VERSAO_ESQUEMA_EVENTOS
        )
    };
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    assert_eq!(
        ler_versao_esquema(&conj.eventos.pool).await?,
        VERSAO_ESQUEMA_EVENTOS
    );
    conferir_esquema_oficial(&conj.nucleo.pool, Some(&conj.eventos.pool)).await?;
    assert!(conj.nucleo.snapshots.is_empty() && conj.eventos.snapshots.is_empty());

    let rede_config: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rede_config WHERE id = 1")
        .fetch_one(&conj.nucleo.pool)
        .await?;
    assert_eq!(rede_config, 1);
    let classes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rede_classes")
        .fetch_one(&conj.nucleo.pool)
        .await?;
    assert!(classes > 0);
    let ditado: String = sqlx::query_scalar("SELECT modo FROM ditado_config WHERE id = 1")
        .fetch_one(&conj.nucleo.pool)
        .await?;
    assert_eq!(ditado, "auto");
    let meta: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM eventos_consumo_meta")
        .fetch_one(&conj.eventos.pool)
        .await?;
    assert_eq!(meta, 1);
    Ok(())
}

#[tokio::test]
async fn banco_na_versao_anterior_sobe_com_snapshot_e_dados_e_reabrir_nao_faz_nada() -> Res {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let (n, e) = criar_bancos_na_versao_anterior(&dir).await?;
    semear_dados(&n, &e).await?;
    n.close().await;
    e.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    assert_eq!(
        ler_versao_esquema(&conj.eventos.pool).await?,
        VERSAO_ESQUEMA_EVENTOS
    );
    assert_eq!(conj.nucleo.snapshots.len(), 1);
    assert_eq!(conj.eventos.snapshots.len(), 1);
    let snap_n = &conj.nucleo.snapshots[0];
    assert_eq!(snap_n.versao_origem, VERSAO_MIGRACAO_CADERNOS_NUCLEO - 1);
    assert_eq!(snap_n.versao_alvo, VERSAO_ESQUEMA_NUCLEO);
    assert!(snap_n.caminho.exists());
    assert_eq!(
        conj.eventos.snapshots[0].versao_alvo,
        VERSAO_ESQUEMA_EVENTOS
    );

    // Dados preservados; a coluna nova de `uploads_sessoes` nasce nula nas linhas antigas.
    let (pessoa, patch): (String, Option<i64>) = sqlx::query_as(
        "SELECT pessoa, ultimo_patch_em FROM uploads_sessoes WHERE upload_id = 'up-1'",
    )
    .fetch_one(&conj.nucleo.pool)
    .await?;
    assert_eq!(pessoa, "ana");
    assert_eq!(patch, None);
    let areas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM areas WHERE id = 'trabalho'")
        .fetch_one(&conj.nucleo.pool)
        .await?;
    assert_eq!(areas, 1);
    let reg: String = sqlx::query_scalar("SELECT acao FROM registro")
        .fetch_one(&conj.eventos.pool)
        .await?;
    assert_eq!(reg, "acao");

    // O banco migrado é estruturalmente igual a uma instalação nova.
    let nova = abrir_conjunto_bancos(&tmp.path().join("nova")).await?;
    assert_eq!(
        assinatura_esquema_pool(&conj.nucleo.pool).await?,
        assinatura_esquema_pool(&nova.nucleo.pool).await?
    );
    assert_eq!(
        assinatura_esquema_pool(&conj.eventos.pool).await?,
        assinatura_esquema_pool(&nova.eventos.pool).await?
    );

    let antes_n = mestre(&conj.nucleo.pool).await?;
    let antes_e = mestre(&conj.eventos.pool).await?;
    conj.fechar().await;

    // Reabrir: nenhuma migração pendente, nenhum snapshot, nada muda.
    let conj2 = abrir_conjunto_bancos(&dir).await?;
    assert!(conj2.nucleo.snapshots.is_empty() && conj2.eventos.snapshots.is_empty());
    assert_eq!(mestre(&conj2.nucleo.pool).await?, antes_n);
    assert_eq!(mestre(&conj2.eventos.pool).await?, antes_e);
    Ok(())
}

#[tokio::test]
async fn objeto_em_forma_divergente_aborta_sem_gravar_nada() -> Res {
    // Caso 1: tabela nova dos cadernos já existe em forma divergente (núcleo).
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let (n, e) = criar_bancos_na_versao_anterior(&dir).await?;
    semear_dados(&n, &e).await?;
    sqlx::raw_sql("CREATE TABLE hospedagem_config (id INTEGER PRIMARY KEY)")
        .execute(&n)
        .await?;
    let antes_n = mestre(&n).await?;
    n.close().await;
    e.close().await;
    let backups_antes = arquivos_em(&dir.join("backups"))?;

    let erro = abrir_conjunto_bancos(&dir)
        .await
        .err()
        .ok_or("deveria abortar com hospedagem_config divergente")?;
    assert!(
        erro.mensagem.contains("table:hospedagem_config"),
        "mensagem inesperada: {}",
        erro.mensagem
    );
    assert_eq!(
        arquivos_em(&dir.join("backups"))?,
        backups_antes,
        "não pode gravar snapshot"
    );
    let n2 =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 1, &[]).await?;
    assert_eq!(
        ler_versao_esquema(&n2.pool).await?,
        VERSAO_MIGRACAO_CADERNOS_NUCLEO - 1
    );
    assert_eq!(mestre(&n2.pool).await?, antes_n);
    n2.pool.close().await;

    // Caso 2: tabela oficial que a migração altera já está alterada (`uploads_sessoes`).
    let tmp2 = tempfile::tempdir()?;
    let dir2 = tmp2.path().join("dados");
    let (n, e) = criar_bancos_na_versao_anterior(&dir2).await?;
    sqlx::raw_sql("ALTER TABLE uploads_sessoes ADD COLUMN ultimo_patch_em INTEGER")
        .execute(&n)
        .await?;
    n.close().await;
    e.close().await;
    let erro = abrir_conjunto_bancos(&dir2)
        .await
        .err()
        .ok_or("deveria abortar com uploads_sessoes já alterada")?;
    assert!(
        erro.mensagem.contains("table:uploads_sessoes") && erro.mensagem.contains("forma mista"),
        "{}",
        erro.mensagem
    );

    // Caso 3: gatilho dos eventos com o mesmo nome e corpo diferente.
    let tmp3 = tempfile::tempdir()?;
    let dir3 = tmp3.path().join("dados");
    let (n, e) = criar_bancos_na_versao_anterior(&dir3).await?;
    sqlx::raw_sql(
        "CREATE TRIGGER trg_registro_imutavel_upd BEFORE UPDATE ON registro BEGIN SELECT 1; END;",
    )
    .execute(&e)
    .await?;
    let antes_e = mestre(&e).await?;
    n.close().await;
    e.close().await;
    let erro = abrir_conjunto_bancos(&dir3)
        .await
        .err()
        .ok_or("deveria abortar com gatilho divergente em eventos.db")?;
    assert!(
        erro.mensagem.contains("trigger:trg_registro_imutavel_upd"),
        "{}",
        erro.mensagem
    );
    let e3 = abrir_banco_com_migracoes(dir3.join("eventos.db").to_str().ok_or("caminho")?, 1, &[])
        .await?;
    assert_eq!(
        ler_versao_esquema(&e3.pool).await?,
        VERSAO_MIGRACAO_CADERNOS_EVENTOS - 1
    );
    assert_eq!(mestre(&e3.pool).await?, antes_e);
    Ok(())
}

#[tokio::test]
async fn objeto_em_forma_identica_e_adotado() -> Res {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let (n, e) = criar_bancos_na_versao_anterior(&dir).await?;
    // Copia a forma de `hospedagem_config` que a 051 cria, tirada de um banco migrado até antes
    // da 105, que soma `mesmo_site_aceito`: a forma final já é posterior à 051 e a guarda
    // a recusaria como forma mista. A 105 roda depois, por cima da forma adotada.
    let ate_104 = abrir_banco_com_migracoes(
        tmp.path().join("ate-104.db").to_str().ok_or("caminho")?,
        2,
        &anteriores(
            MIGRACOES_NUCLEO,
            nucleo_fundacao::esquema::VERSAO_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO,
        ),
    )
    .await?;
    let ddl: String = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'hospedagem_config'",
    )
    .fetch_one(&ate_104.pool)
    .await?;
    ate_104.pool.close().await;
    sqlx::raw_sql(&ddl).execute(&n).await?;
    let nova = abrir_conjunto_bancos(&tmp.path().join("nova")).await?;
    n.close().await;
    e.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    assert_eq!(
        assinatura_esquema_pool(&conj.nucleo.pool).await?,
        assinatura_esquema_pool(&nova.nucleo.pool).await?
    );
    Ok(())
}

#[tokio::test]
async fn banco_ja_na_forma_posterior_com_versao_rebaixada_e_adotado_sem_rodar_sql() -> Res {
    // Esquema atual completo (inclusive `uploads_sessoes.ultimo_patch_em`) com `user_version`
    // rebaixado para a versão anterior: a `ALTER TABLE` não é idempotente, então a guarda adota a
    // forma e o executor grava só a versão, sem tocar no esquema nem nas sementes.
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let conj = abrir_conjunto_bancos(&dir).await?;
    sqlx::query("UPDATE ditado_config SET idioma_padrao = 'en-US' WHERE id = 1")
        .execute(&conj.nucleo.pool)
        .await?;
    let antes_n = mestre(&conj.nucleo.pool).await?;
    sqlx::query(&format!(
        "PRAGMA user_version = {}",
        VERSAO_MIGRACAO_CADERNOS_NUCLEO - 1
    ))
    .execute(&conj.nucleo.pool)
    .await?;
    conj.fechar().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    assert_eq!(mestre(&conj.nucleo.pool).await?, antes_n);
    let idioma: String = sqlx::query_scalar("SELECT idioma_padrao FROM ditado_config WHERE id = 1")
        .fetch_one(&conj.nucleo.pool)
        .await?;
    assert_eq!(idioma, "en-US");
    conferir_esquema_oficial(&conj.nucleo.pool, Some(&conj.eventos.pool)).await?;
    Ok(())
}

#[test]
fn listas_oficiais_tem_versoes_unicas_crescentes_e_nome_com_o_numero() {
    for (lista, rotulo, versao_final) in [
        (MIGRACOES_NUCLEO, "nucleo", VERSAO_ESQUEMA_NUCLEO),
        (MIGRACOES_EVENTOS, "eventos", VERSAO_ESQUEMA_EVENTOS),
        (MIGRACOES_BUSCA, "busca", VERSAO_ESQUEMA_BUSCA),
    ] {
        assert!(!lista.is_empty(), "{rotulo}: lista vazia");
        // Estritamente crescente implica número sem repetição.
        for par in lista.windows(2) {
            assert!(
                par[0].versao < par[1].versao,
                "{rotulo}: {} ({}) não vem antes de {} ({})",
                par[0].nome,
                par[0].versao,
                par[1].nome,
                par[1].versao
            );
        }
        for m in lista {
            let prefixo: String = m.nome.chars().take_while(char::is_ascii_digit).collect();
            assert_eq!(
                prefixo.len(),
                3,
                "{rotulo}: {} sem prefixo de 3 dígitos",
                m.nome
            );
            assert_eq!(
                prefixo.parse::<u32>().ok(),
                Some(m.versao),
                "{rotulo}: prefixo de {} difere da versão {}",
                m.nome,
                m.versao
            );
            assert!(
                m.nome[3..].starts_with('-') && m.nome.ends_with(".sql"),
                "{rotulo}: nome fora do padrão NNN-nome.sql: {}",
                m.nome
            );
        }
        assert_eq!(
            lista.last().map(|m| m.versao),
            Some(versao_final),
            "{rotulo}: última versão da lista difere da constante"
        );
    }
    // A guarda de forma (C3-40.1) cobre as consolidadas dos cadernos e toda oficial que veio
    // depois delas: migração nova fora de `MIGRACOES_COM_GUARDA_DE_FORMA` rodaria sem guarda.
    for (lista, rotulo, desde) in [
        (MIGRACOES_NUCLEO, "nucleo", VERSAO_MIGRACAO_CADERNOS_NUCLEO),
        (
            MIGRACOES_EVENTOS,
            "eventos",
            VERSAO_MIGRACAO_CADERNOS_EVENTOS,
        ),
    ] {
        for m in lista.iter().filter(|m| m.versao >= desde) {
            assert!(
                eh_migracao_consolidada_cadernos(m.nome),
                "{rotulo}: {} fora da guarda de forma",
                m.nome
            );
        }
    }
    for nome in MIGRACOES_COM_GUARDA_DE_FORMA {
        assert!(
            MIGRACOES_NUCLEO
                .iter()
                .chain(MIGRACOES_EVENTOS)
                .any(|m| m.nome == *nome),
            "{nome} está na guarda mas não em lista oficial nenhuma"
        );
    }
    // A última do núcleo é a 102 das reservas de modelo da equipe (M4 + M5); antes dela, a 101 da
    // borda (R5), a 100 da revisão de plugins (N2), a 099 dos plugins de nível 3
    // (F4), a 098 dos plugins (F1), a 097 da lista `permitidas` explícita (F0a), a 095
    // das opções de itens da Caixa (093 e 096 ficaram buracos) e a 094 do Google
    // Colab GPU/TPU. Antes, a 092 da sincronização em nuvem, a 091 das Ideias,
    // Rotinas Prontas e Brainstorming, a 090 da aparência padrão da instância,
    // a 089 dos passos únicos pós-atualização, a 088 dos lembretes em conversas, a 087 do repasse
    // de conta compartilhada (F8), as do cofre (086, 085, 084), a 082 dos rascunhos da extensão do
    // Chrome, a 075 do compartilhamento de conta de IA, a 074 do teto de contas, a
    // 069/068/067 da distribuição entre nós e a 060 das séries da atestação. A de eventos é a 013
    // da auditoria do Colab, depois da 012 das ações de concessão e da 011 da instalação.
    assert_eq!(
        MIGRACOES_NUCLEO.last().map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_ROTEADOR_EXTERNOS_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(1).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_ORQ_ESTADO_REV_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(2).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_TROCA_INLINE_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(3).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_PROXIES_PROVEDORES_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(4).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_CHAVES_CAMPOS_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(5).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_APPS_ROTEADOR_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(6).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_REDEFINICAO_LIMITE_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(7).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_AGENDA_FREIO_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(8).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_SERVIDORES_CF_ACCESS_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(9).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_S24_SEM_LIMITE_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(10).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_ADMIN_CHAT_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(11).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(12).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(13).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_CONFIG_AVISOS_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(14).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_COFRES_PROVEDORES_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(15).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_CONTAS_IDENTIFICACAO_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(16).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_PROXIES_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(17).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_HABILITAR_GEMINI_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(18).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_MCP_EXTERNO_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(19).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_NUVEM_CHAVE_UNICA_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(20).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_CONSUMO_COTAS_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(21).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_LEGADO_SATELITES_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(22).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(23).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(24).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_LEGADO_MAPA_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(25).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_FILA_ESTRATEGIA_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(26).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_EQUIPE_RESERVAS_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(27).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_BORDA_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(28).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_PLUGINS_REVISAO_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(29).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_PLUGINS_PROCESSO_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(30).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_PLUGINS_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(31).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_CONECTORES_PERMITIDAS_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(32).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_CAIXA_ITENS_OPCOES_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_NUCLEO.iter().rev().nth(33).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_COLAB_GPU_NUCLEO)
    );
    assert_eq!(
        MIGRACOES_EVENTOS.last().map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_INDICES_EVENTOS_CONSUMO_EVENTOS)
    );
    // Ordem por posição (o que vier entre elas na junção não quebra esta conferência).
    let posicao = |nome: &str| MIGRACOES_NUCLEO.iter().position(|m| m.nome == nome);
    let ordem = [
        NOME_MIGRACAO_CLIENTES_NATIVOS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_ATESTACAO_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_INSTALACAO_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_NOS_AREAS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_DISTRIBUICAO_PREFERENCIAS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_DISTRIBUICAO_DECISOES_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_CONTAS_TETOS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_CONTAS_CONCESSOES_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_CHROME_RASCUNHOS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_COFRE_ITENS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_CONECTOR_CHAVES_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_CONECTOR_MODOS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_CONTAS_REPASSE_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_SESSOES_LEMBRETES_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_INSTALACAO_PASSOS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_IDEIAS_PRONTAS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_SINCRONIZACAO_NUVEM_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_COLAB_GPU_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_CAIXA_ITENS_OPCOES_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_CONECTORES_PERMITIDAS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_PLUGINS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_PLUGINS_PROCESSO_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_PLUGINS_REVISAO_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_BORDA_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_EQUIPE_RESERVAS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_FILA_ESTRATEGIA_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_LEGADO_MAPA_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_LEGADO_SATELITES_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_CONSUMO_COTAS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_NUVEM_CHAVE_UNICA_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_MCP_EXTERNO_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_HABILITAR_GEMINI_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_PROXIES_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_CONTAS_IDENTIFICACAO_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_COFRES_PROVEDORES_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_CONFIG_AVISOS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_ADMIN_CHAT_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_S24_SEM_LIMITE_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_SERVIDORES_CF_ACCESS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_AGENDA_FREIO_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_REDEFINICAO_LIMITE_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_APPS_ROTEADOR_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_CHAVES_CAMPOS_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_PROXIES_PROVEDORES_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_TROCA_INLINE_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_ORQ_ESTADO_REV_NUCLEO,
        nucleo_fundacao::esquema::NOME_MIGRACAO_ROTEADOR_EXTERNOS_NUCLEO,
    ];
    for par in ordem.windows(2) {
        assert!(
            posicao(par[0]).is_some() && posicao(par[0]) < posicao(par[1]),
            "{} deveria vir antes de {}",
            par[0],
            par[1]
        );
    }
    assert_eq!(
        MIGRACOES_EVENTOS.iter().rev().nth(1).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_INDICES_REGISTRO_EVENTOS)
    );
    assert_eq!(
        MIGRACOES_EVENTOS.iter().rev().nth(2).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_AUDITORIA_MEDICAO_USO_EVENTOS)
    );
    assert_eq!(
        MIGRACOES_EVENTOS.iter().rev().nth(3).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_COLAB_GPU_EVENTOS)
    );
    assert_eq!(
        MIGRACOES_EVENTOS.iter().rev().nth(4).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_CONTAS_CONCESSOES_EVENTOS)
    );
    assert_eq!(
        MIGRACOES_EVENTOS.iter().rev().nth(5).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_INSTALACAO_EVENTOS)
    );
    assert_eq!(
        MIGRACOES_EVENTOS.iter().rev().nth(6).map(|m| m.nome),
        Some(nucleo_fundacao::esquema::NOME_MIGRACAO_ATESTACAO_EVENTOS)
    );
    assert_eq!(
        MIGRACOES_EVENTOS.iter().rev().nth(7).map(|m| m.nome),
        Some(NOME_MIGRACAO_CLIENTES_NATIVOS_EVENTOS)
    );
}

/// Relógio real em segundos (o gatilho de retenção da 006 compara com `strftime('%s', 'now')`).
fn agora_real_s() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Cria `nucleo.db` (versão oficial) e `eventos.db` na versão imediatamente anterior à 006.
async fn criar_bancos_antes_da_006(dir: &Path) -> Res<(SqlitePool, SqlitePool)> {
    let ae = anteriores(MIGRACOES_EVENTOS, VERSAO_MIGRACAO_AUDITORIA_C5_EVENTOS);
    let n = abrir_banco_com_migracoes(
        dir.join("nucleo.db").to_str().ok_or("caminho")?,
        2,
        MIGRACOES_NUCLEO,
    )
    .await?;
    let e = abrir_banco_com_migracoes(dir.join("eventos.db").to_str().ok_or("caminho")?, 2, &ae)
        .await?;
    assert_eq!(
        ler_versao_esquema(&e.pool).await?,
        VERSAO_MIGRACAO_AUDITORIA_C5_EVENTOS - 1
    );
    Ok((n.pool, e.pool))
}

#[tokio::test]
async fn migracao_006_altera_so_auditoria_c5_e_o_gatilho_de_delete() -> Res {
    let m = alvo(MIGRACOES_EVENTOS, VERSAO_MIGRACAO_AUDITORIA_C5_EVENTOS)?;
    assert_eq!(m.nome, NOME_MIGRACAO_AUDITORIA_C5_EVENTOS);
    assert!(eh_migracao_consolidada_cadernos(m.nome));
    let o = objetos_da_migracao(MIGRACOES_EVENTOS, &m).await?;
    assert!(o.criados.is_empty(), "{:?}", o.criados.keys());
    assert_eq!(
        o.alterados.keys().cloned().collect::<Vec<_>>(),
        vec![
            "table:auditoria_c5".to_owned(),
            "trigger:trg_auditoria_c5_imutavel_del".to_owned(),
        ]
    );
    let (antes, depois) = &o.alterados["table:auditoria_c5"];
    assert!(!antes.contains("'prompt'") && !antes.contains("'catalogo'"));
    assert!(depois.contains("'prompt'") && depois.contains("'catalogo'"));
    let (_, gatilho) = &o.alterados["trigger:trg_auditoria_c5_imutavel_del"];
    assert!(gatilho.contains("31536000"), "{gatilho}");
    Ok(())
}

#[tokio::test]
async fn migracao_006_preserva_linhas_ids_e_sequencia_e_libera_so_a_purga_de_365_dias() -> Res {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let (n, e) = criar_bancos_antes_da_006(&dir).await?;
    let agora = agora_real_s();
    let ano = 31_536_000_i64;
    for (cat, acao, em) in [
        ("terminal", "velha", agora - ano - 60),
        ("cofre", "recente", agora - 60),
        ("chave", "agora", agora),
    ] {
        sqlx::query(
            "INSERT INTO auditoria_c5 (categoria, acao, pessoa, criado_em) VALUES (?1, ?2, 'ana', ?3)",
        )
        .bind(cat)
        .bind(acao)
        .bind(em)
        .execute(&e)
        .await?;
    }
    // Na 005 nem a linha velha sai, e a categoria `prompt` não existe.
    assert!(
        sqlx::query("DELETE FROM auditoria_c5 WHERE acao = 'velha'")
            .execute(&e)
            .await
            .is_err()
    );
    assert!(
        sqlx::query(
            "INSERT INTO auditoria_c5 (categoria, acao, criado_em) VALUES ('prompt', 'x', 1)"
        )
        .execute(&e)
        .await
        .is_err()
    );
    let linhas_antes: Vec<(i64, String, String, i64)> =
        sqlx::query_as("SELECT id, categoria, acao, criado_em FROM auditoria_c5 ORDER BY id")
            .fetch_all(&e)
            .await?;
    let seq_antes: i64 =
        sqlx::query_scalar("SELECT seq FROM sqlite_sequence WHERE name = 'auditoria_c5'")
            .fetch_one(&e)
            .await?;
    n.close().await;
    e.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    let ev = &conj.eventos.pool;
    assert_eq!(ler_versao_esquema(ev).await?, VERSAO_ESQUEMA_EVENTOS);
    assert_eq!(conj.eventos.snapshots.len(), 1);
    assert_eq!(
        conj.eventos.snapshots[0].versao_origem,
        VERSAO_MIGRACAO_AUDITORIA_C5_EVENTOS - 1
    );
    conferir_esquema_oficial(&conj.nucleo.pool, Some(ev)).await?;
    let linhas_depois: Vec<(i64, String, String, i64)> =
        sqlx::query_as("SELECT id, categoria, acao, criado_em FROM auditoria_c5 ORDER BY id")
            .fetch_all(ev)
            .await?;
    assert_eq!(linhas_depois, linhas_antes);
    let seq_depois: i64 =
        sqlx::query_scalar("SELECT seq FROM sqlite_sequence WHERE name = 'auditoria_c5'")
            .fetch_one(ev)
            .await?;
    assert_eq!(seq_depois, seq_antes);
    let sobra: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE name LIKE '%auditoria_c5_v5%'",
    )
    .fetch_one(ev)
    .await?;
    assert_eq!(sobra, 0);

    // Migrado = instalação nova.
    let nova = abrir_conjunto_bancos(&tmp.path().join("nova")).await?;
    assert_eq!(
        assinatura_esquema_pool(ev).await?,
        assinatura_esquema_pool(&nova.eventos.pool).await?
    );

    // Na 006: a velha sai, a recente não; `prompt` e `catalogo` entram; UPDATE segue barrado.
    let apagadas = sqlx::query("DELETE FROM auditoria_c5 WHERE acao = 'velha'")
        .execute(ev)
        .await?
        .rows_affected();
    assert_eq!(apagadas, 1);
    let erro = sqlx::query("DELETE FROM auditoria_c5 WHERE acao = 'recente'")
        .execute(ev)
        .await
        .err()
        .ok_or("linha recente não pode sair")?;
    assert!(erro.to_string().contains("auditoria_c5.somente_acrescimo"));
    assert!(
        sqlx::query("UPDATE auditoria_c5 SET motivo = 'x' WHERE acao = 'agora'")
            .execute(ev)
            .await
            .is_err()
    );
    for cat in ["prompt", "catalogo"] {
        sqlx::query("INSERT INTO auditoria_c5 (categoria, acao, criado_em) VALUES (?1, 'x', ?2)")
            .bind(cat)
            .bind(agora)
            .execute(ev)
            .await?;
    }
    let maior: i64 = sqlx::query_scalar("SELECT MAX(id) FROM auditoria_c5")
        .fetch_one(ev)
        .await?;
    assert_eq!(maior, seq_antes + 2, "a sequência continua, sem reusar id");
    conj.fechar().await;

    // Reabrir não faz nada.
    let conj2 = abrir_conjunto_bancos(&dir).await?;
    assert!(conj2.eventos.snapshots.is_empty());
    Ok(())
}

#[tokio::test]
async fn guarda_de_forma_cobre_a_006_divergente_aborta_e_forma_posterior_e_adotada() -> Res {
    // Divergente: `auditoria_c5` com outra forma em user_version=5 (gatilho de DELETE trocado).
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let (n, e) = criar_bancos_antes_da_006(&dir).await?;
    sqlx::raw_sql(
        "DROP TRIGGER trg_auditoria_c5_imutavel_del;          CREATE TRIGGER trg_auditoria_c5_imutavel_del BEFORE DELETE ON auditoria_c5 BEGIN SELECT 1; END;",
    )
    .execute(&e)
    .await?;
    let antes_e = mestre(&e).await?;
    n.close().await;
    e.close().await;
    let backups_antes = arquivos_em(&dir.join("backups"))?;
    let erro = abrir_conjunto_bancos(&dir)
        .await
        .err()
        .ok_or("deveria abortar com o gatilho de DELETE divergente")?;
    assert!(
        erro.mensagem
            .contains("trigger:trg_auditoria_c5_imutavel_del"),
        "{}",
        erro.mensagem
    );
    assert_eq!(arquivos_em(&dir.join("backups"))?, backups_antes);
    let e2 = abrir_banco_com_migracoes(dir.join("eventos.db").to_str().ok_or("caminho")?, 1, &[])
        .await?;
    assert_eq!(
        ler_versao_esquema(&e2.pool).await?,
        VERSAO_MIGRACAO_AUDITORIA_C5_EVENTOS - 1
    );
    assert_eq!(mestre(&e2.pool).await?, antes_e);
    e2.pool.close().await;

    // Forma posterior com `user_version` rebaixado: adotada sem rodar o SQL (linhas intactas).
    // O `eventos.db` fica na forma da 006 (não na última): rebaixar o esquema final atravessaria
    // a 009 com `eventos_seguranca_aparelhos` já na forma da 010 (que a recria), e a guarda
    // recusa isso por desenho (cada migração confere a forma dela). Daqui a 007+ rodam normais.
    let tmp2 = tempfile::tempdir()?;
    let dir2 = tmp2.path().join("dados");
    let ate_006 = anteriores(MIGRACOES_EVENTOS, VERSAO_MIGRACAO_AUDITORIA_C5_EVENTOS + 1);
    let n2 = abrir_banco_com_migracoes(
        dir2.join("nucleo.db").to_str().ok_or("caminho")?,
        2,
        MIGRACOES_NUCLEO,
    )
    .await?;
    let e2 = abrir_banco_com_migracoes(
        dir2.join("eventos.db").to_str().ok_or("caminho")?,
        2,
        &ate_006,
    )
    .await?;
    assert_eq!(
        ler_versao_esquema(&e2.pool).await?,
        VERSAO_MIGRACAO_AUDITORIA_C5_EVENTOS
    );
    sqlx::query("INSERT INTO auditoria_c5 (categoria, acao, criado_em) VALUES ('prompt', 'x', ?1)")
        .bind(agora_real_s())
        .execute(&e2.pool)
        .await?;
    let antes = mestre(&e2.pool).await?;
    sqlx::query(&format!(
        "PRAGMA user_version = {}",
        VERSAO_MIGRACAO_AUDITORIA_C5_EVENTOS - 1
    ))
    .execute(&e2.pool)
    .await?;
    n2.pool.close().await;
    e2.pool.close().await;
    let conj = abrir_conjunto_bancos(&dir2).await?;
    assert_eq!(
        ler_versao_esquema(&conj.eventos.pool).await?,
        VERSAO_ESQUEMA_EVENTOS
    );
    // Tudo o que havia na forma da 006 segue idêntico, menos o que uma migração posterior refaz
    // de propósito: a eventos 012 recria `agentes_contas_auditoria` (da 004) para somar as ações
    // de concessão. Os índices e gatilhos dela voltam com o mesmo texto. Migração nova que refaça
    // objeto anterior à 006 entra aqui com nome.
    let depois = mestre(&conj.eventos.pool).await?;
    let mudaram: Vec<(&str, &str)> = antes
        .iter()
        .filter(|objeto| !depois.contains(objeto))
        .map(|(tipo, nome, _)| (tipo.as_str(), nome.as_str()))
        .collect();
    assert_eq!(
        mudaram,
        vec![("table", "agentes_contas_auditoria")],
        "só a 012 refaz objeto da forma da 006"
    );
    let qtd: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM auditoria_c5 WHERE categoria = 'prompt'")
            .fetch_one(&conj.eventos.pool)
            .await?;
    assert_eq!(qtd, 1);
    Ok(())
}

/// Cria `nucleo.db` + `eventos.db` em `dir` com o núcleo na versão imediatamente anterior à 052.
async fn criar_bancos_antes_da_052(dir: &Path) -> Res<(SqlitePool, SqlitePool)> {
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_PROMPTS_PRONTOS_NUCLEO);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    let e = abrir_banco_com_migracoes(
        dir.join("eventos.db").to_str().ok_or("caminho")?,
        2,
        MIGRACOES_EVENTOS,
    )
    .await?;
    assert_eq!(
        ler_versao_esquema(&n.pool).await?,
        VERSAO_MIGRACAO_PROMPTS_PRONTOS_NUCLEO - 1
    );
    Ok((n.pool, e.pool))
}

#[tokio::test]
async fn guarda_de_forma_cobre_a_052_divergente_aborta_identica_e_adotada() -> Res {
    // Divergente: `prompts_prontos` já existe com outra forma em user_version=51.
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let (n, e) = criar_bancos_antes_da_052(&dir).await?;
    semear_dados(&n, &e).await?;
    sqlx::raw_sql("CREATE TABLE prompts_prontos (id TEXT PRIMARY KEY)")
        .execute(&n)
        .await?;
    let antes_n = mestre(&n).await?;
    n.close().await;
    e.close().await;
    let backups_antes = arquivos_em(&dir.join("backups"))?;
    let erro = abrir_conjunto_bancos(&dir)
        .await
        .err()
        .ok_or("deveria abortar com prompts_prontos divergente")?;
    assert!(
        erro.mensagem.contains("table:prompts_prontos"),
        "{}",
        erro.mensagem
    );
    assert_eq!(arquivos_em(&dir.join("backups"))?, backups_antes);
    let n2 =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 1, &[]).await?;
    assert_eq!(
        ler_versao_esquema(&n2.pool).await?,
        VERSAO_MIGRACAO_PROMPTS_PRONTOS_NUCLEO - 1
    );
    assert_eq!(mestre(&n2.pool).await?, antes_n);
    n2.pool.close().await;

    // Índice com o nome oficial sobre outra coluna: também aborta.
    let tmp2 = tempfile::tempdir()?;
    let dir2 = tmp2.path().join("dados");
    let (n, e) = criar_bancos_antes_da_052(&dir2).await?;
    let nova = abrir_conjunto_bancos(&tmp2.path().join("nova")).await?;
    let ddl: String = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'prompts_prontos'",
    )
    .fetch_one(&nova.nucleo.pool)
    .await?;
    sqlx::raw_sql(&format!(
        "{ddl}; CREATE INDEX idx_prompts_escopo_area ON prompts_prontos(categoria);"
    ))
    .execute(&n)
    .await?;
    n.close().await;
    e.close().await;
    let erro = abrir_conjunto_bancos(&dir2)
        .await
        .err()
        .ok_or("deveria abortar com idx_prompts_escopo_area divergente")?;
    assert!(
        erro.mensagem.contains("index:idx_prompts_escopo_area"),
        "{}",
        erro.mensagem
    );

    // Idêntica (tabela e índices copiados de uma instalação nova): adotada, chega à versão oficial.
    let tmp3 = tempfile::tempdir()?;
    let dir3 = tmp3.path().join("dados");
    let (n, e) = criar_bancos_antes_da_052(&dir3).await?;
    let objetos: Vec<String> = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE tbl_name = 'prompts_prontos' AND sql IS NOT NULL \
          ORDER BY type DESC, name",
    )
    .fetch_all(&nova.nucleo.pool)
    .await?;
    assert_eq!(objetos.len(), 3);
    for ddl in objetos {
        sqlx::raw_sql(&ddl).execute(&n).await?;
    }
    n.close().await;
    e.close().await;
    let conj = abrir_conjunto_bancos(&dir3).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    assert_eq!(
        assinatura_esquema_pool(&conj.nucleo.pool).await?,
        assinatura_esquema_pool(&nova.nucleo.pool).await?
    );
    Ok(())
}

#[tokio::test]
async fn conferir_esquema_oficial_exige_igualdade_nunca_maior_ou_igual() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let (n, e) = (&conj.nucleo.pool, &conj.eventos.pool);
    // Oficial na versão exata (`VERSAO_ESQUEMA_NUCLEO` / `VERSAO_ESQUEMA_EVENTOS`) e com as
    // sentinelas de todas as migrações oficiais: passa.
    assert_eq!(ler_versao_esquema(n).await?, VERSAO_ESQUEMA_NUCLEO);
    assert_eq!(ler_versao_esquema(e).await?, VERSAO_ESQUEMA_EVENTOS);
    conferir_esquema_oficial(n, Some(e)).await?;
    // Núcleo uma versão abaixo e uma acima: as duas recusam (igualdade, nunca `>=`). O banco da
    // lista congelada do redesenho/clientes nativos pode ter o MESMO número e não cair aqui:
    // quem o recusa é a sentinela por migração oficial
    // (`migracao_areas_dominio::banco_de_lista_congelada_com_a_mesma_versao_e_recusado`).
    for versao in [VERSAO_ESQUEMA_NUCLEO - 1, VERSAO_ESQUEMA_NUCLEO + 1] {
        sqlx::query(&format!("PRAGMA user_version = {versao}"))
            .execute(n)
            .await?;
        let erro = conferir_esquema_oficial(n, Some(e))
            .await
            .err()
            .ok_or("nucleo.db fora da versão oficial deveria ser recusado")?;
        assert!(erro.mensagem.contains("nucleo.db"), "{}", erro.mensagem);
    }
    sqlx::query(&format!("PRAGMA user_version = {VERSAO_ESQUEMA_NUCLEO}"))
        .execute(n)
        .await?;
    for versao in [VERSAO_ESQUEMA_EVENTOS - 1, VERSAO_ESQUEMA_EVENTOS + 1] {
        sqlx::query(&format!("PRAGMA user_version = {versao}"))
            .execute(e)
            .await?;
        let erro = conferir_esquema_oficial(n, Some(e))
            .await
            .err()
            .ok_or("eventos.db fora da versão oficial deveria ser recusado")?;
        assert!(erro.mensagem.contains("eventos.db"), "{}", erro.mensagem);
    }
    Ok(())
}

#[tokio::test]
async fn adocao_por_forma_compara_a_forma_completa_um_objeto_divergente_aborta() -> Res {
    // Banco na forma pós-migração com `user_version` rebaixado, mas com um único objeto em forma
    // diferente (mesmo nome, índice sobre outra coluna): a adoção exige a forma completa de todos
    // os objetos, então aborta sem gravar nada (versão e `sqlite_master` intactos).
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let conj = abrir_conjunto_bancos(&dir).await?;
    sqlx::raw_sql(
        "DROP INDEX idx_previa_estado_exp; \
         CREATE INDEX idx_previa_estado_exp ON arquivos_estado_previa(atualizado_em);",
    )
    .execute(&conj.nucleo.pool)
    .await?;
    sqlx::query(&format!(
        "PRAGMA user_version = {}",
        VERSAO_MIGRACAO_CADERNOS_NUCLEO - 1
    ))
    .execute(&conj.nucleo.pool)
    .await?;
    let antes = mestre(&conj.nucleo.pool).await?;
    conj.fechar().await;

    let erro = abrir_conjunto_bancos(&dir)
        .await
        .err()
        .ok_or("forma pós-migração com um objeto divergente deveria abortar")?;
    assert!(
        erro.mensagem.contains("index:idx_previa_estado_exp")
            && erro.mensagem.contains("forma divergente"),
        "{}",
        erro.mensagem
    );
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 1, &[]).await?;
    assert_eq!(
        ler_versao_esquema(&n.pool).await?,
        VERSAO_MIGRACAO_CADERNOS_NUCLEO - 1
    );
    assert_eq!(mestre(&n.pool).await?, antes);
    Ok(())
}

// =============================================================================
// M1-WIRE-0: 057 (nucleo.db) e 009 (eventos.db) dos Clientes Nativos (CADERNO-9)
// =============================================================================

/// Objetos que a 057 cria em `nucleo.db` (11 tabelas, 10 índices, 12 gatilhos), na ordem da assinatura.
const CRIADOS_057: &[&str] = &[
    "index:idx_ap_par_meta_n3",
    "index:idx_ap_refresh_graca_ap",
    "index:idx_ap_refresh_graca_ate",
    "index:idx_avisos_refs_expira",
    "index:idx_avisos_refs_pessoa",
    "index:idx_dpop_jti_expira",
    "index:idx_midias_objetos_pessoa",
    "index:idx_push_dedup_expira",
    "index:idx_push_foco_recurso",
    "index:idx_webauthn_chal_expira",
    "table:a4_entregas_cursor",
    "table:aparelhos_pareamento_meta",
    "table:aparelhos_refresh_graca",
    "table:avisos_refs_push",
    "table:desafios_nivel3_itens",
    "table:dpop_jti_usados",
    "table:midias_objetos",
    "table:push_dedup_chaves",
    "table:push_foco_ativo",
    "table:push_inscricoes_estado",
    "table:webauthn_challenges_consumidos",
    "trigger:trg_a4_cursor_monotonico_upd",
    "trigger:trg_auth_desafios_estado_terminal_upd",
    "trigger:trg_auth_desafios_n3_elegibilidade_ins",
    "trigger:trg_auth_desafios_n3_elegibilidade_upd",
    "trigger:trg_estados_leitura_monotonico_upd",
    "trigger:trg_pareamento_estado_terminal_upd",
    "trigger:trg_refresh_revogacao_irreversivel_upd",
    "trigger:trg_sdev_admin_exige_completo_ins",
    "trigger:trg_sdev_admin_exige_completo_upd",
    "trigger:trg_sdev_bloqueia_conta_suspensa_ins",
    "trigger:trg_sdev_bloqueia_conta_suspensa_upd",
    "trigger:trg_uploads_offset_monotonico_upd",
];

/// Objetos que a 009 cria em `eventos.db` (1 tabela, 4 índices, 5 gatilhos), na ordem da assinatura.
const CRIADOS_009: &[&str] = &[
    "index:idx_ev_consumo_pessoa_seq",
    "index:idx_ev_seg_ap_aparelho",
    "index:idx_ev_seg_ap_criado",
    "index:idx_ev_seg_ap_pessoa",
    "table:eventos_seguranca_aparelhos",
    "trigger:trg_ev_consumo_imutavel_upd",
    "trigger:trg_ev_seg_aparelhos_imutavel_del",
    "trigger:trg_ev_seg_aparelhos_imutavel_upd",
    "trigger:trg_push_entregas_imutavel_del",
    "trigger:trg_push_entregas_imutavel_upd",
];

/// O SQL sem as linhas de comentário `--` (o que a migração de fato executa).
fn sem_comentarios(sql: &str) -> String {
    sql.lines()
        .filter(|l| !l.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn migracoes_057_e_009_so_criam_os_objetos_dos_clientes_nativos() -> Res {
    // Numeração final: depois da 055 / 008 do CADERNO-13 (053 e 007 ficaram buracos).
    const {
        assert!(
            VERSAO_MIGRACAO_CLIENTES_NATIVOS_NUCLEO
                > nucleo_fundacao::esquema::VERSAO_MIGRACAO_SERVIDORES_NUCLEO
        )
    };
    const {
        assert!(
            VERSAO_MIGRACAO_CLIENTES_NATIVOS_EVENTOS
                > nucleo_fundacao::esquema::VERSAO_MIGRACAO_SERVIDORES_EVENTOS
        )
    };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_CLIENTES_NATIVOS_NUCLEO)?;
    let me = alvo(MIGRACOES_EVENTOS, VERSAO_MIGRACAO_CLIENTES_NATIVOS_EVENTOS)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_CLIENTES_NATIVOS_NUCLEO);
    assert_eq!(me.nome, NOME_MIGRACAO_CLIENTES_NATIVOS_EVENTOS);
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    assert!(eh_migracao_consolidada_cadernos(me.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    let oe = objetos_da_migracao(MIGRACOES_EVENTOS, &me).await?;
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        CRIADOS_057
    );
    assert_eq!(
        oe.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        CRIADOS_009
    );
    // Só cria: os gatilhos sobre tabelas da 049/003 são objetos próprios, nenhuma tabela muda de forma.
    assert!(on.alterados.is_empty(), "{:?}", on.alterados.keys());
    assert!(oe.alterados.is_empty(), "{:?}", oe.alterados.keys());
    // Uploads: a 051 vence. A tabela paralela da crate não entra; a coluna e o índice são os da 051.
    assert!(!on.criados.contains_key("table:uploads_sessoes_meta"));
    assert!(
        !SQL_NUCLEO_CLIENTES_NATIVOS.contains("CREATE TABLE IF NOT EXISTS uploads_sessoes_meta")
    );
    // O cabeçalho da 057 cita o índice da 051 em comentário; só o SQL executável conta.
    let sql_n = sem_comentarios(SQL_NUCLEO_CLIENTES_NATIVOS);
    let sql_e = sem_comentarios(SQL_EVENTOS_CLIENTES_NATIVOS);
    assert!(!sql_n.contains("idx_uploads_estado_patch"));
    assert!(!on.criados.contains_key("index:idx_uploads_estado_patch"));
    assert!(!sql_n.contains("ADD COLUMN"));
    assert!(!sql_e.contains("ADD COLUMN"));
    Ok(())
}

/// Cria `nucleo.db` e `eventos.db` na última versão oficial antes desta frente (hoje 56 / 8) em `dir`.
async fn criar_bancos_antes_da_057_e_009(dir: &Path) -> Res<(SqlitePool, SqlitePool)> {
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_CLIENTES_NATIVOS_NUCLEO);
    let ae = anteriores(MIGRACOES_EVENTOS, VERSAO_MIGRACAO_CLIENTES_NATIVOS_EVENTOS);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    let e = abrir_banco_com_migracoes(dir.join("eventos.db").to_str().ok_or("caminho")?, 2, &ae)
        .await?;
    assert_eq!(
        ler_versao_esquema(&n.pool).await?,
        an.last().ok_or("cadeia de nucleo.db vazia")?.versao
    );
    assert_eq!(
        ler_versao_esquema(&e.pool).await?,
        ae.last().ok_or("cadeia de eventos.db vazia")?.versao
    );
    Ok((n.pool, e.pool))
}

#[tokio::test]
async fn banco_anterior_sobe_para_057_e_009_igual_a_instalacao_nova_e_reaplicar_nao_muda_nada()
-> Res {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let (n, e) = criar_bancos_antes_da_057_e_009(&dir).await?;
    semear_dados(&n, &e).await?;
    n.close().await;
    e.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    // Sobe pela 057/009, pela 058/010 (atestação) e pela 059/011 (instalação, B3), as últimas oficiais.
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    assert_eq!(
        ler_versao_esquema(&conj.eventos.pool).await?,
        VERSAO_ESQUEMA_EVENTOS
    );
    assert_eq!(conj.nucleo.snapshots.len(), 1);
    assert_eq!(conj.eventos.snapshots.len(), 1);
    conferir_esquema_oficial(&conj.nucleo.pool, Some(&conj.eventos.pool)).await?;
    let nova = abrir_conjunto_bancos(&tmp.path().join("nova")).await?;
    assert_eq!(
        assinatura_esquema_pool(&conj.nucleo.pool).await?,
        assinatura_esquema_pool(&nova.nucleo.pool).await?
    );
    assert_eq!(
        assinatura_esquema_pool(&conj.eventos.pool).await?,
        assinatura_esquema_pool(&nova.eventos.pool).await?
    );
    // Dados de antes intactos.
    let up: (String, i64, Option<i64>) = sqlx::query_as(
        "SELECT estado, offset_bytes, ultimo_patch_em FROM uploads_sessoes WHERE upload_id = 'up-1'",
    )
    .fetch_one(&conj.nucleo.pool)
    .await?;
    assert_eq!(up, ("aberta".to_owned(), 0, None));

    // Reaplicar a 057 e a 009 à mão, duas vezes, não muda o esquema (tudo `IF NOT EXISTS`).
    let assin_n = assinatura_esquema_pool(&conj.nucleo.pool).await?;
    let assin_e = assinatura_esquema_pool(&conj.eventos.pool).await?;
    for _ in 0..2 {
        sqlx::raw_sql(SQL_NUCLEO_CLIENTES_NATIVOS)
            .execute(&conj.nucleo.pool)
            .await?;
        sqlx::raw_sql(SQL_EVENTOS_CLIENTES_NATIVOS)
            .execute(&conj.eventos.pool)
            .await?;
    }
    assert_eq!(assinatura_esquema_pool(&conj.nucleo.pool).await?, assin_n);
    assert_eq!(assinatura_esquema_pool(&conj.eventos.pool).await?, assin_e);
    conj.fechar().await;

    // Reabrir não faz nada.
    let conj2 = abrir_conjunto_bancos(&dir).await?;
    assert!(conj2.nucleo.snapshots.is_empty() && conj2.eventos.snapshots.is_empty());
    assert_eq!(
        ler_versao_esquema(&conj2.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    assert_eq!(
        ler_versao_esquema(&conj2.eventos.pool).await?,
        VERSAO_ESQUEMA_EVENTOS
    );
    Ok(())
}

#[tokio::test]
async fn gatilhos_da_057_e_009_convivem_com_os_fluxos_oficiais() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("dados")).await?;
    let n = &conj.nucleo.pool;
    let ev = &conj.eventos.pool;
    let hash = "a".repeat(64);
    // Dois administradores: rebaixar um deles (A5) não esbarra no gatilho de último admin.
    for (pessoa, papel) in [
        ("adm", "administrador"),
        ("ana", "administrador"),
        ("bia", "usuario"),
    ] {
        sqlx::query(
            "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, \
             senha_hash, criado_em, atualizado_em) VALUES (?1, ?2, ?1, ?3, 'completo', 'ativa', 'local', ?4, 1, 1)",
        )
        .bind(pessoa)
        .bind(format!("{pessoa}@exemplo.invalid"))
        .bind(papel)
        .bind(SENHA)
        .execute(n)
        .await?;
    }
    let inserir_n3 = |id: &'static str, pessoa: &'static str, estado: &'static str| {
        let consumido_em: Option<i64> = (estado == "consumido").then_some(100);
        sqlx::query(
            "INSERT INTO auth_desafios (id, tipo, pessoa, acao_codigo, acao_hash_sha256, estado, \
             criado_em, expira_em, consumido_em) VALUES (?1, 'admin_nivel3', ?2, 'x.y', ?3, ?4, 100, 200, ?5)",
        )
        .bind(id)
        .bind(pessoa)
        .bind(hash.clone())
        .bind(estado)
        .bind(consumido_em)
    };
    let id_adm = "des_057_adm_000000000000000000000001";
    let id_bia_aberto = "des_057_bia_000000000000000000000002";
    let id_bia_consumido = "des_057_bia_000000000000000000000003";

    // Nível 3 aberto só para administrador completo e ativo.
    inserir_n3(id_adm, "adm", "aberto").execute(n).await?;
    let err = inserir_n3(id_bia_aberto, "bia", "aberto").execute(n).await;
    assert!(
        format!("{err:?}").contains("nivel3.conta_nao_elegivel"),
        "{err:?}"
    );
    // Linha já terminal de outra pessoa (fixture do C7 para recusa de desafio alheio) entra.
    inserir_n3(id_bia_consumido, "bia", "consumido")
        .execute(n)
        .await?;

    // Consumo e queima anti-replay de C6/C7 (`consumido` -> `queimado`) seguem permitidos.
    sqlx::query("UPDATE auth_desafios SET estado = 'consumido', consumido_em = 150 WHERE id = ?1")
        .bind(id_adm)
        .execute(n)
        .await?;
    sqlx::query(
        "UPDATE auth_desafios SET estado = 'queimado' WHERE id = ?1 AND estado = 'consumido'",
    )
    .bind(id_adm)
    .execute(n)
    .await?;
    // Terminal não volta nem muda de outro jeito.
    for (id, sql) in [
        (
            id_adm,
            "UPDATE auth_desafios SET estado = 'aberto' WHERE id = ?1",
        ),
        (
            id_adm,
            "UPDATE auth_desafios SET tentativas = 1 WHERE id = ?1",
        ),
        (
            id_bia_consumido,
            "UPDATE auth_desafios SET estado = 'aberto', consumido_em = NULL WHERE id = ?1",
        ),
        (
            id_bia_consumido,
            "UPDATE auth_desafios SET tentativas = 1 WHERE id = ?1",
        ),
    ] {
        let r = sqlx::query(sql).bind(id).execute(n).await;
        assert!(
            format!("{r:?}").contains("desafio.estado_terminal"),
            "{sql}: {r:?}"
        );
    }
    // A3 da R1: a queima `consumido` -> `queimado` só muda `estado`; a trilha de quem consumiu,
    // para qual ação e quando, fica fiel.
    for sql in [
        "UPDATE auth_desafios SET estado = 'queimado', pessoa = 'adm' WHERE id = ?1",
        "UPDATE auth_desafios SET estado = 'queimado', acao_codigo = 'outra.acao' WHERE id = ?1",
        "UPDATE auth_desafios SET estado = 'queimado', acao_hash_sha256 = lower(hex(zeroblob(32))) \
          WHERE id = ?1",
        "UPDATE auth_desafios SET estado = 'queimado', tipo = 'titular_reauth' WHERE id = ?1",
        "UPDATE auth_desafios SET estado = 'queimado', consumido_em = 999 WHERE id = ?1",
    ] {
        let r = sqlx::query(sql).bind(id_bia_consumido).execute(n).await;
        assert!(
            format!("{r:?}").contains("desafio.estado_terminal"),
            "{sql}: {r:?}"
        );
    }
    let fiel: (String, String, String, String, i64) = sqlx::query_as(
        "SELECT estado, pessoa, acao_codigo, acao_hash_sha256, consumido_em \
           FROM auth_desafios WHERE id = ?1",
    )
    .bind(id_bia_consumido)
    .fetch_one(n)
    .await?;
    assert_eq!(
        fiel,
        (
            "consumido".to_owned(),
            "bia".to_owned(),
            "x.y".to_owned(),
            hash.clone(),
            100
        )
    );
    sqlx::query(
        "UPDATE auth_desafios SET estado = 'queimado' WHERE id = ?1 AND estado = 'consumido'",
    )
    .bind(id_bia_consumido)
    .execute(n)
    .await?;

    // A5 da R1, caso 1: desafio aberto de administrador cuja pessoa é trocada para quem não é
    // elegível não chega a `consumido`.
    let id_troca = "des_057_adm_000000000000000000000004";
    inserir_n3(id_troca, "adm", "aberto").execute(n).await?;
    sqlx::query("UPDATE auth_desafios SET pessoa = 'bia' WHERE id = ?1")
        .bind(id_troca)
        .execute(n)
        .await?;
    let r = sqlx::query(
        "UPDATE auth_desafios SET estado = 'consumido', consumido_em = 150 \
          WHERE id = ?1 AND estado = 'aberto'",
    )
    .bind(id_troca)
    .execute(n)
    .await;
    assert!(
        format!("{r:?}").contains("nivel3.conta_nao_elegivel"),
        "{r:?}"
    );

    // A5 da R1, caso 2: administrador rebaixado depois de abrir o desafio não consome.
    let id_rebaixado = "des_057_ana_000000000000000000000005";
    inserir_n3(id_rebaixado, "ana", "aberto").execute(n).await?;
    sqlx::query("UPDATE auth_contas SET papel = 'usuario' WHERE pessoa = 'ana'")
        .execute(n)
        .await?;
    let r = sqlx::query(
        "UPDATE auth_desafios SET estado = 'consumido', consumido_em = 150 \
          WHERE id = ?1 AND estado = 'aberto'",
    )
    .bind(id_rebaixado)
    .execute(n)
    .await;
    assert!(
        format!("{r:?}").contains("nivel3.conta_nao_elegivel"),
        "{r:?}"
    );
    let estados: Vec<String> =
        sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id IN (?1, ?2) ORDER BY id")
            .bind(id_troca)
            .bind(id_rebaixado)
            .fetch_all(n)
            .await?;
    assert_eq!(estados, vec!["aberto".to_owned(), "aberto".to_owned()]);

    // Uploads: a crate grava o horário do PATCH na coluna oficial da 051; offset só avança e só aberto.
    sqlx::query(
        "INSERT INTO uploads_sessoes (upload_id, pessoa, destino, mime, tamanho_bytes, criado_em, expira_em) \
         VALUES ('up-057', 'bia', 'anexo', 'text/plain', 10, 1000, 2000)",
    )
    .execute(n)
    .await?;
    sqlx::query("UPDATE uploads_sessoes SET offset_bytes = 5, ultimo_patch_em = 1001 WHERE upload_id = 'up-057'")
        .execute(n)
        .await?;
    let r = sqlx::query("UPDATE uploads_sessoes SET offset_bytes = 3 WHERE upload_id = 'up-057'")
        .execute(n)
        .await;
    assert!(
        format!("{r:?}").contains("upload.offset_regressivo_ou_fechado"),
        "{r:?}"
    );
    let idx: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'uploads_sessoes' \
          AND name = 'idx_uploads_estado_patch'",
    )
    .fetch_all(n)
    .await?;
    assert_eq!(idx, vec!["idx_uploads_estado_patch".to_owned()]);
    let meta: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE name = 'uploads_sessoes_meta'",
    )
    .fetch_one(n)
    .await?;
    assert_eq!(meta, 0);

    // eventos.db: `eventos_consumo` só cresce ou é podado; a trilha de aparelhos é só de acréscimo.
    sqlx::query(
        "INSERT INTO eventos_consumo (seq_global, pessoa, nome, envelope_json, tamanho_bytes, criado_em) \
         VALUES (1, 'bia', 'teste.ev', '{}', 2, 10)",
    )
    .execute(ev)
    .await?;
    let r = sqlx::query("UPDATE eventos_consumo SET criado_em = 1 WHERE seq_global = 1")
        .execute(ev)
        .await;
    assert!(
        format!("{r:?}").contains("eventos_consumo.somente_acrescimo"),
        "{r:?}"
    );
    sqlx::query("DELETE FROM eventos_consumo WHERE seq_global = 1")
        .execute(ev)
        .await?;
    sqlx::query(
        "INSERT INTO eventos_seguranca_aparelhos \
         (evento_tipo, pessoa, aparelho_id, detalhe_sanitizado_json, criado_em) \
         VALUES ('aparelho_revogado', 'bia', 'ap_1', '{}', 10)",
    )
    .execute(ev)
    .await?;
    for sql in [
        "UPDATE eventos_seguranca_aparelhos SET pessoa = 'x'",
        "DELETE FROM eventos_seguranca_aparelhos",
    ] {
        let r = sqlx::query(sql).execute(ev).await;
        assert!(
            format!("{r:?}").contains("eventos_seguranca_aparelhos.somente_acrescimo"),
            "{sql}: {r:?}"
        );
    }
    Ok(())
}

/// Objetos que a 058 cria (M1-WIRE-1b-b1, CADERNO-9: atestação do aparelho e origem do pareamento).
const CRIADOS_058: &[&str] = &[
    "index:idx_ap_atest_desafio_expira",
    "index:idx_ap_atest_pessoa",
    "index:idx_ap_par_origem",
    "table:aparelhos_atestacao_desafios",
    "table:aparelhos_atestacoes",
    "table:aparelhos_pareamento_origens",
    "trigger:trg_ap_atest_contador_monotonico_upd",
    "trigger:trg_ap_atest_dono_ins",
    "trigger:trg_ap_atest_imutavel_upd",
];

#[tokio::test]
async fn migracoes_058_e_010_da_atestacao_so_criam_e_recriam_o_esperado() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_ATESTACAO_EVENTOS, NOME_MIGRACAO_ATESTACAO_NUCLEO, SQL_EVENTOS_ATESTACAO,
        VERSAO_MIGRACAO_ATESTACAO_EVENTOS, VERSAO_MIGRACAO_ATESTACAO_NUCLEO,
    };
    const { assert!(VERSAO_MIGRACAO_ATESTACAO_NUCLEO > VERSAO_MIGRACAO_CLIENTES_NATIVOS_NUCLEO) };
    const { assert!(VERSAO_MIGRACAO_ATESTACAO_EVENTOS > VERSAO_MIGRACAO_CLIENTES_NATIVOS_EVENTOS) };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_ATESTACAO_NUCLEO)?;
    let me = alvo(MIGRACOES_EVENTOS, VERSAO_MIGRACAO_ATESTACAO_EVENTOS)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_ATESTACAO_NUCLEO);
    assert_eq!(me.nome, NOME_MIGRACAO_ATESTACAO_EVENTOS);
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    assert!(eh_migracao_consolidada_cadernos(me.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    let oe = objetos_da_migracao(MIGRACOES_EVENTOS, &me).await?;
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        CRIADOS_058
    );
    assert!(on.alterados.is_empty(), "{:?}", on.alterados.keys());
    // A 010 só recria a trilha com o CHECK novo: índices e gatilhos voltam idênticos.
    assert!(oe.criados.is_empty(), "{:?}", oe.criados.keys());
    assert_eq!(
        oe.alterados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["table:eventos_seguranca_aparelhos"]
    );
    assert!(SQL_EVENTOS_ATESTACAO.contains("'atestacao_registrada'"));
    assert!(SQL_EVENTOS_ATESTACAO.contains("'atestacao_recusada'"));
    Ok(())
}

#[tokio::test]
async fn trilha_de_aparelhos_sobe_para_010_com_linhas_e_sequencia() -> Res {
    use nucleo_fundacao::esquema::VERSAO_MIGRACAO_ATESTACAO_EVENTOS;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let ae = anteriores(MIGRACOES_EVENTOS, VERSAO_MIGRACAO_ATESTACAO_EVENTOS);
    let e = abrir_banco_com_migracoes(dir.join("eventos.db").to_str().ok_or("caminho")?, 2, &ae)
        .await?;
    sqlx::query(
        "INSERT INTO eventos_seguranca_aparelhos (evento_tipo, pessoa, criado_em) \
         VALUES ('pareamento_criado', 'ana', 1), ('nivel3_criado', 'ana', 2)",
    )
    .execute(&e.pool)
    .await?;
    e.pool.close().await;
    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.eventos.pool).await?,
        VERSAO_ESQUEMA_EVENTOS
    );
    let seqs: Vec<(i64, String)> =
        sqlx::query_as("SELECT seq, evento_tipo FROM eventos_seguranca_aparelhos ORDER BY seq")
            .fetch_all(&conj.eventos.pool)
            .await?;
    assert_eq!(
        seqs,
        vec![
            (1, "pareamento_criado".to_owned()),
            (2, "nivel3_criado".to_owned())
        ]
    );
    let novo: i64 = sqlx::query_scalar(
        "INSERT INTO eventos_seguranca_aparelhos (evento_tipo, pessoa, criado_em) \
         VALUES ('atestacao_registrada', 'ana', 3) RETURNING seq",
    )
    .fetch_one(&conj.eventos.pool)
    .await?;
    assert_eq!(novo, 3);
    // Segue só de acréscimo.
    assert!(
        sqlx::query("DELETE FROM eventos_seguranca_aparelhos")
            .execute(&conj.eventos.pool)
            .await
            .is_err()
    );
    Ok(())
}

/// Objetos que a 059 cria (B3, CADERNO-8 P11: as 10 tabelas, os índices e os 33 gatilhos do P11).
const CRIADOS_059: &[&str] = &[
    "index:idx_atu_comp_no",
    "index:idx_atu_comp_pendente",
    "index:idx_atu_hist_iniciada",
    "index:idx_atu_hist_unica_ativa",
    "index:idx_atu_quar_ativa",
    "index:idx_clis_inst_cli_no",
    "index:idx_clis_unica_ativa",
    "index:idx_diag_exp_criador",
    "index:idx_diag_exp_expira",
    "index:idx_endereco_trocas_inicio",
    "index:idx_endereco_trocas_unica_ativa",
    "index:idx_infra_rec_id_inicio",
    "index:idx_infra_rec_unica_exec",
    "table:atualizacao_chaves_revogadas",
    "table:atualizacao_componentes_estado",
    "table:atualizacao_estado",
    "table:atualizacao_historico",
    "table:atualizacao_quarentena",
    "table:clis_instaladas",
    "table:diagnostico_exportacoes",
    "table:endereco_trocas",
    "table:infra_receitas_execucoes",
    "table:instalacao_estado",
    "trigger:trg_atualizacao_chaves_revogadas_imutavel_del",
    "trigger:trg_atualizacao_estado_bloqueia_del",
    "trigger:trg_atualizacao_estado_sem_downgrade_direto",
    "trigger:trg_atualizacao_estado_seq_monotonica",
    "trigger:trg_atualizacao_hist_bloqueia_chave_revogada",
    "trigger:trg_atualizacao_hist_bloqueia_downgrade",
    "trigger:trg_atualizacao_hist_bloqueia_quarentena",
    "trigger:trg_atualizacao_hist_campos_imutaveis",
    "trigger:trg_atualizacao_hist_so_admin",
    "trigger:trg_atualizacao_hist_so_admin_upd",
    "trigger:trg_atualizacao_hist_terminal",
    "trigger:trg_atualizacao_quar_ins_so_admin",
    "trigger:trg_atualizacao_quar_liberacao_so_admin",
    "trigger:trg_clis_instaladas_campos_imutaveis",
    "trigger:trg_clis_instaladas_so_admin",
    "trigger:trg_clis_instaladas_so_admin_upd",
    "trigger:trg_diagnostico_campos_imutaveis",
    "trigger:trg_diagnostico_so_admin",
    "trigger:trg_diagnostico_so_admin_upd",
    "trigger:trg_diagnostico_transicao_estado",
    "trigger:trg_endereco_trocas_campos_imutaveis",
    "trigger:trg_endereco_trocas_sem_colisao_pub_ins",
    "trigger:trg_endereco_trocas_sem_colisao_pub_upd",
    "trigger:trg_endereco_trocas_so_admin",
    "trigger:trg_endereco_trocas_so_admin_upd",
    "trigger:trg_endereco_trocas_terminal",
    "trigger:trg_infra_receitas_campos_imutaveis",
    "trigger:trg_infra_receitas_so_admin",
    "trigger:trg_infra_receitas_so_admin_upd",
    "trigger:trg_infra_receitas_terminal",
    "trigger:trg_instalacao_estado_bloqueia_del",
    "trigger:trg_publicados_sem_colisao_troca_ativa_ins",
    "trigger:trg_publicados_sem_colisao_troca_ativa_upd",
];

/// Objetos que a 011 cria (B3, CADERNO-8 P11 §7.2: trilha append-only e sondas de saúde).
const CRIADOS_011: &[&str] = &[
    "index:idx_atu_aud_em",
    "index:idx_atu_aud_sub_em",
    "index:idx_atu_sondas_em",
    "index:idx_atu_sondas_id",
    "table:atualizacao_auditoria_ext",
    "table:atualizacao_sondas_saude",
    "trigger:trg_atu_aud_ext_append_only_del",
    "trigger:trg_atu_aud_ext_append_only_upd",
];

#[tokio::test]
async fn migracoes_059_e_011_da_instalacao_so_criam_o_esperado() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_INSTALACAO_EVENTOS, NOME_MIGRACAO_INSTALACAO_NUCLEO, SQL_EVENTOS_INSTALACAO,
        SQL_NUCLEO_INSTALACAO, VERSAO_MIGRACAO_ATESTACAO_EVENTOS, VERSAO_MIGRACAO_ATESTACAO_NUCLEO,
        VERSAO_MIGRACAO_INSTALACAO_EVENTOS, VERSAO_MIGRACAO_INSTALACAO_NUCLEO,
    };
    const { assert!(VERSAO_MIGRACAO_INSTALACAO_NUCLEO == VERSAO_MIGRACAO_ATESTACAO_NUCLEO + 1) };
    const { assert!(VERSAO_MIGRACAO_INSTALACAO_EVENTOS == VERSAO_MIGRACAO_ATESTACAO_EVENTOS + 1) };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_INSTALACAO_NUCLEO)?;
    let me = alvo(MIGRACOES_EVENTOS, VERSAO_MIGRACAO_INSTALACAO_EVENTOS)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_INSTALACAO_NUCLEO);
    assert_eq!(me.nome, NOME_MIGRACAO_INSTALACAO_EVENTOS);
    assert!(mn.nome.starts_with("059-") && me.nome.starts_with("011-"));
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    assert!(eh_migracao_consolidada_cadernos(me.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    let oe = objetos_da_migracao(MIGRACOES_EVENTOS, &me).await?;
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        CRIADOS_059
    );
    assert_eq!(
        oe.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        CRIADOS_011
    );
    assert!(on.alterados.is_empty(), "{:?}", on.alterados.keys());
    assert!(oe.alterados.is_empty(), "{:?}", oe.alterados.keys());
    // 10 tabelas e 33 gatilhos, como o P11 (`resumir_objetos_053` do redesenho).
    let conta = |l: &[&str], p: &str| l.iter().filter(|c| c.starts_with(p)).count();
    assert_eq!(conta(CRIADOS_059, "table:"), 10);
    assert_eq!(conta(CRIADOS_059, "trigger:"), 33);
    // Nada de INSERT OR REPLACE (C8-01.2) e nenhum gatilho novo sobre `registro` (fica de fora a
    // seção 3 do P11 §7.2, que abortaria gravação de outros módulos).
    for sql in [SQL_NUCLEO_INSTALACAO, SQL_EVENTOS_INSTALACAO] {
        let sem_comentario: String = sql
            .lines()
            .filter(|l| !l.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_uppercase();
        assert!(!sem_comentario.contains("OR REPLACE"));
        assert!(!sem_comentario.contains("REPLACE INTO"));
        assert!(!sem_comentario.contains(" ON REGISTRO"));
    }
    Ok(())
}

#[tokio::test]
async fn banco_em_058_e_010_sobe_para_059_e_011_e_os_gatilhos_do_p11_valem() -> Res {
    use nucleo_fundacao::esquema::{
        VERSAO_MIGRACAO_INSTALACAO_EVENTOS, VERSAO_MIGRACAO_INSTALACAO_NUCLEO,
    };
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_INSTALACAO_NUCLEO);
    let ae = anteriores(MIGRACOES_EVENTOS, VERSAO_MIGRACAO_INSTALACAO_EVENTOS);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    let e = abrir_banco_com_migracoes(dir.join("eventos.db").to_str().ok_or("caminho")?, 2, &ae)
        .await?;
    assert_eq!(
        ler_versao_esquema(&n.pool).await?,
        VERSAO_MIGRACAO_INSTALACAO_NUCLEO - 1
    );
    assert_eq!(
        ler_versao_esquema(&e.pool).await?,
        VERSAO_MIGRACAO_INSTALACAO_EVENTOS - 1
    );
    n.pool.close().await;
    e.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    assert_eq!(
        ler_versao_esquema(&conj.eventos.pool).await?,
        VERSAO_ESQUEMA_EVENTOS
    );
    conferir_esquema_oficial(&conj.nucleo.pool, Some(&conj.eventos.pool)).await?;
    let p = &conj.nucleo.pool;
    sqlx::query(
        "INSERT INTO atualizacao_estado (id, canal, feed_url, versao_atual, versao_seq_atual, \
         maior_versao_seq_vista, atualizado_em) VALUES (1, 'estavel', \
         'https://rel.exemplo.com/estavel/release-manifest.json', '0.2.0', 200, 200, 1)",
    )
    .execute(p)
    .await?;
    // Marca d'água monotônica, sem downgrade direto e singleton protegido (C8-07.2).
    for sql in [
        "UPDATE atualizacao_estado SET versao_seq_atual = 150 WHERE id = 1",
        "UPDATE atualizacao_estado SET maior_versao_seq_vista = 199 WHERE id = 1",
        "DELETE FROM atualizacao_estado",
        "INSERT INTO atualizacao_estado (id, canal, feed_url, versao_atual, versao_seq_atual, \
         maior_versao_seq_vista, atualizado_em) VALUES (1, 'estavel', 'http://x', '0.2.0', 200, 200, 1) \
         ON CONFLICT(id) DO NOTHING",
    ] {
        let r = sqlx::query(sql).execute(p).await;
        assert!(r.is_err(), "{sql} deveria ser recusado");
    }
    sqlx::query(
        "UPDATE atualizacao_estado SET maior_versao_seq_vista = MAX(maior_versao_seq_vista, 300), \
         versao_disponivel = '0.3.0', versao_seq_disponivel = 300 WHERE id = 1",
    )
    .execute(p)
    .await?;
    let (seq, maior): (i64, i64) = sqlx::query_as(
        "SELECT versao_seq_atual, maior_versao_seq_vista FROM atualizacao_estado WHERE id = 1",
    )
    .fetch_one(p)
    .await?;
    assert_eq!((seq, maior), (200, 300));
    // Chave revogada não sai mais.
    sqlx::query(
        "INSERT INTO atualizacao_chaves_revogadas (key_id, motivo, origem, revogada_em) \
         VALUES ('0123456789abcdef', 'teste', 'manifesto', 1)",
    )
    .execute(p)
    .await?;
    assert!(
        sqlx::query("DELETE FROM atualizacao_chaves_revogadas")
            .execute(p)
            .await
            .is_err()
    );
    // Trilha só de acréscimo, e `registro` segue aceitando texto com `bu_`/`bb_`/`mst_` (os
    // gatilhos do P11 sobre `registro` ficaram de fora).
    let ev = &conj.eventos.pool;
    sqlx::query(
        "INSERT INTO atualizacao_auditoria_ext (subsistema, acao, ator, alvo, resultado, detalhe, em) \
         VALUES ('atualizacao', 'verificar', 'adm', '0.3.0', 'ok', 'ha_atualizacao', 1)",
    )
    .execute(ev)
    .await?;
    assert!(
        sqlx::query("UPDATE atualizacao_auditoria_ext SET detalhe = 'x'")
            .execute(ev)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM atualizacao_auditoria_ext")
            .execute(ev)
            .await
            .is_err()
    );
    sqlx::query(
        "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
         VALUES ('ana@exemplo.invalid', 'web', 'arquivo', 'menu_bu_2024 abb_x mst_y', '', 1)",
    )
    .execute(ev)
    .await?;
    Ok(())
}

#[tokio::test]
async fn migracao_060_das_series_da_cadeia_so_altera_aparelhos_atestacoes() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO, SQL_NUCLEO_ATESTACAO_SERIAIS,
        VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO, VERSAO_MIGRACAO_INSTALACAO_NUCLEO,
    };
    const { assert!(VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO == VERSAO_MIGRACAO_INSTALACAO_NUCLEO + 1) };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO);
    assert_eq!(mn.nome, "060-aparelhos-atestacoes-seriais.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["trigger:trg_ap_atest_seriais_imutavel_upd"]
    );
    assert_eq!(
        on.alterados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["table:aparelhos_atestacoes"]
    );
    assert!(SQL_NUCLEO_ATESTACAO_SERIAIS.contains("ADD COLUMN seriais_cadeia TEXT"));
    Ok(())
}

#[tokio::test]
async fn banco_em_059_sobe_para_060_com_seriais_nulos_e_imutaveis() -> Res {
    use nucleo_fundacao::esquema::VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    // Uma atestação Android gravada antes da coluna (INSERTs conferidos em `sqlite3` sobre
    // 046..059).
    for sql in [
        "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.com', 'Ana', 'usuario', 'oidc', 1, 1)",
        "INSERT INTO sessoes_dispositivo (aparelho_id, pessoa, nome, plataforma, chave_publica, \
         algoritmo_chave, escopo, versao_seguranca, criado_em, ultimo_uso_em) \
         VALUES ('ap1', 'ana', 'Celular', 'android', 'chave-dpop-ap1', 'p256', 'operacao', 1, 1, 1)",
        "INSERT INTO aparelhos_atestacoes (aparelho_id, pessoa, formato, protecao, algoritmo, \
         chave_publica, chave_sha256, exige_verificacao_usuario, emissor, verificada_em, \
         valida_ate) VALUES ('ap1', 'ana', 'android_key_attestation', 'tee', 'p256', \
         'BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', \
         'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1, 'x', 1, 2)",
    ] {
        sqlx::query(sql).execute(&n.pool).await?;
    }
    n.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let p = &conj.nucleo.pool;
    let cols: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_table_info('aparelhos_atestacoes')")
            .fetch_all(p)
            .await?;
    assert!(cols.iter().any(|c| c == "seriais_cadeia"), "{cols:?}");
    // A linha antiga fica sem séries (o método `aparelho` a recusa e o aparelho atesta de novo).
    let nulas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM aparelhos_atestacoes WHERE seriais_cadeia IS NULL",
    )
    .fetch_one(p)
    .await?;
    assert_eq!(nulas, 1);
    let r = sqlx::query("UPDATE aparelhos_atestacoes SET seriais_cadeia = 'a1b'")
        .execute(p)
        .await;
    assert!(format!("{r:?}").contains("atestacao.imutavel"), "{r:?}");
    Ok(())
}

#[tokio::test]
async fn migracao_074_so_recria_os_dois_gatilhos_de_teto_de_contas() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_CONTAS_TETOS_NUCLEO, SQL_NUCLEO_CONTAS_TETOS,
        VERSAO_MIGRACAO_CONTAS_TETOS_NUCLEO,
    };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_CONTAS_TETOS_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_CONTAS_TETOS_NUCLEO);
    assert_eq!(mn.nome, "074-agentes-contas-tetos.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert!(on.criados.is_empty(), "{:?}", on.criados.keys());
    assert_eq!(
        on.alterados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "trigger:trg_ag_contas_teto_pessoal",
            "trigger:trg_ag_contas_teto_time"
        ]
    );
    assert!(!SQL_NUCLEO_CONTAS_TETOS.contains("ALTER TABLE"));
    Ok(())
}

#[tokio::test]
async fn banco_anterior_sobe_para_074_e_aceita_mil_contas_por_provedor() -> Res {
    use nucleo_fundacao::esquema::{
        TETO_BANCO_CONTAS_POR_PROVEDOR, VERSAO_MIGRACAO_CONTAS_TETOS_NUCLEO,
    };
    assert_eq!(TETO_BANCO_CONTAS_POR_PROVEDOR, 1000);
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_CONTAS_TETOS_NUCLEO);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    sqlx::query(
        "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.com', 'Ana', 'usuario', 'oidc', 1, 1)",
    )
    .execute(&n.pool)
    .await?;
    n.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let p = &conj.nucleo.pool;
    // INSERTs conferidos em `sqlite3` sobre 046..060 + 074.
    let inserir = |id: &str, provedor: &str| {
        format!(
            "INSERT INTO agentes_contas (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, \
             criada_por, desafio_tipo, desafio_hash, etag, criada_em, atualizada_em) \
             VALUES ('{id}', 'pessoal', 'ana', '{provedor}', 'login_assinatura', 'X', 'ana', \
             'titular_reauth', printf('%064d', 0), 'etag0000', 1, 1)"
        )
    };
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000) \
         INSERT INTO agentes_contas (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, \
         criada_por, desafio_tipo, desafio_hash, etag, criada_em, atualizada_em) \
         SELECT printf('conta-%05d', i), 'pessoal', 'ana', 'claude', 'login_assinatura', 'C' || i, \
         'ana', 'titular_reauth', printf('%064d', 0), 'etag0000', 1, 1 FROM n",
    )
    .execute(p)
    .await?;
    let r = sqlx::query(&inserir("conta-x1001", "claude"))
        .execute(p)
        .await;
    assert!(format!("{r:?}").contains("conta.teto_pessoal"), "{r:?}");
    // O teto é por provedor: outro provedor da mesma pessoa segue livre.
    sqlx::query(&inserir("conta-cdx01", "codex"))
        .execute(p)
        .await?;
    Ok(())
}

#[tokio::test]
async fn migracao_075_cria_as_concessoes_e_so_troca_duas_visoes() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_CONTAS_CONCESSOES_NUCLEO, SQL_NUCLEO_CONTAS_CONCESSOES,
        VERSAO_MIGRACAO_CONTAS_CONCESSOES_NUCLEO,
    };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_CONTAS_CONCESSOES_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_CONTAS_CONCESSOES_NUCLEO);
    assert_eq!(mn.nome, "075-agentes-contas-concessoes.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "index:idx_ag_concessoes_pessoa",
            "index:uq_ag_concessoes_viva",
            "table:agentes_contas_concessoes",
            "table:agentes_contas_tetos_pessoa",
            "trigger:trg_ag_concessoes_conta_removendo",
            "trigger:trg_ag_concessoes_imutaveis",
            "trigger:trg_ag_concessoes_pessoa_saiu",
            "trigger:trg_ag_concessoes_quem_revoga",
            "trigger:trg_ag_concessoes_revogada",
            "trigger:trg_ag_concessoes_valida_ins",
            "trigger:trg_ag_tetos_pessoa_quem_define_ins",
            "trigger:trg_ag_tetos_pessoa_quem_define_upd",
            "trigger:trg_auth_contas_rebaixar_so_apps_concessoes",
        ]
    );
    // `agentes_contas_alcance` não muda de texto: passa a ver as concessões pela permissão.
    assert_eq!(
        on.alterados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "view:agentes_contas_mantenedores",
            "view:agentes_contas_permissao"
        ]
    );
    // Nenhum objeto das reservas de modelo (061) nem ALTER TABLE: funciona com e sem a 061.
    for proibido in [
        "ALTER TABLE",
        "equipe_aplicacoes",
        "funcionarios_reserva",
        "conversas_troca_limite",
        "trg_ag_perfis_isolamento",
    ] {
        assert!(
            !SQL_NUCLEO_CONTAS_CONCESSOES.contains(proibido),
            "{proibido}"
        );
    }
    Ok(())
}

/// Banco em 074 com Ana (dona), Bia e um administrador, e a conta pessoal de Ana.
async fn banco_074_com_conta_da_ana(dir: &Path) -> Res<SqlitePool> {
    use nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONTAS_CONCESSOES_NUCLEO;
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_CONTAS_CONCESSOES_NUCLEO);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    // INSERTs conferidos em `sqlite3` sobre 046..060 + 074 + 075.
    for sql in [
        "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.com', 'Ana', 'usuario', 'oidc', 1, 1), \
                ('bia', 'bia@exemplo.com', 'Bia', 'usuario', 'oidc', 1, 1), \
                ('adm', 'adm@exemplo.com', 'Adm', 'administrador', 'oidc', 1, 1)",
        "INSERT INTO agentes_contas (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, \
         criada_por, desafio_tipo, desafio_hash, etag, criada_em, conectada_em, ciclo, atualizada_em) \
         VALUES ('conta-ana-1', 'pessoal', 'ana', 'claude', 'login_assinatura', 'Claude Ana', 'ana', \
         'titular_reauth', printf('%064d', 0), 'etag0000', 1, 1, 'vigente', 1)",
    ] {
        sqlx::query(sql).execute(&n.pool).await?;
    }
    n.pool.close().await;
    let conj = abrir_conjunto_bancos(dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    Ok(conj.nucleo.pool.clone())
}

fn conceder(id: &str, por: &str, para: &str, conta: &str) -> String {
    format!(
        "INSERT INTO agentes_contas_concessoes (concessao_id, conta_id, pessoa, concedida_por, \
         desafio_hash, criada_em) VALUES ('{id}', '{conta}', '{para}', '{por}', printf('%064d', 0), 1)"
    )
}

async fn conta_no_alcance(p: &SqlitePool, pessoa: &str, conta: &str) -> Res<bool> {
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_alcance WHERE pessoa = ?1 AND conta_id = ?2",
    )
    .bind(pessoa)
    .bind(conta)
    .fetch_one(p)
    .await?;
    Ok(n > 0)
}

#[tokio::test]
async fn concessao_so_do_dono_da_alcance_sem_virar_mantenedor_e_revoga_na_hora() -> Res {
    let tmp = tempfile::tempdir()?;
    let p = &banco_074_com_conta_da_ana(&tmp.path().join("dados")).await?;
    assert!(!conta_no_alcance(p, "bia", "conta-ana-1").await?);
    // Recusas: quem não é dono concede; dono concede a si mesmo; conta do time / sem conta.
    for ruim in [
        conceder("cc-00000001", "bia", "bia", "conta-ana-1"),
        conceder("cc-00000001", "adm", "bia", "conta-ana-1"),
        conceder("cc-00000001", "ana", "ana", "conta-ana-1"),
        conceder("cc-00000001", "ana", "bia", "ct_sem_conta_opencode"),
    ] {
        let r = sqlx::query(&ruim).execute(p).await;
        assert!(
            format!("{r:?}").contains("concessao.invalida"),
            "{ruim}: {r:?}"
        );
    }
    sqlx::query(&conceder("cc-00000001", "ana", "bia", "conta-ana-1"))
        .execute(p)
        .await?;
    // Uma viva por pessoa e conta.
    assert!(
        sqlx::query(&conceder("cc-00000002", "ana", "bia", "conta-ana-1"))
            .execute(p)
            .await
            .is_err()
    );
    assert!(conta_no_alcance(p, "bia", "conta-ana-1").await?);
    // Quem recebe não vira mantenedor: o perfil da conta de Ana não pode nascer no nó de Bia.
    let mant: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_mantenedores WHERE pessoa = 'bia' AND conta_id = 'conta-ana-1'",
    )
    .fetch_one(p)
    .await?;
    assert_eq!(mant, 0);
    sqlx::query(
        "INSERT INTO agentes_contas_padrao (pessoa, provedor, conta_id, definida_em) \
         VALUES ('bia', 'claude', 'conta-ana-1', 2)",
    )
    .execute(p)
    .await?;
    // Revogação: só quem pode, e o motivo tem de bater; a linha não muda de outro jeito.
    for (ruim, codigo) in [
        (
            "UPDATE agentes_contas_concessoes SET revogada_em = 3, revogada_por = 'bia', \
             motivo_revogacao = 'dono' WHERE concessao_id = 'cc-00000001'",
            "concessao.revogacao_invalida",
        ),
        (
            "UPDATE agentes_contas_concessoes SET revogada_em = 3, revogada_por = 'ana', \
             motivo_revogacao = 'administrador' WHERE concessao_id = 'cc-00000001'",
            "concessao.revogacao_invalida",
        ),
        (
            "UPDATE agentes_contas_concessoes SET expira_em = 99 WHERE concessao_id = 'cc-00000001'",
            "concessao.imutavel",
        ),
    ] {
        let r = sqlx::query(ruim).execute(p).await;
        assert!(format!("{r:?}").contains(codigo), "{ruim}: {r:?}");
    }
    sqlx::query(
        "UPDATE agentes_contas_concessoes SET revogada_em = 3, revogada_por = 'ana', \
         motivo_revogacao = 'dono' WHERE concessao_id = 'cc-00000001'",
    )
    .execute(p)
    .await?;
    assert!(!conta_no_alcance(p, "bia", "conta-ana-1").await?);
    // O sinal de alcance limpou o padrão de Bia na mesma transação.
    let padrao: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas_padrao WHERE pessoa = 'bia'")
            .fetch_one(p)
            .await?;
    assert_eq!(padrao, 0);
    // Revogada não volta.
    let r = sqlx::query(
        "UPDATE agentes_contas_concessoes SET revogada_em = 4, revogada_por = 'ana', \
         motivo_revogacao = 'dono' WHERE concessao_id = 'cc-00000001'",
    )
    .execute(p)
    .await;
    assert!(format!("{r:?}").contains("concessao.imutavel"), "{r:?}");
    Ok(())
}

#[tokio::test]
async fn concessao_cai_com_prazo_dono_suspenso_e_conta_em_remocao() -> Res {
    let tmp = tempfile::tempdir()?;
    let p = &banco_074_com_conta_da_ana(&tmp.path().join("dados")).await?;
    // Prazo vencido não dá alcance, mesmo sem a varredura do servidor.
    sqlx::query(
        "INSERT INTO agentes_contas_concessoes (concessao_id, conta_id, pessoa, concedida_por, \
         desafio_hash, criada_em, expira_em) \
         VALUES ('cc-00000001', 'conta-ana-1', 'bia', 'ana', printf('%064d', 0), 1, 2)",
    )
    .execute(p)
    .await?;
    assert!(!conta_no_alcance(p, "bia", "conta-ana-1").await?);
    sqlx::query(
        "UPDATE agentes_contas_concessoes SET revogada_em = 3, revogada_por = 'sistema', \
         motivo_revogacao = 'prazo' WHERE concessao_id = 'cc-00000001'",
    )
    .execute(p)
    .await?;
    // Dono suspenso: tudo o que ele deu é revogado pelo sistema.
    sqlx::query(&conceder("cc-00000002", "ana", "bia", "conta-ana-1"))
        .execute(p)
        .await?;
    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = 9 WHERE pessoa = 'ana'",
    )
    .execute(p)
    .await?;
    let (motivo, por): (String, String) = sqlx::query_as(
        "SELECT motivo_revogacao, revogada_por FROM agentes_contas_concessoes \
          WHERE concessao_id = 'cc-00000002'",
    )
    .fetch_one(p)
    .await?;
    assert_eq!(
        (motivo.as_str(), por.as_str()),
        ("pessoa_removida", "sistema")
    );
    sqlx::query(
        "UPDATE auth_contas SET estado = 'ativa', desativado_em = NULL WHERE pessoa = 'ana'",
    )
    .execute(p)
    .await?;
    // Administrador pode revogar (nunca conceder) conta pessoal alheia.
    sqlx::query(&conceder("cc-00000003", "ana", "bia", "conta-ana-1"))
        .execute(p)
        .await?;
    sqlx::query(
        "UPDATE agentes_contas_concessoes SET revogada_em = 5, revogada_por = 'adm', \
         motivo_revogacao = 'administrador' WHERE concessao_id = 'cc-00000003'",
    )
    .execute(p)
    .await?;
    // Conta em remoção leva a concessão viva junto.
    sqlx::query(&conceder("cc-00000004", "ana", "bia", "conta-ana-1"))
        .execute(p)
        .await?;
    sqlx::query(
        "UPDATE agentes_contas SET ciclo = 'removendo', estado_tecnico = 'indisponivel', \
         estado_conta = 'indisponivel', atualizada_em = 7 WHERE conta_id = 'conta-ana-1'",
    )
    .execute(p)
    .await?;
    let vivas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_concessoes WHERE revogada_em IS NULL",
    )
    .fetch_one(p)
    .await?;
    assert_eq!(vivas, 0);
    let motivo: String = sqlx::query_scalar(
        "SELECT motivo_revogacao FROM agentes_contas_concessoes WHERE concessao_id = 'cc-00000004'",
    )
    .fetch_one(p)
    .await?;
    assert_eq!(motivo, "conta_removida");
    Ok(())
}

#[tokio::test]
async fn teto_por_pessoa_so_o_dono_ou_administrador_define() -> Res {
    let tmp = tempfile::tempdir()?;
    let p = &banco_074_com_conta_da_ana(&tmp.path().join("dados")).await?;
    for ruim in [
        // Quem recebe não define o próprio teto; o dono não põe teto em si mesmo.
        "INSERT INTO agentes_contas_tetos_pessoa VALUES ('conta-ana-1', 'bia', 10, NULL, 'bia', 1)",
        "INSERT INTO agentes_contas_tetos_pessoa VALUES ('conta-ana-1', 'ana', 10, NULL, 'ana', 1)",
        // Administrador não mexe em conta pessoal alheia.
        "INSERT INTO agentes_contas_tetos_pessoa VALUES ('conta-ana-1', 'bia', 10, NULL, 'adm', 1)",
    ] {
        let r = sqlx::query(ruim).execute(p).await;
        assert!(
            format!("{r:?}").contains("teto_pessoa.quem_define"),
            "{ruim}: {r:?}"
        );
    }
    sqlx::query(
        "INSERT INTO agentes_contas_tetos_pessoa VALUES ('conta-ana-1', 'bia', 10, NULL, 'ana', 1)",
    )
    .execute(p)
    .await?;
    Ok(())
}

#[tokio::test]
async fn migracao_eventos_012_so_recria_a_auditoria_de_contas() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_CONTAS_CONCESSOES_EVENTOS, VERSAO_MIGRACAO_CONTAS_CONCESSOES_EVENTOS,
        VERSAO_MIGRACAO_INSTALACAO_EVENTOS,
    };
    const {
        assert!(VERSAO_MIGRACAO_CONTAS_CONCESSOES_EVENTOS == VERSAO_MIGRACAO_INSTALACAO_EVENTOS + 1)
    };
    let me = alvo(MIGRACOES_EVENTOS, VERSAO_MIGRACAO_CONTAS_CONCESSOES_EVENTOS)?;
    assert_eq!(me.nome, NOME_MIGRACAO_CONTAS_CONCESSOES_EVENTOS);
    assert_eq!(me.nome, "012-agentes-contas-concessoes-auditoria.sql");
    assert!(eh_migracao_consolidada_cadernos(me.nome));
    let oe = objetos_da_migracao(MIGRACOES_EVENTOS, &me).await?;
    assert!(oe.criados.is_empty(), "{:?}", oe.criados.keys());
    assert_eq!(
        oe.alterados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["table:agentes_contas_auditoria"]
    );
    Ok(())
}

#[tokio::test]
async fn eventos_em_011_sobem_para_012_com_linhas_e_sequencia() -> Res {
    use nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONTAS_CONCESSOES_EVENTOS;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    std::fs::create_dir_all(&dir)?;
    let ae = anteriores(MIGRACOES_EVENTOS, VERSAO_MIGRACAO_CONTAS_CONCESSOES_EVENTOS);
    let e = abrir_banco_com_migracoes(dir.join("eventos.db").to_str().ok_or("caminho")?, 2, &ae)
        .await?;
    sqlx::query(
        "INSERT INTO agentes_contas_auditoria (pessoa, tipo_ator, acao, resultado, em) \
         VALUES ('ana', 'pessoa', 'conta_criada', 'ok', 1), \
                ('ana', 'pessoa', 'acesso_concedido', 'ok', 2)",
    )
    .execute(&e.pool)
    .await?;
    e.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    let p = &conj.eventos.pool;
    assert_eq!(ler_versao_esquema(p).await?, VERSAO_ESQUEMA_EVENTOS);
    let antigas: Vec<(i64, String)> =
        sqlx::query_as("SELECT id, acao FROM agentes_contas_auditoria ORDER BY id")
            .fetch_all(p)
            .await?;
    assert_eq!(
        antigas,
        vec![
            (1, "conta_criada".to_owned()),
            (2, "acesso_concedido".to_owned())
        ]
    );
    let id = sqlx::query(
        "INSERT INTO agentes_contas_auditoria (pessoa, tipo_ator, acao, resultado, em) \
         VALUES ('ana', 'pessoa', 'concessao_criada', 'ok', 3)",
    )
    .execute(p)
    .await?
    .last_insert_rowid();
    assert_eq!(id, 3);
    let r = sqlx::query(
        "INSERT INTO agentes_contas_auditoria (pessoa, tipo_ator, acao, resultado, em) \
         VALUES ('ana', 'pessoa', 'inventada', 'ok', 3)",
    )
    .execute(p)
    .await;
    assert!(r.is_err());
    let r = sqlx::query("UPDATE agentes_contas_auditoria SET em = 9")
        .execute(p)
        .await;
    assert!(
        format!("{r:?}").contains("auditoria_contas.append_only"),
        "{r:?}"
    );
    Ok(())
}

#[tokio::test]
async fn migracao_082_so_cria_chrome_rascunhos_e_seus_indices() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_CHROME_RASCUNHOS_NUCLEO, SQL_NUCLEO_CHROME_RASCUNHOS,
        VERSAO_MIGRACAO_CHROME_RASCUNHOS_NUCLEO,
    };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_CHROME_RASCUNHOS_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_CHROME_RASCUNHOS_NUCLEO);
    assert_eq!(mn.nome, "082-chrome-rascunhos.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert!(on.alterados.is_empty(), "{:?}", on.alterados.keys());
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "index:idx_chrome_rasc_expira",
            "index:idx_chrome_rasc_pessoa",
            "table:chrome_rascunhos"
        ]
    );
    // Não afrouxa as chaves dos rascunhos de app.
    assert!(!SQL_NUCLEO_CHROME_RASCUNHOS.contains("apps_rascunhos ("));
    assert!(!SQL_NUCLEO_CHROME_RASCUNHOS.contains("ALTER TABLE"));
    Ok(())
}

#[tokio::test]
async fn banco_em_060_sobe_para_082_e_chrome_rascunhos_guarda_teto_ttl_e_dono() -> Res {
    use nucleo_fundacao::esquema::VERSAO_MIGRACAO_CHROME_RASCUNHOS_NUCLEO;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_CHROME_RASCUNHOS_NUCLEO);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    // INSERTs conferidos em `sqlite3` sobre 046..075 + 082.
    for sql in [
        "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.invalid', 'Ana', 'usuario', 'oidc', 1, 1)",
        "INSERT INTO chrome_sessoes (email, slug, nome, token_hash, criado_em, atualizado_em) \
         VALUES ('ana@exemplo.invalid', 'chrome-ana', 'Chrome', 'h', 1, 1)",
    ] {
        sqlx::query(sql).execute(&n.pool).await?;
    }
    n.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let p = &conj.nucleo.pool;
    let ins = |id: &str, pessoa: &str, texto_chars: usize, ttl: i64| {
        format!(
            "INSERT INTO chrome_rascunhos (id, pessoa, chrome_sessao_id, texto, criado_em, expira_em) \
             VALUES ('{id}', '{pessoa}', 1, printf('%.{texto_chars}c', 'x'), 100, {})",
            100 + ttl
        )
    };
    let id_ok = format!("chrome-{}", "a".repeat(48));
    sqlx::query(&ins(&id_ok, "ana", 28_000, 600))
        .execute(p)
        .await?;
    let erro = |r: Result<sqlx::sqlite::SqliteQueryResult, sqlx::Error>| format!("{r:?}");
    let id2 = format!("chrome-{}", "b".repeat(48));
    for (sql, esperado) in [
        (ins(&id2, "ana", 28_001, 600), "CHECK"),
        (ins(&id2, "ana", 10, 601), "CHECK"),
        (
            ins(&format!("app-{}", "c".repeat(48)), "ana", 10, 600),
            "CHECK",
        ),
        (ins(&id2, "bia", 10, 600), "FOREIGN KEY"),
    ] {
        let r = sqlx::query(&sql).execute(p).await;
        assert!(erro(r).contains(esperado), "{sql}");
    }
    conferir_esquema_oficial(p, Some(&conj.eventos.pool)).await?;
    Ok(())
}

#[tokio::test]
async fn migracao_091_cria_tabelas_indices_e_gatilhos_de_ideias() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_IDEIAS_PRONTAS_NUCLEO, SQL_NUCLEO_IDEIAS_PRONTAS,
        VERSAO_MIGRACAO_IDEIAS_PRONTAS_NUCLEO,
    };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_IDEIAS_PRONTAS_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_IDEIAS_PRONTAS_NUCLEO);
    assert_eq!(mn.nome, "091-ideias-prontas.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert!(on.alterados.is_empty(), "{:?}", on.alterados.keys());
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "index:idx_ideias_esfera_area_estado",
            "index:idx_ideias_fab_area",
            "index:idx_ideias_fab_escopo",
            "index:idx_ideias_fab_pessoa",
            "index:idx_ideias_pessoa_estado",
            "index:idx_ideias_rodada",
            "index:idx_ideias_rodadas_conversa",
            "index:idx_ideias_rodadas_pessoa",
            "table:ideias",
            "table:ideias_fabrica_estados",
            "table:ideias_rodadas",
            "trigger:trg_ideias_bloqueia_so_apps_ins",
            "trigger:trg_ideias_bloqueia_so_apps_upd",
            "trigger:trg_ideias_fab_bloqueia_so_apps_ins",
            "trigger:trg_ideias_rodadas_bloqueia_so_apps_ins",
        ]
    );
    assert!(!SQL_NUCLEO_IDEIAS_PRONTAS.contains("ALTER TABLE"));
    Ok(())
}

#[tokio::test]
async fn banco_em_090_sobe_para_091_e_guarda_invariantes_de_ideias() -> Res {
    use nucleo_fundacao::esquema::{
        VERSAO_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO, VERSAO_MIGRACAO_IDEIAS_PRONTAS_NUCLEO,
    };
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_IDEIAS_PRONTAS_NUCLEO);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    assert_eq!(
        ler_versao_esquema(&n.pool).await?,
        VERSAO_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO
    );
    for sql in [
        "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, origem_auth, senha_hash, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.invalid', 'Ana', 'administrador', 'completo', 'local', '$argon2id$v=19$m=65536,t=3,p=1$teste$teste', 1, 1)",
        "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, origem_auth, senha_hash, criado_em, atualizado_em) \
         VALUES ('appuser', 'app@exemplo.invalid', 'App', 'usuario', 'so_apps', 'local', '$argon2id$v=19$m=65536,t=3,p=1$teste$teste', 1, 1)",
        "INSERT INTO areas (id, nome, raiz_rel, arquivada, criado_em, atualizado_em) \
         VALUES ('trabalho', 'Trabalho', 'trabalho', 0, 1, 1)",
    ] {
        sqlx::query(sql).execute(&n.pool).await?;
    }
    n.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let p = &conj.nucleo.pool;

    let inc_ok = r#"[{"tipo":"tarefa","titulo":"Tarefa","descricao":"Executa resumo."}]"#;
    let id_ok = format!("ide_{}", "a".repeat(32));
    sqlx::query(
        "INSERT INTO ideias (id, slug, esfera, origem, area_id, pessoa, categoria, tipo, icone, \
         titulo, descricao, incluido_json, como_funciona, corpo_prompt, etag, criado_por, criado_em, atualizado_em) \
         VALUES (?1, 'teste-ok', 'pessoal', 'customizada', NULL, 'ana', 'rotina-produtividade', 'pedido', \
         'centelha', 'Posso organizar seu dia.', 'Resumo prático.', ?2, 'Entrega pronta.', 'Faça o resumo.', 'e1', 'ana', 100, 100)",
    )
    .bind(&id_ok)
    .bind(inc_ok)
    .execute(p)
    .await?;

    let erro = |r: Result<sqlx::sqlite::SqliteQueryResult, sqlx::Error>| format!("{r:?}");
    let id_so_apps = format!("ide_{}", "b".repeat(32));
    let r = sqlx::query(
        "INSERT INTO ideias (id, slug, esfera, origem, area_id, pessoa, categoria, tipo, icone, \
         titulo, descricao, incluido_json, como_funciona, corpo_prompt, etag, criado_por, criado_em, atualizado_em) \
         VALUES (?1, 'so-apps', 'pessoal', 'customizada', NULL, 'appuser', 'rotina-produtividade', 'pedido', \
         'centelha', 'Bloqueado', '', ?2, '', 'Corpo.', 'e2', 'appuser', 100, 100)",
    )
    .bind(&id_so_apps)
    .bind(inc_ok)
    .execute(p)
    .await;
    assert!(erro(r).contains("acesso.somente_apps"));

    // incluido_json vazio ou com 5 itens deve falhar CHECK
    let id_inc = format!("ide_{}", "c".repeat(32));
    let r = sqlx::query(
        "INSERT INTO ideias (id, slug, esfera, origem, area_id, pessoa, categoria, tipo, icone, \
         titulo, descricao, incluido_json, como_funciona, corpo_prompt, etag, criado_por, criado_em, atualizado_em) \
         VALUES (?1, 'inc-vazio', 'pessoal', 'customizada', NULL, 'ana', 'rotina-produtividade', 'pedido', \
         'centelha', 'Vazio', '', '[]', '', 'Corpo.', 'e3', 'ana', 100, 100)",
    )
    .bind(&id_inc)
    .execute(p)
    .await;
    assert!(erro(r).contains("CHECK"));

    // empresa sem area_id deve falhar CHECK
    let id_emp = format!("ide_{}", "d".repeat(32));
    let r = sqlx::query(
        "INSERT INTO ideias (id, slug, esfera, origem, area_id, pessoa, categoria, tipo, icone, \
         titulo, descricao, incluido_json, como_funciona, corpo_prompt, etag, criado_por, criado_em, atualizado_em) \
         VALUES (?1, 'emp-sem-area', 'empresa', 'customizada', NULL, 'ana', 'briefing-gestao', 'pedido', \
         'centelha', 'Empresa sem área', '', ?2, '', 'Corpo.', 'e4', 'ana', 100, 100)",
    )
    .bind(&id_emp)
    .bind(inc_ok)
    .execute(p)
    .await;
    assert!(erro(r).contains("CHECK"));

    conferir_esquema_oficial(p, Some(&conj.eventos.pool)).await?;
    Ok(())
}

#[tokio::test]
async fn migracao_084_do_cofre_cria_concessoes_e_so_altera_chaves_cofre() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_COFRE_ITENS_NUCLEO, SQL_NUCLEO_COFRE_ITENS,
        VERSAO_MIGRACAO_COFRE_ITENS_NUCLEO,
    };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_COFRE_ITENS_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_COFRE_ITENS_NUCLEO);
    assert_eq!(mn.nome, "084-cofre-itens-e-concessoes.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert_eq!(
        on.alterados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["table:chaves_cofre"]
    );
    assert!(on.criados.contains_key("table:cofre_concessoes"));
    assert!(on.criados.contains_key("index:uq_cofre_concessoes_viva"));
    // Não toca a tabela de concessões das contas (075, outra frente) nem nada fora do cofre.
    for chave in on.criados.keys() {
        assert!(
            chave.contains("cofre") || chave.contains("chaves"),
            "084 cria objeto fora do cofre: {chave}"
        );
    }
    assert!(!SQL_NUCLEO_COFRE_ITENS.contains("agentes_contas_concessoes"));
    Ok(())
}

#[tokio::test]
async fn banco_sobe_para_084_com_itens_antigos_intermediados_e_concessoes_fechadas() -> Res {
    use nucleo_fundacao::esquema::VERSAO_MIGRACAO_COFRE_ITENS_NUCLEO;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_COFRE_ITENS_NUCLEO);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    // Uma chave gravada antes da 084 (INSERTs conferidos em `sqlite3` sobre 046..060 + 084).
    for sql in [
        "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.invalid', 'Ana', 'usuario', 'oidc', 1, 1), \
                ('bia', 'bia@exemplo.invalid', 'Bia', 'usuario', 'oidc', 1, 1), \
                ('adm', 'adm@exemplo.invalid', 'Adm', 'administrador', 'oidc', 1, 1)",
        "INSERT INTO cofres_externos (id, nome, provedor, escopo, dono_pessoa, criado_por, \
         criado_em, atualizado_em, etag) VALUES ('cofre-ana', 'A', 'local_hkdf', 'pessoal', 'ana', \
         'ana', 1, 1, 'e')",
        "INSERT INTO chaves_cofre (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, \
         valor_enc, sufixo_mascarado, criado_por, criado_em, rotacionado_em, etag) VALUES ('k1', \
         'GH', 'pessoal', 'ana', 'cofre-ana', 'secreto_local', 'x', '••12', 'ana', 1, 1, 'e')",
    ] {
        sqlx::query(sql).execute(&n.pool).await?;
    }
    n.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let p = &conj.nucleo.pool;
    let (tipo, uso, alvos, area): (String, String, String, Option<String>) =
        sqlx::query_as("SELECT tipo, uso, alvos_json, area_id FROM chaves_cofre WHERE id = 'k1'")
            .fetch_one(p)
            .await?;
    assert_eq!(
        (tipo.as_str(), uso.as_str(), alvos.as_str(), area),
        ("api", "intermediado", "[]", None),
        "item antigo não pode passar a sair do servidor sozinho"
    );
    let erro = |r: Result<sqlx::sqlite::SqliteQueryResult, sqlx::Error>| format!("{r:?}");
    // `senha` nunca vai a processo; alvos é lista.
    let r = sqlx::query("UPDATE chaves_cofre SET tipo = 'senha', uso = 'processo' WHERE id = 'k1'")
        .execute(p)
        .await;
    assert!(erro(r).contains("chave.senha_nao_vai_a_processo"));
    let r = sqlx::query("UPDATE chaves_cofre SET alvos_json = '{}' WHERE id = 'k1'")
        .execute(p)
        .await;
    assert!(erro(r).contains("CHECK"));
    let ins = |id: &str, quem: &str| {
        format!(
            "INSERT INTO cofre_concessoes (concessao_id, chave_id, a_quem_tipo, a_quem_id, \
             concedida_por, criada_em) VALUES ('{id}', 'k1', 'pessoa', '{quem}', 'ana', 10)"
        )
    };
    let r = sqlx::query(&ins("conc-a-si", "ana")).execute(p).await;
    assert!(erro(r).contains("concessao.a_si_mesmo"));
    sqlx::query(&ins("conc-bia-1", "bia")).execute(p).await?;
    let r = sqlx::query(&ins("conc-bia-2", "bia")).execute(p).await;
    assert!(
        erro(r).contains("UNIQUE"),
        "uma concessão viva por item e pessoa"
    );
    let r =
        sqlx::query("UPDATE cofre_concessoes SET expira_em = 99 WHERE concessao_id = 'conc-bia-1'")
            .execute(p)
            .await;
    assert!(erro(r).contains("concessao.imutavel"));
    // Quem revoga confere com o motivo.
    let r = sqlx::query(
        "UPDATE cofre_concessoes SET revogada_em = 20, revogada_por = 'bia', \
         motivo_revogacao = 'dono' WHERE concessao_id = 'conc-bia-1'",
    )
    .execute(p)
    .await;
    assert!(erro(r).contains("concessao.revogacao_nao_permitida"));
    sqlx::query(
        "UPDATE cofre_concessoes SET revogada_em = 20, revogada_por = 'bia', \
         motivo_revogacao = 'quem_recebeu' WHERE concessao_id = 'conc-bia-1'",
    )
    .execute(p)
    .await?;
    let r = sqlx::query(
        "UPDATE cofre_concessoes SET revogada_em = 21, revogada_por = 'ana', \
         motivo_revogacao = 'dono' WHERE concessao_id = 'conc-bia-1'",
    )
    .execute(p)
    .await;
    assert!(
        erro(r).contains("concessao.imutavel"),
        "revogação é uma vez só"
    );
    // Pessoa suspensa perde o que deu.
    sqlx::query(&ins("conc-bia-3", "bia")).execute(p).await?;
    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = 40 WHERE pessoa = 'ana'",
    )
    .execute(p)
    .await?;
    let motivo: Option<String> = sqlx::query_scalar(
        "SELECT motivo_revogacao FROM cofre_concessoes WHERE concessao_id = 'conc-bia-3'",
    )
    .fetch_one(p)
    .await?;
    assert_eq!(motivo.as_deref(), Some("pessoa_saiu"));

    // Administrador rebaixado perde o que deu de chave do time; o que deu da chave pessoal dele
    // fica (INSERTs conferidos em `sqlite3` sobre 046..084).
    for sql in [
        "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
         VALUES ('adm2', 'adm2@exemplo.invalid', 'Adm2', 'administrador', 'oidc', 1, 1)",
        "INSERT INTO cofres_externos (id, nome, provedor, escopo, dono_pessoa, criado_por, \
         criado_em, atualizado_em, etag) VALUES ('cofre-time', 'T', 'local_hkdf', 'time', NULL, \
         'adm', 1, 1, 'e'), ('cofre-adm', 'D', 'local_hkdf', 'pessoal', 'adm', 'adm', 1, 1, 'e')",
        "INSERT INTO chaves_cofre (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, \
         valor_enc, sufixo_mascarado, criado_por, criado_em, rotacionado_em, etag) VALUES \
         ('kt', 'T', 'time', '_', 'cofre-time', 'secreto_local', 'x', '••12', 'adm', 1, 1, 'e'), \
         ('ka', 'D', 'pessoal', 'adm', 'cofre-adm', 'secreto_local', 'x', '••12', 'adm', 1, 1, 'e')",
        "INSERT INTO cofre_concessoes (concessao_id, chave_id, a_quem_tipo, a_quem_id, \
         concedida_por, criada_em) VALUES ('conc-time-1', 'kt', 'pessoa', 'bia', 'adm', 10), \
         ('conc-pess-1', 'ka', 'pessoa', 'bia', 'adm', 10)",
        "UPDATE auth_contas SET papel = 'usuario' WHERE pessoa = 'adm'",
    ] {
        sqlx::query(sql).execute(p).await?;
    }
    let estados: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT concessao_id, motivo_revogacao FROM cofre_concessoes \
          WHERE concessao_id IN ('conc-time-1', 'conc-pess-1') ORDER BY concessao_id",
    )
    .fetch_all(p)
    .await?;
    assert_eq!(
        estados,
        vec![
            ("conc-pess-1".to_owned(), None),
            ("conc-time-1".to_owned(), Some("pessoa_saiu".to_owned())),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn migracao_085_so_cria_a_ligacao_conector_chave() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_CONECTOR_CHAVES_NUCLEO, VERSAO_MIGRACAO_CONECTOR_CHAVES_NUCLEO,
    };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_CONECTOR_CHAVES_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_CONECTOR_CHAVES_NUCLEO);
    assert_eq!(mn.nome, "085-conector-chaves.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert!(on.alterados.is_empty(), "{:?}", on.alterados.keys());
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["index:idx_conector_chaves_chave", "table:conector_chaves"]
    );

    // Chave em uso não se apaga; conector apagado solta a ligação.
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("dados")).await?;
    let p = &conj.nucleo.pool;
    for sql in [
        "INSERT INTO cofres_externos (id, nome, provedor, escopo, dono_pessoa, criado_por, \
         criado_em, atualizado_em, etag) VALUES ('cofre-time', 'T', 'local_hkdf', 'time', NULL, \
         'adm', 1, 1, 'e')",
        "INSERT INTO chaves_cofre (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, \
         valor_enc, sufixo_mascarado, criado_por, criado_em, rotacionado_em, etag) VALUES ('k1', \
         'DOCS', 'time', '_', 'cofre-time', 'secreto_local', 'x', '••12', 'adm', 1, 1, 'e')",
        "INSERT INTO conectores (slug, nome, url, criado_por, criado_em, atualizado_em) \
         VALUES ('docs', 'Docs', 'https://docs.exemplo.com/mcp', 'adm', 1, 1)",
        "INSERT INTO conector_chaves (conector_id, onde, nome, chave_id, ligada_por, ligada_em) \
         VALUES ((SELECT id FROM conectores WHERE slug = 'docs'), 'cabecalho', 'Authorization', \
                 'k1', 'adm', 2)",
    ] {
        sqlx::query(sql).execute(p).await?;
    }
    let r = sqlx::query("DELETE FROM chaves_cofre WHERE id = 'k1'")
        .execute(p)
        .await;
    assert!(format!("{r:?}").contains("FOREIGN KEY"), "{r:?}");
    sqlx::query("DELETE FROM conectores WHERE slug = 'docs'")
        .execute(p)
        .await?;
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM conector_chaves")
        .fetch_one(p)
        .await?;
    assert_eq!(n, 0);
    Ok(())
}

#[tokio::test]
async fn migracao_086_so_cria_o_modo_do_conector() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_CONECTOR_MODOS_NUCLEO, VERSAO_MIGRACAO_CONECTOR_MODOS_NUCLEO,
    };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_CONECTOR_MODOS_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_CONECTOR_MODOS_NUCLEO);
    assert_eq!(mn.nome, "086-conector-modos.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert!(on.alterados.is_empty(), "{:?}", on.alterados.keys());
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["index:idx_conector_modos_alvo", "table:conector_modos"]
    );

    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("dados")).await?;
    let p = &conj.nucleo.pool;
    sqlx::query(
        "INSERT INTO conectores (slug, nome, url, criado_por, criado_em, atualizado_em) \
         VALUES ('docs', 'Docs', 'https://docs.exemplo.com/mcp', 'adm', 1, 1)",
    )
    .execute(p)
    .await?;
    let ins = |nivel: &'static str, alvo: &'static str, modo: &'static str, f: String| {
        let p = p.clone();
        async move {
            sqlx::query(
                "INSERT INTO conector_modos (conector_id, nivel, alvo, modo, ferramentas_json, \
                 definido_por, definido_em) VALUES ((SELECT id FROM conectores WHERE slug = 'docs'), \
                 ?1, ?2, ?3, ?4, 'adm', 1)",
            )
            .bind(nivel)
            .bind(alvo)
            .bind(modo)
            .bind(f)
            .execute(&p)
            .await
        }
    };
    let oito: Vec<String> = (1..=8).map(|i| format!("f{i}")).collect();
    let nove: Vec<String> = (1..=9).map(|i| format!("f{i}")).collect();
    assert!(
        ins("conector", "", "direto", serde_json::to_string(&oito)?)
            .await
            .is_ok()
    );
    // Nona ferramenta, direto sem ferramenta, código com ferramenta e alvo fora do nível: recusados.
    assert!(
        ins("area", "trabalho", "direto", serde_json::to_string(&nove)?)
            .await
            .is_err()
    );
    assert!(
        ins("area", "trabalho", "direto", "[]".into())
            .await
            .is_err()
    );
    assert!(
        ins("conversa", "7", "codigo", "[\"f1\"]".into())
            .await
            .is_err()
    );
    assert!(ins("conector", "x", "codigo", "[]".into()).await.is_err());
    assert!(ins("area", "", "codigo", "[]".into()).await.is_err());
    assert!(ins("conversa", "7", "codigo", "[]".into()).await.is_ok());

    sqlx::query("DELETE FROM conectores WHERE slug = 'docs'")
        .execute(p)
        .await?;
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM conector_modos")
        .fetch_one(p)
        .await?;
    assert_eq!(n, 0);
    Ok(())
}

#[tokio::test]
async fn migracao_087_cria_a_marca_de_repasse_e_so_recria_dois_gatilhos_da_050() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_CONTAS_REPASSE_NUCLEO, SQL_NUCLEO_CONTAS_REPASSE,
        VERSAO_MIGRACAO_CONTAS_REPASSE_NUCLEO,
    };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_CONTAS_REPASSE_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_CONTAS_REPASSE_NUCLEO);
    assert_eq!(mn.nome, "087-agentes-contas-repasse.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "index:idx_ag_perfis_repasse_concessao",
            "table:agentes_contas_perfis_repasse",
            "trigger:trg_ag_concessoes_revogada_repasse",
            "trigger:trg_ag_perfis_repasse_imutavel",
            "trigger:trg_ag_perfis_repasse_some",
            "trigger:trg_ag_perfis_repasse_valida_ins",
        ]
    );
    // A tabela de perfis não muda (o perfil de repasse usa a origem `sem_credencial` que já existe);
    // só os dois gatilhos da 050 ganham o caminho do repasse.
    assert_eq!(
        on.alterados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "trigger:trg_ag_perfis_isolamento",
            "trigger:trg_ag_perfis_origem_coerente"
        ]
    );
    assert!(!SQL_NUCLEO_CONTAS_REPASSE.contains("ALTER TABLE"));
    Ok(())
}

/// Banco no esquema atual com Ana (dona de uma conta de chave de API), Bia e o nó de cada uma.
async fn banco_com_chave_da_ana(dir: &Path) -> Res<SqlitePool> {
    let conj = abrir_conjunto_bancos(dir).await?;
    let p = conj.nucleo.pool.clone();
    // INSERTs conferidos em `sqlite3` sobre 046..060 + 067..069 + 074..075 + 082 + 084..087, com chave
    // estrangeira ligada e todos os gatilhos.
    for sql in [
        "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.com', 'Ana', 'usuario', 'oidc', 1, 1), \
                ('bia', 'bia@exemplo.com', 'Bia', 'usuario', 'oidc', 1, 1)",
        "INSERT INTO nos_usuarios_so (no_id, dono_pessoa, usuario_so_fixado, sistema_op, \
         impressao_chave_no, pareado_em) \
         VALUES ('no-ana', 'ana', 'ana', 'linux', 'k', 1), ('no-bia', 'bia', 'bia', 'linux', 'k', 1)",
        "INSERT INTO cofres_externos (id, nome, provedor, escopo, dono_pessoa, criado_por, criado_em, \
         atualizado_em, etag) VALUES ('cofre-ana', 'Cofre', 'local_hkdf', 'pessoal', 'ana', 'ana', 1, 1, 'e')",
        "INSERT INTO chaves_cofre (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc, \
         sufixo_mascarado, criado_por, criado_em, rotacionado_em, etag) \
         VALUES ('chave-ana', 'k', 'pessoal', 'ana', 'cofre-ana', 'secreto_local', 'x', '1234', 'ana', 1, 1, 'e')",
        "INSERT INTO agentes_contas (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, \
         chave_cofre_id, cobranca_confirmada_por, cobranca_confirmada_em, cobranca_aviso_versao, \
         criada_por, desafio_tipo, desafio_hash, etag, criada_em, conectada_em, ciclo, atualizada_em) \
         VALUES ('conta-ana-1', 'pessoal', 'ana', 'claude', 'chave_api', 'Chave Ana', 'chave-ana', \
         'ana', 1, 'v1', 'ana', 'titular_reauth', printf('%064d', 0), 'etag0000', 1, 1, 'vigente', 1)",
    ] {
        sqlx::query(sql).execute(&p).await?;
    }
    Ok(p)
}

fn marcar_repasse(no: &str, concessao: &str) -> String {
    format!(
        "INSERT INTO agentes_contas_perfis_repasse (conta_id, no_id, concessao_id, criado_em) \
         VALUES ('conta-ana-1', '{no}', '{concessao}', 3)"
    )
}

fn perfil_no_no(no: &str, nome: &str, origem: &str) -> String {
    format!(
        "INSERT INTO agentes_contas_perfis (conta_id, no_id, perfil_nome, origem, conduzido_por, \
         criado_em, atualizado_em) VALUES ('conta-ana-1', '{no}', '{nome}', '{origem}', 'servidor', 3, 3)"
    )
}

#[tokio::test]
async fn perfil_de_repasse_so_com_concessao_viva_e_sai_do_ar_ao_revogar() -> Res {
    let tmp = tempfile::tempdir()?;
    let p = &banco_com_chave_da_ana(&tmp.path().join("dados")).await?;
    // Sem marca, o nó de Bia não recebe perfil nenhum da conta de Ana.
    for origem in ["sem_credencial", "chave_do_cofre"] {
        let r = sqlx::query(&perfil_no_no("no-bia", "repasse-1", origem))
            .execute(p)
            .await;
        let d = format!("{r:?}");
        assert!(
            d.contains("perfil.isolamento_no") || d.contains("perfil.origem_incoerente"),
            "{d}"
        );
    }
    // Sem concessão, não há marca.
    let r = sqlx::query(&marcar_repasse("no-bia", "conc-0001"))
        .execute(p)
        .await;
    assert!(format!("{r:?}").contains("repasse.sem_alcance"), "{r:?}");
    sqlx::query(&conceder("conc-0001", "ana", "bia", "conta-ana-1"))
        .execute(p)
        .await?;
    // A concessão é de Bia: não marca o nó de Ana.
    let r = sqlx::query(&marcar_repasse("no-ana", "conc-0001"))
        .execute(p)
        .await;
    assert!(format!("{r:?}").contains("repasse.sem_alcance"), "{r:?}");
    sqlx::query(&marcar_repasse("no-bia", "conc-0001"))
        .execute(p)
        .await?;
    // Com marca, a chave continua sem ir para o nó de Bia: só o perfil sem credencial passa.
    let r = sqlx::query(&perfil_no_no("no-bia", "repasse-1", "chave_do_cofre"))
        .execute(p)
        .await;
    assert!(format!("{r:?}").contains("perfil.isolamento_no"), "{r:?}");
    sqlx::query(&perfil_no_no("no-bia", "repasse-1", "sem_credencial"))
        .execute(p)
        .await?;
    // O caminho de hoje não muda: a dona materializa a chave no próprio nó.
    sqlx::query(&perfil_no_no("no-ana", "chave-1", "chave_do_cofre"))
        .execute(p)
        .await?;
    // A marca não muda.
    let r = sqlx::query("UPDATE agentes_contas_perfis_repasse SET criado_em = 9")
        .execute(p)
        .await;
    assert!(format!("{r:?}").contains("repasse.marca_imutavel"), "{r:?}");
    // Revogar tira o perfil de repasse do ar na mesma transação; o da dona fica.
    sqlx::query(
        "UPDATE agentes_contas_concessoes SET revogada_em = 5, revogada_por = 'ana', \
         motivo_revogacao = 'dono' WHERE concessao_id = 'conc-0001'",
    )
    .execute(p)
    .await?;
    let estados: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT no_id, estado_local, motivo_local FROM agentes_contas_perfis ORDER BY no_id",
    )
    .fetch_all(p)
    .await?;
    assert_eq!(
        estados,
        vec![
            ("no-ana".to_owned(), "conectando".to_owned(), String::new()),
            (
                "no-bia".to_owned(),
                "removendo".to_owned(),
                "concessao_revogada".to_owned()
            ),
        ]
    );
    // Concessão revogada não marca de novo; apagar o perfil leva a marca, e a concessão nova marca.
    sqlx::query("DELETE FROM agentes_contas_perfis WHERE no_id = 'no-bia'")
        .execute(p)
        .await?;
    let marcas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas_perfis_repasse")
        .fetch_one(p)
        .await?;
    assert_eq!(marcas, 0);
    let r = sqlx::query(&marcar_repasse("no-bia", "conc-0001"))
        .execute(p)
        .await;
    assert!(format!("{r:?}").contains("repasse.sem_alcance"), "{r:?}");
    sqlx::query(&conceder("conc-0002", "ana", "bia", "conta-ana-1"))
        .execute(p)
        .await?;
    sqlx::query(&marcar_repasse("no-bia", "conc-0002"))
        .execute(p)
        .await?;
    Ok(())
}

#[tokio::test]
async fn migracao_097_so_cria_os_gatilhos_de_forma_de_permitidas() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_CONECTORES_PERMITIDAS_NUCLEO, VERSAO_MIGRACAO_CONECTORES_PERMITIDAS_NUCLEO,
    };
    let mn = alvo(
        MIGRACOES_NUCLEO,
        VERSAO_MIGRACAO_CONECTORES_PERMITIDAS_NUCLEO,
    )?;
    assert_eq!(mn.nome, NOME_MIGRACAO_CONECTORES_PERMITIDAS_NUCLEO);
    assert_eq!(mn.nome, "097-conectores-permitidas-explicitas.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "trigger:trg_conectores_funcionario_permitidas_ins",
            "trigger:trg_conectores_funcionario_permitidas_upd",
        ]
    );
    assert!(on.alterados.is_empty(), "{:?}", on.alterados.keys());
    Ok(())
}

/// F0a: os vínculos que caíam no antigo "lista vazia = libera tudo" (vazia, JSON inválido, não
/// array, item que não é texto) sobem com `["*"]` explícito; lista com nomes fica como está; depois
/// da 097 só entra array JSON de textos (vazia continua aceita e passa a não liberar nada).
#[tokio::test]
async fn banco_antes_da_097_ganha_estrela_explicita_e_forma_fechada() -> Res {
    use nucleo_fundacao::esquema::VERSAO_MIGRACAO_CONECTORES_PERMITIDAS_NUCLEO;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(
        MIGRACOES_NUCLEO,
        VERSAO_MIGRACAO_CONECTORES_PERMITIDAS_NUCLEO,
    );
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    for (fid, perm) in [
        (1_i64, "[]"),
        (2, "lixo"),
        (3, "{\"a\":1}"),
        (4, "[\"a\",1]"),
        (5, "[\"ler_*\",\"contar\"]"),
        (6, "[\"*\"]"),
    ] {
        sqlx::query(
            "INSERT INTO conectores_funcionario \
             (conector_id, funcionario_id, nivel, permitidas, criado_em, atualizado_em) \
             VALUES (1, ?1, 'livre', ?2, 1, 1)",
        )
        .bind(fid)
        .bind(perm)
        .execute(&n.pool)
        .await?;
    }
    n.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    let p = &conj.nucleo.pool;
    assert_eq!(ler_versao_esquema(p).await?, VERSAO_ESQUEMA_NUCLEO);
    let linhas: Vec<(i64, String)> = sqlx::query_as(
        "SELECT funcionario_id, permitidas FROM conectores_funcionario ORDER BY funcionario_id",
    )
    .fetch_all(p)
    .await?;
    let esperado: Vec<(i64, String)> = [
        (1, "[\"*\"]"),
        (2, "[\"*\"]"),
        (3, "[\"*\"]"),
        (4, "[\"*\"]"),
        (5, "[\"ler_*\",\"contar\"]"),
        (6, "[\"*\"]"),
    ]
    .into_iter()
    .map(|(f, s)| (f, s.to_owned()))
    .collect();
    assert_eq!(linhas, esperado);

    for ruim in ["lixo", "{}", "[1]", "[\"a\",null]"] {
        let r = sqlx::query(
            "INSERT INTO conectores_funcionario \
             (conector_id, funcionario_id, nivel, permitidas, criado_em, atualizado_em) \
             VALUES (2, 1, 'livre', ?1, 1, 1)",
        )
        .bind(ruim)
        .execute(p)
        .await;
        assert!(
            format!("{r:?}").contains("array JSON de textos"),
            "{ruim}: {r:?}"
        );
        let r = sqlx::query(
            "UPDATE conectores_funcionario SET permitidas = ?1 WHERE funcionario_id = 5",
        )
        .bind(ruim)
        .execute(p)
        .await;
        assert!(
            format!("{r:?}").contains("array JSON de textos"),
            "{ruim}: {r:?}"
        );
    }
    // Vazia continua aceita (é "nenhuma ferramenta"); mudar só o nível não passa pelo gatilho.
    sqlx::query(
        "INSERT INTO conectores_funcionario \
         (conector_id, funcionario_id, nivel, permitidas, criado_em, atualizado_em) \
         VALUES (2, 1, 'leitura', '[]', 1, 1)",
    )
    .execute(p)
    .await?;
    sqlx::query("UPDATE conectores_funcionario SET nivel = 'aprovar' WHERE funcionario_id = 5")
        .execute(p)
        .await?;
    Ok(())
}

#[tokio::test]
async fn migracao_098_dos_plugins_so_cria_o_esperado() -> Res {
    use nucleo_fundacao::esquema::{NOME_MIGRACAO_PLUGINS_NUCLEO, VERSAO_MIGRACAO_PLUGINS_NUCLEO};
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_PLUGINS_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_PLUGINS_NUCLEO);
    assert_eq!(mn.nome, "098-plugins.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "index:idx_plugins_inst_dono",
            "index:idx_plugins_inst_dono_slug",
            "index:idx_plugins_quar_expira",
            "index:idx_plugins_quar_pessoa",
            "index:idx_plugins_rasc_expira",
            "index:idx_plugins_rasc_um_aberto",
            "table:plugins_concessoes",
            "table:plugins_config",
            "table:plugins_instalados",
            "table:plugins_quarentena",
            "table:plugins_rascunhos",
            "trigger:trg_plugins_conc_declarada",
            "trigger:trg_plugins_conc_imutavel",
            "trigger:trg_plugins_inst_identidade_imutavel",
            "trigger:trg_plugins_rasc_final",
            "trigger:trg_plugins_rasc_imutavel",
        ]
    );
    assert!(on.alterados.is_empty(), "{:?}", on.alterados.keys());
    Ok(())
}

/// F1: só se concede permissão que o manifesto instalado declara; concessão e identidade do
/// plugin não mudam por UPDATE; apagar o plugin leva as concessões junto.
#[tokio::test]
async fn gatilhos_dos_plugins_fecham_concessao_e_identidade() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("dados")).await?;
    let p = &conj.nucleo.pool;
    let h = "a".repeat(64);
    let uid = "0123456789abcdef0123456789abcdef";
    for sql in [
        "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.com', 'Ana', 'usuario', 'oidc', 1, 1)",
        "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
         VALUES ('bob', 'bob@exemplo.com', 'Bob', 'usuario', 'oidc', 1, 1)",
    ] {
        sqlx::query(sql).execute(p).await?;
    }
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, criado_em, atualizado_em) \
         VALUES ('plugins-fin', 'Fin', 'plugins-fin', 1, 1)",
    )
    .execute(p)
    .await?;
    let area = "plugins-fin".to_owned();
    sqlx::query(
        "INSERT INTO plugins_instalados (uid, slug, area_id, dono_pessoa, origem, nome, versao, \
         pasta_rel, manifesto_json, manifesto_sha256, arquivos_sha256_json, resumo_sha256, \
         instalado_por, criado_em, atualizado_em) VALUES (?1, 'kanban', ?2, 'ana', 'proprio', \
         'Kanban', '1.0.0', 'plugins/kanban', \
         '{\"permissoes\":[{\"permissao\":\"conversas.ler\",\"escopo\":{}},\
         {\"permissao\":\"arquivos.ler\",\"escopo\":{}},{\"permissao\":\"cofre.ler\",\"escopo\":{}},\
         \"mensagem.rascunho\"]}', ?3, '{}', ?3, \
         'ana', 1, 1)",
    )
    .bind(uid)
    .bind(&area)
    .bind(&h)
    .execute(p)
    .await?;
    let conceder = |perm: &'static str| {
        sqlx::query(
            "INSERT INTO plugins_concessoes (plugin_uid, permissao, concedido_por, concedido_em) \
             VALUES (?1, ?2, 'ana', 1)",
        )
        .bind(uid)
        .bind(perm)
    };
    conceder("conversas.ler").execute(p).await?;
    // `mensagem.rascunho` só aparece como texto solto (forma de antes do v3): não declara nada.
    let r = conceder("mensagem.rascunho").execute(p).await;
    assert!(
        format!("{r:?}").contains("plugin.permissao_nao_declarada"),
        "{r:?}"
    );
    // `cofre.ler` está declarado no manifesto de teste de propósito: o gatilho `BEFORE INSERT`
    // roda antes do `CHECK`, então só com a permissão declarada a recusa vem do `CHECK` (a lista
    // fechada de permissões), que é o que este passo prova.
    let r = conceder("cofre.ler").execute(p).await;
    assert!(format!("{r:?}").contains("CHECK"), "{r:?}");
    let r = sqlx::query("UPDATE plugins_concessoes SET concedido_em = 2")
        .execute(p)
        .await;
    assert!(
        format!("{r:?}").contains("plugin.concessao_imutavel"),
        "{r:?}"
    );
    let r = sqlx::query("UPDATE plugins_instalados SET dono_pessoa = 'bob'")
        .execute(p)
        .await;
    assert!(
        format!("{r:?}").contains("plugin.identidade_imutavel"),
        "{r:?}"
    );
    sqlx::query("UPDATE plugins_instalados SET ligado = 1, versao = '1.0.1'")
        .execute(p)
        .await?;
    //  A2: um rascunho em aberto por plugin, texto imutável, estado final não volta.
    let rascunho = |id: &'static str| {
        sqlx::query(
            "INSERT INTO plugins_rascunhos (id, plugin_uid, pessoa, texto, texto_sha256, \
             criado_em, expira_em) VALUES (?1, ?2, 'ana', 'oi', ?3, 10, 600)",
        )
        .bind(id)
        .bind(uid)
        .bind(&h)
    };
    let r1 = "11111111111111111111111111111111";
    let r2 = "22222222222222222222222222222222";
    rascunho(r1).execute(p).await?;
    let r = rascunho(r2).execute(p).await;
    assert!(format!("{r:?}").contains("UNIQUE"), "{r:?}");
    let r = sqlx::query("UPDATE plugins_rascunhos SET texto = 'troca' WHERE id = ?1")
        .bind(r1)
        .execute(p)
        .await;
    assert!(
        format!("{r:?}").contains("plugin.rascunho_imutavel"),
        "{r:?}"
    );
    // Prazo acima de 600 s e `resolvido_em` fora de estado final: `CHECK`.
    let r = sqlx::query(
        "INSERT INTO plugins_rascunhos (id, plugin_uid, pessoa, texto, texto_sha256, criado_em, \
         expira_em) VALUES (?1, ?2, 'ana', 'oi', ?3, 10, 611)",
    )
    .bind(r2)
    .bind(uid)
    .bind(&h)
    .execute(p)
    .await;
    assert!(format!("{r:?}").contains("CHECK"), "{r:?}");
    sqlx::query(
        "UPDATE plugins_rascunhos SET estado = 'usado', resolvido_em = 20, \
         enviado_conversa = 'c1' WHERE id = ?1",
    )
    .bind(r1)
    .execute(p)
    .await?;
    let r = sqlx::query(
        "UPDATE plugins_rascunhos SET estado = 'pendente', resolvido_em = NULL, \
         enviado_conversa = NULL WHERE id = ?1",
    )
    .bind(r1)
    .execute(p)
    .await;
    assert!(
        format!("{r:?}").contains("plugin.rascunho_resolvido"),
        "{r:?}"
    );
    // Resolvido o primeiro, cabe outro em aberto.
    rascunho(r2).execute(p).await?;
    // Chave geral: uma linha só.
    sqlx::query("INSERT INTO plugins_config (id, atualizado_em) VALUES (1, 1)")
        .execute(p)
        .await?;
    let r = sqlx::query("INSERT INTO plugins_config (id, atualizado_em) VALUES (2, 1)")
        .execute(p)
        .await;
    assert!(format!("{r:?}").contains("CHECK"), "{r:?}");
    sqlx::query("DELETE FROM plugins_instalados")
        .execute(p)
        .await?;
    let sobra: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM plugins_concessoes")
        .fetch_one(p)
        .await?;
    assert_eq!(sobra, 0);
    let sobra: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM plugins_rascunhos")
        .fetch_one(p)
        .await?;
    assert_eq!(sobra, 0, "rascunho vai junto com o plugin");
    Ok(())
}

#[tokio::test]
async fn migracao_101_da_borda_so_cria_as_duas_tabelas() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_BORDA_NUCLEO, VERSAO_MIGRACAO_BORDA_NUCLEO,
        VERSAO_MIGRACAO_PLUGINS_REVISAO_NUCLEO,
    };
    const { assert!(VERSAO_MIGRACAO_BORDA_NUCLEO > VERSAO_MIGRACAO_PLUGINS_REVISAO_NUCLEO) };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_BORDA_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_BORDA_NUCLEO);
    assert_eq!(mn.nome, "101-borda.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "index:idx_borda_mudancas_criado",
            "table:borda_config",
            "table:borda_mudancas",
            "trigger:trg_borda_config_sem_apagar",
            "trigger:trg_borda_mudancas_estado",
            "trigger:trg_borda_mudancas_imutavel",
            "trigger:trg_borda_mudancas_sem_apagar",
        ]
    );
    assert!(on.alterados.is_empty(), "{:?}", on.alterados.keys());
    Ok(())
}

#[tokio::test]
async fn banco_em_100_sobe_para_101_com_borda_nenhuma_e_mudancas_imutaveis() -> Res {
    use nucleo_fundacao::esquema::VERSAO_MIGRACAO_BORDA_NUCLEO;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_BORDA_NUCLEO);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    n.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let p = &conj.nucleo.pool;
    let (tipo, versao): (String, i64) =
        sqlx::query_as("SELECT tipo, versao FROM borda_config WHERE id = 1")
            .fetch_one(p)
            .await?;
    assert_eq!((tipo.as_str(), versao), ("nenhuma", 0));
    // Conta fora do formato (maiúsculas) e segunda linha são recusadas.
    let r = sqlx::query("UPDATE borda_config SET conta = '0123456789ABCDEF0123456789abcdef'")
        .execute(p)
        .await;
    assert!(r.is_err(), "{r:?}");
    let r = sqlx::query("INSERT INTO borda_config (id) VALUES (2)")
        .execute(p)
        .await;
    assert!(r.is_err(), "{r:?}");
    let r = sqlx::query("DELETE FROM borda_config").execute(p).await;
    assert!(format!("{r:?}").contains("borda.config_fixa"), "{r:?}");

    sqlx::query(
        "INSERT INTO borda_mudancas (id, plano_id, ordem, provedor, descricao, criado_ref, \
         desfazer_metodo, desfazer_caminho, quem, criado_em) VALUES ('mud-0001', 'plano-01', 0, \
         'cloudflare', 'Criar o túnel', 't1', 'DELETE', '/accounts/c/cfd_tunnel/t1', 'ana', 10)",
    )
    .execute(p)
    .await?;
    // Caminho de desfazer com consulta é recusado.
    let r = sqlx::query(
        "INSERT INTO borda_mudancas (id, plano_id, ordem, provedor, descricao, desfazer_metodo, \
         desfazer_caminho, quem, criado_em) VALUES ('mud-0002', 'plano-01', 1, 'cloudflare', 'x', \
         'DELETE', '/zones/z?x=1', 'ana', 10)",
    )
    .execute(p)
    .await;
    assert!(r.is_err(), "{r:?}");
    let r = sqlx::query("UPDATE borda_mudancas SET descricao = 'outra'")
        .execute(p)
        .await;
    assert!(format!("{r:?}").contains("borda.mudanca_imutavel"), "{r:?}");
    sqlx::query("UPDATE borda_mudancas SET estado = 'desfeita', desfeita_em = 20")
        .execute(p)
        .await?;
    let r = sqlx::query("UPDATE borda_mudancas SET estado = 'aplicada', desfeita_em = NULL")
        .execute(p)
        .await;
    assert!(format!("{r:?}").contains("borda.mudanca_estado"), "{r:?}");
    let r = sqlx::query("DELETE FROM borda_mudancas").execute(p).await;
    assert!(format!("{r:?}").contains("borda.mudanca_imutavel"), "{r:?}");
    Ok(())
}

#[tokio::test]
async fn banco_atual_rebaixado_para_100_reaplica_a_101_sem_mudar_nada() -> Res {
    // A 101 só cria objetos e usa `IF NOT EXISTS` (e `INSERT OR IGNORE` na linha única): o banco
    // já na forma dela, com `user_version` de volta à 100, sobe de novo sem erro, com o mesmo
    // `sqlite_master` e a borda que já estava gravada.
    use nucleo_fundacao::esquema::VERSAO_MIGRACAO_PLUGINS_REVISAO_NUCLEO;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let conj = abrir_conjunto_bancos(&dir).await?;
    sqlx::query("UPDATE borda_config SET tipo = 'tailscale', versao = 3 WHERE id = 1")
        .execute(&conj.nucleo.pool)
        .await?;
    let antes = mestre(&conj.nucleo.pool).await?;
    sqlx::query(&format!(
        "PRAGMA user_version = {VERSAO_MIGRACAO_PLUGINS_REVISAO_NUCLEO}"
    ))
    .execute(&conj.nucleo.pool)
    .await?;
    conj.fechar().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    assert_eq!(mestre(&conj.nucleo.pool).await?, antes);
    let (tipo, versao): (String, i64) =
        sqlx::query_as("SELECT tipo, versao FROM borda_config WHERE id = 1")
            .fetch_one(&conj.nucleo.pool)
            .await?;
    assert_eq!((tipo.as_str(), versao), ("tailscale", 3));
    conferir_esquema_oficial(&conj.nucleo.pool, Some(&conj.eventos.pool)).await?;
    Ok(())
}

#[tokio::test]
async fn migracao_100_da_revisao_de_plugins_so_cria_o_esperado() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_PLUGINS_REVISAO_NUCLEO, VERSAO_MIGRACAO_PLUGINS_REVISAO_NUCLEO,
    };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_PLUGINS_REVISAO_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_PLUGINS_REVISAO_NUCLEO);
    assert_eq!(mn.nome, "100-plugins-revisao.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "index:idx_plugins_rev_estado",
            "index:idx_plugins_rev_inspecao",
            "index:idx_plugins_rev_inst_revisao",
            "index:idx_plugins_rev_resumo",
            "index:idx_plugins_rev_slug",
            "table:plugins_rascunhos_envio",
            "table:plugins_revisao_config",
            "table:plugins_revisao_instalada",
            "table:plugins_revisao_liberacoes",
            "table:plugins_revisoes",
            "table:plugins_revisor",
            "trigger:trg_plugins_rev_final",
            "trigger:trg_plugins_rev_identidade_imutavel",
            "trigger:trg_plugins_rev_inst_aprovada",
            "trigger:trg_plugins_rev_inst_aprovada_upd",
            "trigger:trg_plugins_rev_sem_volta",
        ]
    );
    assert!(on.alterados.is_empty(), "{:?}", on.alterados.keys());
    Ok(())
}

#[tokio::test]
async fn migracao_099_dos_plugins_de_nivel3_so_cria_o_esperado() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_PLUGINS_PROCESSO_NUCLEO, VERSAO_MIGRACAO_PLUGINS_PROCESSO_NUCLEO,
    };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_PLUGINS_PROCESSO_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_PLUGINS_PROCESSO_NUCLEO);
    assert_eq!(mn.nome, "099-plugins-processo.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "index:idx_plugins_proc_fila_pendente",
            "table:plugins_processo",
            "table:plugins_processo_dados",
            "table:plugins_processo_fila",
            "trigger:trg_plugins_dados_chave_imutavel",
            "trigger:trg_plugins_dados_sem_substituir",
            "trigger:trg_plugins_dados_uso_del",
            "trigger:trg_plugins_dados_uso_ins",
            "trigger:trg_plugins_dados_uso_upd",
            "trigger:trg_plugins_proc_apagado",
            "trigger:trg_plugins_proc_desligado",
            "trigger:trg_plugins_proc_dono_sem_admin",
            "trigger:trg_plugins_proc_identidade_imutavel",
            "trigger:trg_plugins_proc_parando",
            "trigger:trg_plugins_proc_so_admin_ins",
            "trigger:trg_plugins_proc_so_admin_upd",
        ]
    );
    assert!(on.alterados.is_empty(), "{:?}", on.alterados.keys());
    Ok(())
}

/// F4: processo só para plugin de nível 3 de administrador; subir pede plugin ligado e credencial;
/// perder o papel de administrador, desligar o plugin ou apagar a conta põe a unidade na fila de
/// parada no mesmo commit (a cascata dispara o gatilho de apagar).
#[tokio::test]
async fn gatilhos_dos_plugins_de_nivel3_param_na_hora() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("dados")).await?;
    let p = &conj.nucleo.pool;
    let h = "a".repeat(64);
    let (adm, ana, n2) = (
        "0123456789abcdef0123456789abcdef",
        "1123456789abcdef0123456789abcdef",
        "2123456789abcdef0123456789abcdef",
    );
    let unidade = |uid: &str| format!("pl{}", &uid[..30]);
    for sql in [
        "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
         VALUES ('raiz', 'raiz@exemplo.com', 'Raiz', 'administrador', 'oidc', 1, 1)",
        "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
         VALUES ('adm', 'adm@exemplo.com', 'Adm', 'administrador', 'oidc', 1, 1)",
        "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.com', 'Ana', 'usuario', 'oidc', 1, 1)",
        "INSERT INTO areas (id, nome, raiz_rel, criado_em, atualizado_em) \
         VALUES ('plugins-n3', 'N3', 'plugins-n3', 1, 1)",
    ] {
        sqlx::query(sql).execute(p).await?;
    }
    for (uid, dono, manifesto) in [
        (
            adm,
            "adm",
            r#"{"processo":{"runtime":"node","entrada":"s.mjs"}}"#,
        ),
        (
            ana,
            "ana",
            r#"{"processo":{"runtime":"node","entrada":"s.mjs"}}"#,
        ),
        (n2, "adm", "{}"),
    ] {
        sqlx::query(
            "INSERT INTO plugins_instalados (uid, slug, area_id, dono_pessoa, origem, nome, versao, \
             pasta_rel, manifesto_json, manifesto_sha256, arquivos_sha256_json, resumo_sha256, \
             instalado_por, criado_em, atualizado_em) VALUES (?1, ?2, 'plugins-n3', ?3, 'proprio', \
             'App', '1.0.0', 'plugins/app', ?4, ?5, '{}', ?5, ?3, 1, 1)",
        )
        .bind(uid)
        .bind(format!("app-{}", &uid[..1]))
        .bind(dono)
        .bind(manifesto)
        .bind(&h)
        .execute(p)
        .await?;
    }
    let inserir = |uid: &'static str| {
        sqlx::query(
            "INSERT INTO plugins_processo (plugin_uid, unidade, resumo_sha256, criado_em, \
             atualizado_em) VALUES (?1, 'pl' || substr(?1, 1, 30), ?2, 1, 1)",
        )
        .bind(uid)
        .bind("a".repeat(64))
    };
    inserir(adm).execute(p).await?;
    for uid in [ana, n2] {
        let r = inserir(uid).execute(p).await;
        assert!(
            format!("{r:?}").contains("plugin.n3_so_admin"),
            "{uid}: {r:?}"
        );
    }
    let r = sqlx::query(
        "INSERT INTO plugins_processo (plugin_uid, unidade, resumo_sha256, criado_em, atualizado_em) \
         VALUES (?1, 'plffffffffffffffffffffffffffffff', ?2, 1, 1)",
    )
    .bind(adm)
    .bind(&h)
    .execute(p)
    .await;
    assert!(r.is_err(), "unidade que não é a do uid: {r:?}");

    // Subir pede plugin ligado e credencial.
    let subir = "UPDATE plugins_processo SET estado = 'ligado', motivo = NULL, publicado = 1, \
                 credencial_sha256 = ?1";
    let r = sqlx::query(subir).bind(&h).execute(p).await;
    assert!(format!("{r:?}").contains("plugin.n3_so_admin"), "{r:?}");
    sqlx::query("UPDATE plugins_instalados SET ligado = 1 WHERE uid = ?1")
        .bind(adm)
        .execute(p)
        .await?;
    let r = sqlx::query("UPDATE plugins_processo SET estado = 'ligado'")
        .execute(p)
        .await;
    assert!(format!("{r:?}").contains("CHECK"), "sem credencial: {r:?}");
    sqlx::query(subir).bind(&h).execute(p).await?;

    let fila = || async {
        sqlx::query_as::<_, (String, String, String)>(
            "SELECT unidade, pedido, motivo FROM plugins_processo_fila ORDER BY id",
        )
        .fetch_all(p)
        .await
    };
    let estado = || async {
        sqlx::query_as::<_, (String, Option<String>)>("SELECT estado, motivo FROM plugins_processo")
            .fetch_one(p)
            .await
    };

    // Dono perde o papel de administrador: para e desliga no mesmo commit.
    sqlx::query("UPDATE auth_contas SET papel = 'usuario' WHERE pessoa = 'adm'")
        .execute(p)
        .await?;
    assert_eq!(
        estado().await?,
        ("parando".to_owned(), Some("dono_sem_admin".to_owned()))
    );
    let ligado: i64 = sqlx::query_scalar("SELECT ligado FROM plugins_instalados WHERE uid = ?1")
        .bind(adm)
        .fetch_one(p)
        .await?;
    assert_eq!(ligado, 0);
    assert_eq!(
        fila().await?,
        vec![(
            unidade(adm),
            "parar".to_owned(),
            "dono_sem_admin".to_owned()
        )]
    );
    // Sem admin, não sobe de novo.
    sqlx::query("UPDATE plugins_instalados SET ligado = 1 WHERE uid = ?1")
        .bind(adm)
        .execute(p)
        .await?;
    let r = sqlx::query(subir).bind(&h).execute(p).await;
    assert!(format!("{r:?}").contains("plugin.n3_so_admin"), "{r:?}");

    // Volta a ser administrador e religa; desligar o plugin para o processo.
    sqlx::query("UPDATE auth_contas SET papel = 'administrador' WHERE pessoa = 'adm'")
        .execute(p)
        .await?;
    sqlx::query(subir).bind(&h).execute(p).await?;
    sqlx::query("UPDATE plugins_instalados SET ligado = 0 WHERE uid = ?1")
        .bind(adm)
        .execute(p)
        .await?;
    assert_eq!(
        estado().await?,
        ("parando".to_owned(), Some("desligado".to_owned()))
    );
    assert_eq!(fila().await?.len(), 2);

    // Suspender a conta também para (religa antes).
    sqlx::query("UPDATE plugins_instalados SET ligado = 1 WHERE uid = ?1")
        .bind(adm)
        .execute(p)
        .await?;
    sqlx::query(subir).bind(&h).execute(p).await?;
    // Suspender exige `desativado_em` (CHECK da 049), como o núcleo faz.
    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = 2 WHERE pessoa = 'adm'",
    )
    .execute(p)
    .await?;
    assert_eq!(estado().await?.0, "parando");
    assert_eq!(fila().await?.len(), 3);

    // Identidade da linha não muda; dados com chave fora da forma recusam.
    let r = sqlx::query("UPDATE plugins_processo SET unidade = 'plffffffffffffffffffffffffffffff'")
        .execute(p)
        .await;
    assert!(r.is_err(), "{r:?}");
    // Sem cota (0, o padrão), nada cabe; com cota de 2 bytes, o contador acompanha a escrita e
    // o que passa é recusado sem gravar (M2).
    let r = sqlx::query(
        "INSERT INTO plugins_processo_dados (plugin_uid, chave, valor, atualizado_em) \
         VALUES (?1, 'notas/1', x'00', 1)",
    )
    .bind(adm)
    .execute(p)
    .await;
    assert!(format!("{r:?}").contains("plugin.dados_cheio"), "{r:?}");
    sqlx::query("UPDATE plugins_processo SET dados_cota_bytes = 2")
        .execute(p)
        .await?;
    sqlx::query(
        "INSERT INTO plugins_processo_dados (plugin_uid, chave, valor, atualizado_em) \
         VALUES (?1, 'notas/1', x'00', 1)",
    )
    .bind(adm)
    .execute(p)
    .await?;
    let r = sqlx::query(
        "INSERT INTO plugins_processo_dados (plugin_uid, chave, valor, atualizado_em) \
         VALUES (?1, 'notas/2', x'0000', 1)",
    )
    .bind(adm)
    .execute(p)
    .await;
    assert!(format!("{r:?}").contains("plugin.dados_cheio"), "{r:?}");
    let uso = || async {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT dados_bytes, (SELECT COUNT(*) FROM plugins_processo_dados) FROM plugins_processo",
        )
        .fetch_one(p)
        .await
    };
    assert_eq!(uso().await?, (1, 1), "a recusa não gravou nem contou");
    // : `INSERT` em chave que já existe aborta em toda forma (REPLACE apagaria a linha
    // velha sem o gatilho de DELETE e cobraria em dobro); o contador não se mexe.
    for forma in [
        "INSERT OR REPLACE INTO plugins_processo_dados (plugin_uid, chave, valor, atualizado_em) \
         VALUES (?1, 'notas/1', x'00', 2)",
        "INSERT OR IGNORE INTO plugins_processo_dados (plugin_uid, chave, valor, atualizado_em) \
         VALUES (?1, 'notas/1', x'00', 2)",
        "INSERT INTO plugins_processo_dados (plugin_uid, chave, valor, atualizado_em) \
         VALUES (?1, 'notas/1', x'00', 2) ON CONFLICT (plugin_uid, chave) DO UPDATE \
         SET valor = excluded.valor",
    ] {
        let r = sqlx::query(forma).bind(adm).execute(p).await;
        assert!(
            format!("{r:?}").contains("plugin.dados_chave_existe"),
            "{forma}: {r:?}"
        );
        assert_eq!(
            uso().await?,
            (1, 1),
            "{forma}: REPLACE não infla o contador"
        );
    }
    let r = sqlx::query("UPDATE plugins_processo_dados SET chave = 'notas/9'")
        .execute(p)
        .await;
    assert!(
        format!("{r:?}").contains("plugin.identidade_imutavel"),
        "{r:?}"
    );
    sqlx::query(
        "UPDATE plugins_processo_dados SET valor = x'0000', atualizado_em = 2 \
         WHERE plugin_uid = ?1 AND chave = 'notas/1'",
    )
    .bind(adm)
    .execute(p)
    .await?;
    assert_eq!(uso().await?, (2, 1), "trocar o valor soma a diferença");
    sqlx::query("DELETE FROM plugins_processo_dados WHERE chave = 'notas/1'")
        .execute(p)
        .await?;
    assert_eq!(uso().await?, (0, 0), "apagar desconta");
    sqlx::query(
        "INSERT INTO plugins_processo_dados (plugin_uid, chave, valor, atualizado_em) \
         VALUES (?1, 'notas/1', x'00', 1)",
    )
    .bind(adm)
    .execute(p)
    .await?;
    let r = sqlx::query(
        "INSERT INTO plugins_processo_dados (plugin_uid, chave, valor, atualizado_em) \
         VALUES (?1, 'notas 1', x'00', 1)",
    )
    .bind(adm)
    .execute(p)
    .await;
    assert!(format!("{r:?}").contains("CHECK"), "{r:?}");

    // Apagar a conta: cascata leva plugin, processo e dados, e a unidade publicada vai para a fila
    // (parar e remover).
    sqlx::query("DELETE FROM auth_contas WHERE pessoa = 'adm'")
        .execute(p)
        .await?;
    let sobra: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM plugins_processo), (SELECT COUNT(*) FROM plugins_processo_dados)",
    )
    .fetch_one(p)
    .await?;
    assert_eq!(sobra, (0, 0));
    let f = fila().await?;
    assert_eq!(
        f[f.len() - 2..].to_vec(),
        vec![
            (unidade(adm), "parar".to_owned(), "removido".to_owned()),
            (unidade(adm), "remover".to_owned(), "removido".to_owned()),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn migracao_095_cria_itens_opcoes_e_valida_invariantes() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_CAIXA_ITENS_OPCOES_NUCLEO, SQL_NUCLEO_CAIXA_ITENS_OPCOES,
        VERSAO_MIGRACAO_CAIXA_ITENS_OPCOES_NUCLEO, VERSAO_MIGRACAO_COLAB_GPU_NUCLEO,
    };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_CAIXA_ITENS_OPCOES_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_CAIXA_ITENS_OPCOES_NUCLEO);
    assert_eq!(mn.nome, "095-caixa-itens-opcoes.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert!(on.alterados.is_empty(), "{:?}", on.alterados.keys());
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["table:itens_opcoes"]
    );
    assert!(
        !SQL_NUCLEO_CAIXA_ITENS_OPCOES
            .lines()
            .any(|l| !l.trim_start().starts_with("--") && l.contains("ALTER TABLE"))
    );

    // Banco em 094 (Colab; a 093 ficou buraco) sobe para 095 e guarda as invariantes CHECK e
    // ON DELETE CASCADE.
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_CAIXA_ITENS_OPCOES_NUCLEO);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    assert_eq!(
        ler_versao_esquema(&n.pool).await?,
        VERSAO_MIGRACAO_COLAB_GPU_NUCLEO
    );
    n.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let p = &conj.nucleo.pool;
    sqlx::query(
        "INSERT INTO itens (email, texto, criado_em) VALUES ('ana@exemplo.invalid', 'oi', 100)",
    )
    .execute(p)
    .await?;
    let item_id: i64 = sqlx::query_scalar("SELECT id FROM itens LIMIT 1")
        .fetch_one(p)
        .await?;

    sqlx::query(
        "INSERT INTO itens_opcoes \
         (item_id, anexos_ids_json, no_id, pasta, conta_id, modo_json, origem_entrada, auxiliado_por_ditado, contexto_tela_json, criado_em) \
         VALUES (?1, '[\"u1\"]', 'no-vps', '/srv/trabalho', 'c1', '{\"classe\":\"aceita_edicoes\"}', 'ditado', 1, '{\"app\":\"x\"}', 100)",
    )
    .bind(item_id)
    .execute(p)
    .await?;

    let erro = |r: Result<sqlx::sqlite::SqliteQueryResult, sqlx::Error>| format!("{r:?}");
    let r = sqlx::query("UPDATE itens_opcoes SET origem_entrada = 'invalida' WHERE item_id = ?1")
        .bind(item_id)
        .execute(p)
        .await;
    assert!(erro(r).contains("CHECK"));

    let r = sqlx::query("UPDATE itens_opcoes SET anexos_ids_json = '{}' WHERE item_id = ?1")
        .bind(item_id)
        .execute(p)
        .await;
    assert!(erro(r).contains("CHECK"));

    // ON DELETE CASCADE remove `itens_opcoes` quando o item sai.
    sqlx::query("DELETE FROM itens WHERE id = ?1")
        .bind(item_id)
        .execute(p)
        .await?;
    let sobrou: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM itens_opcoes")
        .fetch_one(p)
        .await?;
    assert_eq!(sobrou, 0);

    conferir_esquema_oficial(p, Some(&conj.eventos.pool)).await?;
    Ok(())
}

#[tokio::test]
async fn migracao_102_das_reservas_da_equipe_so_cria_as_tres_tabelas() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_EQUIPE_RESERVAS_NUCLEO, SQL_NUCLEO_EQUIPE_RESERVAS,
        VERSAO_MIGRACAO_EQUIPE_RESERVAS_NUCLEO,
    };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_EQUIPE_RESERVAS_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_EQUIPE_RESERVAS_NUCLEO);
    assert_eq!(mn.nome, "102-equipe-reservas-modelo.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "index:idx_equipe_aplicacoes_dono",
            "index:idx_funcionarios_reserva_aplicacao",
            "table:conversas_troca_limite",
            "table:equipe_aplicacoes",
            "table:funcionarios_reserva",
        ]
    );
    assert!(on.alterados.is_empty(), "{:?}", on.alterados.keys());
    // Sem DDL sobre tabela de outra migração (a 101 da rede pousa sem conflito).
    assert!(!SQL_NUCLEO_EQUIPE_RESERVAS.contains("ALTER TABLE"));
    Ok(())
}

#[tokio::test]
async fn banco_em_101_sobe_para_102_e_a_reserva_segue_o_funcionario() -> Res {
    use nucleo_fundacao::esquema::VERSAO_MIGRACAO_EQUIPE_RESERVAS_NUCLEO;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_EQUIPE_RESERVAS_NUCLEO);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    sqlx::query(
        "INSERT INTO funcionarios (slug, nome, criado_em, atualizado_em) VALUES ('ana', 'Ana', 1, 1)",
    )
    .execute(&n.pool)
    .await?;
    n.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let p = &conj.nucleo.pool;
    let fid: i64 = sqlx::query_scalar("SELECT id FROM funcionarios WHERE slug = 'ana'")
        .fetch_one(p)
        .await?;
    let ap = sqlx::query(
        "INSERT INTO equipe_aplicacoes (dono, perfil, estado, criada_em, expira_em, aplicada_em) \
         VALUES ('ana@exemplo.com', 'desempenho', 'aplicada', 1, 2, 3)",
    )
    .execute(p)
    .await?
    .last_insert_rowid();
    sqlx::query(
        "INSERT INTO funcionarios_reserva (funcionario_id, ordem, agente, modelo, origem, perfil, \
         aplicacao_id, atualizado_em) VALUES (?1, 0, 'claude', 'opus', 'benchmark', 'desempenho', ?2, 3)",
    )
    .bind(fid)
    .bind(ap)
    .execute(p)
    .await?;
    // Manual não leva perfil nem aplicação; prévia não tem `aplicada_em`; ordem só até 5.
    for ruim in [
        "INSERT INTO funcionarios_reserva (funcionario_id, ordem, agente, modelo, origem, perfil, \
         atualizado_em) VALUES (1, 1, 'claude', 'opus', 'manual', 'desempenho', 3)",
        "INSERT INTO funcionarios_reserva (funcionario_id, ordem, agente, modelo, origem, \
         atualizado_em) VALUES (1, 6, 'claude', 'opus', 'manual', 3)",
        "INSERT INTO equipe_aplicacoes (dono, perfil, estado, criada_em, expira_em, aplicada_em) \
         VALUES ('ana@exemplo.com', 'desempenho', 'previa', 1, 2, 3)",
    ] {
        assert!(sqlx::query(ruim).execute(p).await.is_err(), "{ruim}");
    }
    // Apagar a aplicação solta a linha; apagar o funcionário leva a lista junto.
    sqlx::query("DELETE FROM equipe_aplicacoes WHERE id = ?1")
        .bind(ap)
        .execute(p)
        .await?;
    let solta: Option<i64> = sqlx::query_scalar(
        "SELECT aplicacao_id FROM funcionarios_reserva WHERE funcionario_id = ?1",
    )
    .bind(fid)
    .fetch_one(p)
    .await?;
    assert_eq!(solta, None);
    sqlx::query("DELETE FROM funcionarios WHERE id = ?1")
        .bind(fid)
        .execute(p)
        .await?;
    let sobra: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM funcionarios_reserva")
        .fetch_one(p)
        .await?;
    assert_eq!(sobra, 0);
    Ok(())
}

#[tokio::test]
async fn migracao_104_do_legado_so_cria_o_mapa_e_as_rodadas() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_LEGADO_MAPA_NUCLEO, SQL_NUCLEO_LEGADO_MAPA,
        VERSAO_MIGRACAO_LEGADO_MAPA_NUCLEO,
    };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_LEGADO_MAPA_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_LEGADO_MAPA_NUCLEO);
    assert_eq!(mn.nome, "104-legado-mapa.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "index:legado_mapa_novo",
            "table:legado_mapa",
            "table:legado_sincronizacoes",
        ]
    );
    assert!(on.alterados.is_empty(), "{:?}", on.alterados.keys());
    assert!(!SQL_NUCLEO_LEGADO_MAPA.contains("ALTER TABLE"));
    // Só cria: todo CREATE leva IF NOT EXISTS (a guarda adota banco rebaixado).
    let creates: Vec<&str> = SQL_NUCLEO_LEGADO_MAPA
        .lines()
        .filter(|l| l.starts_with("CREATE "))
        .collect();
    assert_eq!(creates.len(), 3);
    assert!(
        creates.iter().all(|l| l.contains(" IF NOT EXISTS ")),
        "{creates:?}"
    );
    Ok(())
}

#[tokio::test]
async fn banco_em_103_sobe_para_104_e_o_mapa_recusa_id_novo_repetido() -> Res {
    use nucleo_fundacao::esquema::VERSAO_MIGRACAO_LEGADO_MAPA_NUCLEO;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_LEGADO_MAPA_NUCLEO);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    assert_eq!(
        ler_versao_esquema(&n.pool).await?,
        VERSAO_MIGRACAO_LEGADO_MAPA_NUCLEO - 1
    );
    sqlx::query(
        "INSERT INTO conversas (email, titulo, criado_em, atualizado_em) VALUES ('ana@exemplo.com', 'velha', 1, 1)",
    )
    .execute(&n.pool)
    .await?;
    n.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let p = &conj.nucleo.pool;
    let titulo: String = sqlx::query_scalar("SELECT titulo FROM conversas WHERE id = 1")
        .fetch_one(p)
        .await?;
    assert_eq!(titulo, "velha");
    sqlx::query(
        "INSERT INTO legado_mapa (tabela, id_antigo, id_novo, como, base, criado_em, atualizado_em) \
         VALUES ('conversas', 3670, 103670, 'importada', '{}', 1, 1)",
    )
    .execute(p)
    .await?;
    for ruim in [
        // Mesmo id novo para outra linha do antigo.
        "INSERT INTO legado_mapa (tabela, id_antigo, id_novo, como, criado_em, atualizado_em) \
         VALUES ('conversas', 3671, 103670, 'importada', 1, 1)",
        // Mesma linha do antigo duas vezes.
        "INSERT INTO legado_mapa (tabela, id_antigo, id_novo, como, criado_em, atualizado_em) \
         VALUES ('conversas', 3670, 103671, 'importada', 1, 1)",
        "INSERT INTO legado_mapa (tabela, id_antigo, id_novo, como, criado_em, atualizado_em) \
         VALUES ('conversas', 1, 1, 'copiada', 1, 1)",
        "INSERT INTO legado_mapa (tabela, id_antigo, id_novo, como, base, criado_em, atualizado_em) \
         VALUES ('itens', 1, 1, 'adotada', 'nao-json', 1, 1)",
        "INSERT INTO legado_sincronizacoes (origem, relatorio, iniciado_em, terminado_em) \
         VALUES ('/x', 'nao-json', 1, 1)",
    ] {
        assert!(sqlx::query(ruim).execute(p).await.is_err(), "{ruim}");
    }
    // O mesmo id novo em outra tabela é outro objeto.
    sqlx::query(
        "INSERT INTO legado_mapa (tabela, id_antigo, id_novo, como, criado_em, atualizado_em) \
         VALUES ('itens', 4494, 103670, 'importada', 1, 1)",
    )
    .execute(p)
    .await?;
    conferir_esquema_oficial(p, Some(&conj.eventos.pool)).await?;

    // Rebaixado para 103 com o mapa já lá: reabrir adota (IF NOT EXISTS) e as linhas ficam.
    sqlx::query(&format!(
        "PRAGMA user_version = {}",
        VERSAO_MIGRACAO_LEGADO_MAPA_NUCLEO - 1
    ))
    .execute(p)
    .await?;
    conj.fechar().await;
    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let linhas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM legado_mapa")
        .fetch_one(&conj.nucleo.pool)
        .await?;
    assert_eq!(linhas, 2);
    Ok(())
}

#[tokio::test]
async fn migracao_105_so_soma_mesmo_site_aceito_na_hospedagem() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO, SQL_NUCLEO_HOSPEDAGEM_MESMO_SITE,
        VERSAO_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO,
    };
    let mn = alvo(
        MIGRACOES_NUCLEO,
        VERSAO_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO,
    )?;
    assert_eq!(mn.nome, NOME_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO);
    assert_eq!(mn.nome, "105-hospedagem-mesmo-site.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert!(on.criados.is_empty(), "{:?}", on.criados.keys());
    assert_eq!(
        on.alterados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["table:hospedagem_config"]
    );
    assert!(SQL_NUCLEO_HOSPEDAGEM_MESMO_SITE.contains("DEFAULT 0"));
    Ok(())
}

#[tokio::test]
async fn banco_em_104_sobe_para_105_desligado_e_rebaixado_adota() -> Res {
    use nucleo_fundacao::esquema::VERSAO_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(
        MIGRACOES_NUCLEO,
        VERSAO_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO,
    );
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    assert_eq!(
        ler_versao_esquema(&n.pool).await?,
        VERSAO_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO - 1
    );
    sqlx::query(
        "INSERT INTO hospedagem_config (id, dominio_portal, dominio_apps, dominio_publicados, atualizado_em) \
         VALUES (1, 'corppane.exemplo.com', 'corppane.app', 'corppane.dev', 1)",
    )
    .execute(&n.pool)
    .await?;
    n.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let p = &conj.nucleo.pool;
    // A linha que já existia fica desligada (DEFAULT 0) e com os domínios intactos.
    let (portal, ligado): (String, i64) = sqlx::query_as(
        "SELECT dominio_portal, mesmo_site_aceito FROM hospedagem_config WHERE id = 1",
    )
    .fetch_one(p)
    .await?;
    assert_eq!(portal, "corppane.exemplo.com");
    assert_eq!(ligado, 0);
    // Só 0 ou 1.
    assert!(
        sqlx::query("UPDATE hospedagem_config SET mesmo_site_aceito = 2 WHERE id = 1")
            .execute(p)
            .await
            .is_err()
    );
    // Irmãos no mesmo eTLD+1 cabem no CHECK da tabela (a regra do mesmo site mora na validação).
    sqlx::query(
        "UPDATE hospedagem_config SET dominio_apps = 'painel.exemplo.com', \
         dominio_publicados = 'apps.exemplo.com', mesmo_site_aceito = 1 WHERE id = 1",
    )
    .execute(p)
    .await?;
    conferir_esquema_oficial(p, Some(&conj.eventos.pool)).await?;

    // Rebaixado para 104 com a coluna já lá: reabrir adota e o valor gravado fica.
    sqlx::query(&format!(
        "PRAGMA user_version = {}",
        VERSAO_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO - 1
    ))
    .execute(p)
    .await?;
    conj.fechar().await;
    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let ligado: i64 =
        sqlx::query_scalar("SELECT mesmo_site_aceito FROM hospedagem_config WHERE id = 1")
            .fetch_one(&conj.nucleo.pool)
            .await?;
    assert_eq!(ligado, 1);
    Ok(())
}

#[tokio::test]
async fn migracao_106_so_soma_host_hospedagem() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO, SQL_NUCLEO_HOSPEDAGEM_POR_CAMINHO,
        VERSAO_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO,
    };
    let mn = alvo(
        MIGRACOES_NUCLEO,
        VERSAO_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO,
    )?;
    assert_eq!(mn.nome, NOME_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO);
    assert_eq!(mn.nome, "106-hospedagem-por-caminho.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert!(on.criados.is_empty(), "{:?}", on.criados.keys());
    assert_eq!(
        on.alterados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["table:hospedagem_config"]
    );
    assert!(SQL_NUCLEO_HOSPEDAGEM_POR_CAMINHO.contains("host_hospedagem"));
    Ok(())
}

/// : a 106 soma `host_hospedagem` (NULL = modo subdomínio) sem mexer na linha que já existe;
/// o CHECK recusa maiúscula e o host do portal. Banco rebaixado para 104 com as colunas da 105 e
/// da 106 (duas migrações alterando a mesma tabela) é adotado pela forma final oficial.
#[tokio::test]
async fn banco_em_105_sobe_para_106_em_subdominio_e_rebaixado_adota() -> Res {
    use nucleo_fundacao::esquema::{
        VERSAO_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO, VERSAO_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO,
    };
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(
        MIGRACOES_NUCLEO,
        VERSAO_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO,
    );
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    assert_eq!(
        ler_versao_esquema(&n.pool).await?,
        VERSAO_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO - 1
    );
    sqlx::query(
        "INSERT INTO hospedagem_config (id, dominio_portal, dominio_apps, dominio_publicados, \
         atualizado_em, mesmo_site_aceito) \
         VALUES (1, 'corppane.exemplo.com', 'painel.exemplo.com', 'apps.exemplo.com', 1, 1)",
    )
    .execute(&n.pool)
    .await?;
    n.pool.close().await;

    let mut conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let p = &conj.nucleo.pool;
    let (portal, mesmo_site, host): (String, i64, Option<String>) = sqlx::query_as(
        "SELECT dominio_portal, mesmo_site_aceito, host_hospedagem FROM hospedagem_config WHERE id = 1",
    )
    .fetch_one(p)
    .await?;
    assert_eq!(portal, "corppane.exemplo.com");
    assert_eq!(mesmo_site, 1);
    assert_eq!(host, None, "linha antiga fica no modo subdomínio");
    for ruim in ["App.exemplo.com", "corppane.exemplo.com", "ab"] {
        assert!(
            sqlx::query("UPDATE hospedagem_config SET host_hospedagem = ? WHERE id = 1")
                .bind(ruim)
                .execute(p)
                .await
                .is_err(),
            "{ruim} passou no CHECK"
        );
    }
    sqlx::query(
        "UPDATE hospedagem_config SET dominio_apps = '', dominio_publicados = '', \
         host_hospedagem = 'app.exemplo.com' WHERE id = 1",
    )
    .execute(p)
    .await?;
    conferir_esquema_oficial(p, Some(&conj.eventos.pool)).await?;

    for rebaixada in [
        VERSAO_MIGRACAO_HOSPEDAGEM_POR_CAMINHO_NUCLEO - 1,
        VERSAO_MIGRACAO_HOSPEDAGEM_MESMO_SITE_NUCLEO - 1,
    ] {
        sqlx::query(&format!("PRAGMA user_version = {rebaixada}"))
            .execute(&conj.nucleo.pool)
            .await?;
        conj.fechar().await;
        conj = abrir_conjunto_bancos(&dir).await?;
        assert_eq!(
            ler_versao_esquema(&conj.nucleo.pool).await?,
            VERSAO_ESQUEMA_NUCLEO,
            "rebaixado para {rebaixada}"
        );
        let host: Option<String> =
            sqlx::query_scalar("SELECT host_hospedagem FROM hospedagem_config WHERE id = 1")
                .fetch_one(&conj.nucleo.pool)
                .await?;
        assert_eq!(host.as_deref(), Some("app.exemplo.com"));
    }
    Ok(())
}

#[tokio::test]
async fn migracao_107_do_legado_so_cria_os_satelites() -> Res {
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_LEGADO_SATELITES_NUCLEO, SQL_NUCLEO_LEGADO_SATELITES,
        VERSAO_MIGRACAO_LEGADO_SATELITES_NUCLEO,
    };
    let mn = alvo(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_LEGADO_SATELITES_NUCLEO)?;
    assert_eq!(mn.nome, NOME_MIGRACAO_LEGADO_SATELITES_NUCLEO);
    assert_eq!(mn.nome, "107-legado-satelites.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, &mn).await?;
    assert_eq!(
        on.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "index:legado_anexos_conversa",
            "index:legado_envios_conversa",
            "table:legado_anexos",
            "table:legado_envios",
        ]
    );
    assert!(on.alterados.is_empty(), "{:?}", on.alterados.keys());
    assert!(!SQL_NUCLEO_LEGADO_SATELITES.contains("ALTER TABLE"));
    let creates: Vec<&str> = SQL_NUCLEO_LEGADO_SATELITES
        .lines()
        .filter(|l| l.starts_with("CREATE "))
        .collect();
    assert_eq!(creates.len(), 4);
    assert!(
        creates.iter().all(|l| l.contains(" IF NOT EXISTS ")),
        "{creates:?}"
    );
    Ok(())
}

#[tokio::test]
async fn banco_em_105_sobe_para_107_e_rebaixado_adota_os_satelites() -> Res {
    use nucleo_fundacao::esquema::VERSAO_MIGRACAO_LEGADO_SATELITES_NUCLEO;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_LEGADO_SATELITES_NUCLEO);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    let antes = ler_versao_esquema(&n.pool).await?;
    assert!(antes < VERSAO_MIGRACAO_LEGADO_SATELITES_NUCLEO);
    n.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let p = &conj.nucleo.pool;
    let sha = "a".repeat(64);
    sqlx::query(
        "INSERT INTO legado_anexos (caminho, tipo, origem, conversa_id, sessao, tamanho, origem_tamanho, \
         origem_mtime_ms, sha256, como, criado_em, atualizado_em) \
         VALUES ('legado/transcricoes/7/s.jsonl', 'transcricao', 'claude/p/s.jsonl', 7, 's', 3, 3, 1, ?1, 'importada', 1, 1)",
    )
    .bind(&sha)
    .execute(p)
    .await?;
    sqlx::query(
        "INSERT INTO legado_envios (id, email, conversa_id, tipo, ref, marca, agente, sessao, texto, mandado_em, criado_em) \
         VALUES (5, 'ana@exemplo.com', 7, 'item', 9, 'm', 'claude', 's', 't', 1, 1)",
    )
    .execute(p)
    .await?;
    for ruim in [
        // Caminho absoluto, tipo fora da lista, sha curto e `como` fora da lista.
        format!(
            "INSERT INTO legado_anexos (caminho, tipo, origem, tamanho, origem_tamanho, origem_mtime_ms, sha256, como, criado_em, atualizado_em) \
             VALUES ('/etc/x', 'anexos', 'x', 1, 1, 1, '{sha}', 'importada', 1, 1)"
        ),
        format!(
            "INSERT INTO legado_anexos (caminho, tipo, origem, tamanho, origem_tamanho, origem_mtime_ms, sha256, como, criado_em, atualizado_em) \
             VALUES ('x', 'outro', 'x', 1, 1, 1, '{sha}', 'importada', 1, 1)"
        ),
        "INSERT INTO legado_anexos (caminho, tipo, origem, tamanho, origem_tamanho, origem_mtime_ms, sha256, como, criado_em, atualizado_em) \
         VALUES ('y', 'anexos', 'y', 1, 1, 1, 'abc', 'importada', 1, 1)"
            .to_owned(),
        format!(
            "INSERT INTO legado_anexos (caminho, tipo, origem, tamanho, origem_tamanho, origem_mtime_ms, sha256, como, criado_em, atualizado_em) \
             VALUES ('z', 'anexos', 'z', 1, 1, 1, '{sha}', 'copiada', 1, 1)"
        ),
        // Mesmo caminho duas vezes.
        format!(
            "INSERT INTO legado_anexos (caminho, tipo, origem, tamanho, origem_tamanho, origem_mtime_ms, sha256, como, criado_em, atualizado_em) \
             VALUES ('legado/transcricoes/7/s.jsonl', 'transcricao', 'w', 1, 1, 1, '{sha}', 'importada', 1, 1)"
        ),
    ] {
        assert!(sqlx::query(&ruim).execute(p).await.is_err(), "{ruim}");
    }
    conferir_esquema_oficial(p, Some(&conj.eventos.pool)).await?;

    // Rebaixado com os satélites já lá: reabrir adota (IF NOT EXISTS) e as linhas ficam.
    sqlx::query(&format!(
        "PRAGMA user_version = {}",
        VERSAO_MIGRACAO_LEGADO_SATELITES_NUCLEO - 1
    ))
    .execute(p)
    .await?;
    conj.fechar().await;
    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let linhas: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM legado_anexos) + (SELECT COUNT(*) FROM legado_envios)",
    )
    .fetch_one(&conj.nucleo.pool)
    .await?;
    assert_eq!(linhas, 2);
    Ok(())
}

#[tokio::test]
async fn migracao_016_indices_eventos_consumo_evitam_full_scan() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let p = &conj.eventos.pool;
    assert_eq!(ler_versao_esquema(p).await?, VERSAO_ESQUEMA_EVENTOS);

    let plano = |sql: &'static str| async move {
        let rows: Vec<(i64, i64, i64, String)> =
            sqlx::query_as(&format!("EXPLAIN QUERY PLAN {sql}"))
                .fetch_all(p)
                .await
                .unwrap();
        rows.into_iter()
            .map(|(_, _, _, det)| det)
            .collect::<Vec<_>>()
            .join(" | ")
    };

    let p_plano = plano(
        "SELECT envelope_json FROM eventos_consumo \
          WHERE sessao_id = 'ses-1' AND nome = 'plano' AND evento_id IS NOT NULL \
          ORDER BY evento_id DESC LIMIT 1",
    )
    .await;
    assert!(
        p_plano.contains("idx_ev_consumo_sessao_nome_ev"),
        "esperava idx_ev_consumo_sessao_nome_ev, veio: {p_plano}"
    );

    let p_ev = plano(
        "SELECT seq_global, evento_id, envelope_json FROM eventos_consumo \
          WHERE sessao_id = 'ses-1' AND evento_id IS NOT NULL AND evento_id > 10 \
          ORDER BY evento_id ASC LIMIT 50",
    )
    .await;
    assert!(
        p_ev.contains("idx_ev_consumo_sessao_ev_cheio")
            || p_ev.contains("idx_ev_consumo_sessao_ev"),
        "esperava índice por sessao_id+evento_id, veio: {p_ev}"
    );

    let p_pessoa = plano(
        "SELECT seq_global, envelope_json FROM eventos_consumo \
          WHERE sessao_id = '' AND pessoa = 'leo' AND seq_global > 1 \
          ORDER BY seq_global ASC LIMIT 50",
    )
    .await;
    assert!(
        p_pessoa.contains("idx_ev_consumo_pessoa_sessao_seq"),
        "esperava idx_ev_consumo_pessoa_sessao_seq, veio: {p_pessoa}"
    );
    Ok(())
}

#[tokio::test]
async fn migracao_120_adiciona_cf_access_token_em_servidores_ssh_preservando_existentes() -> Res {
    let tmp = tempfile::tempdir()?;
    let caminho_nucleo = tmp.path().join("nucleo.db");

    // 1. Sobe banco até a migração 119 e semeia um servidor `cloudflared_access` sem Service Token.
    let ate_119: Vec<_> = MIGRACOES_NUCLEO
        .iter()
        .copied()
        .filter(|m| m.versao <= nucleo_fundacao::esquema::VERSAO_MIGRACAO_S24_SEM_LIMITE_NUCLEO)
        .collect();
    let b119 =
        abrir_banco_com_migracoes(caminho_nucleo.to_str().ok_or("caminho")?, 2, &ate_119).await?;
    assert_eq!(
        ler_versao_esquema(&b119.pool).await?,
        nucleo_fundacao::esquema::VERSAO_MIGRACAO_S24_SEM_LIMITE_NUCLEO
    );
    sqlx::query(
        "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, \
           senha_hash, criado_em, atualizado_em) \
         VALUES ('admin', 'admin@exemplo.com', 'Admin', 'administrador', 'completo', 'ativa', \
           'local', '$argon2id$v=19$m=65536,t=3,p=1$salt$h1', 1700000000, 1700000000)",
    )
    .execute(&b119.pool)
    .await?;
    sqlx::query(
        "INSERT INTO cofres_externos (id, nome, provedor, escopo, dono_pessoa, prioridade, \
           credencial_enc, estado, cofres_visiveis_json, criado_por, criado_em, atualizado_em, etag) \
         VALUES ('cofre_m120', 'Cofre', 'local_hkdf', 'time', NULL, 100, NULL, 'ativo', \
           '[]', 'admin', 1700000000, 1700000000, 'etag_m120')",
    )
    .execute(&b119.pool)
    .await?;
    for (id, nome) in [("chv_ssh_m120", "SSH_M120"), ("chv_cf_m120", "CF_M120")] {
        sqlx::query(
            "INSERT INTO chaves_cofre (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, \
               valor_enc, sufixo_mascarado, servico, finalidade, expira_em, criado_por, criado_em, \
               rotacionado_em, etag) \
             VALUES (?1, ?2, 'time', '_', 'cofre_m120', 'secreto_local', 'v2:enc', '…', \
               'ssh', 'servidor_ssh', NULL, 'admin', 1700000000, 1700000000, ?1)",
        )
        .bind(id)
        .bind(nome)
        .execute(&b119.pool)
        .await?;
    }
    sqlx::query(
        "INSERT INTO servidores_ssh (id, slug, nome, ambiente, estado_conexao, transporte, \
           host, porta, usuario_remoto, hostname_access, origem_chave, chave_cofre_id, \
           chave_publica_openssh, criado_por, criado_em, atualizado_em, etag) \
         VALUES ('srv_m120antigo', 'antigo', 'Antigo', 'producao', 'aguardando_host_key', \
           'cloudflared_access', 'ssh.exemplo.com', 22, 'ops', 'ssh.exemplo.com', \
           'gerada_cofre', 'chv_ssh_m120', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey', \
           'admin', 1700000000, 1700000000, 'etag_m120_1')",
    )
    .execute(&b119.pool)
    .await?;
    b119.pool.close().await;

    // 2. Reabre com todas as migrações (inclui 120): linha antiga preserva-se com NULL.
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let cf_antigo: Option<String> = sqlx::query_scalar(
        "SELECT cf_access_token_cofre_id FROM servidores_ssh WHERE id = 'srv_m120antigo'",
    )
    .fetch_one(&conj.nucleo.pool)
    .await?;
    assert_eq!(cf_antigo, None);

    // 3. Aceita associar Service Token no `cloudflared_access` e barra troca para `direto`.
    sqlx::query(
        "UPDATE servidores_ssh SET cf_access_token_cofre_id = 'chv_cf_m120' WHERE id = 'srv_m120antigo'",
    )
    .execute(&conj.nucleo.pool)
    .await?;
    let err_trg = sqlx::query(
        "UPDATE servidores_ssh SET transporte = 'direto', hostname_access = NULL WHERE id = 'srv_m120antigo'",
    )
    .execute(&conj.nucleo.pool)
    .await
    .err()
    .ok_or("gatilho 120 deveria bloquear transporte != cloudflared_access")?;
    assert!(
        err_trg
            .to_string()
            .contains("servidor.cf_access_token_so_cloudflared")
    );

    Ok(())
}
