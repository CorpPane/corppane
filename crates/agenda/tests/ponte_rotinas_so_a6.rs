//! Testes de integração da ponte `rotinas_so` (shell/gate na VPS) → `agenda_itens` + `agenda_scripts`:
//! - Criação de rotina `agente` com `gate_cmd` ou `script` VPS materializa `agenda_itens`
//!   (`dono_motor = 'novo'`, `ligada = 0`, `suspensa_por = 'manual'`) + `agenda_leases` +
//!   `agenda_scripts` (`estado_aprovacao = 'pendente_n3'`), preservando o gate Nível 3;
//! - Rotinas `agente` sem `gate_cmd` e `script` de PC não entram em `agenda_itens`;
//! - Reconciliação idempotente na partida (`reconciliar_rotinas_so_shell_na_partida`) resgata
//!   rotinas ligadas órfãs (como `so-vigia-corppane`), limpa `rodando_desde` / `rotinas_execucoes`
//!   presos, e ignora propostas `criar` pendentes e legados aposentados desligados;
//! - Proposta `criar` pelo chat só materializa ao aprovar em "Por ti" (`aprovar_proposta`),
//!   `espelhar_ligada_no_a6` nunca liga item com script `pendente_n3`, e `iniciar_disparo` não cai
//!   no buraco negro `via = "roteador"` (`fila/<usuario>/rotina-*.json`) quando o esquema C6 existe;
//! - Editar metadados não executáveis preserva o selo Nível 3; editar `gate_cmd` rebaixa para
//!   `pendente_n3` e pausa `agenda_itens` até nova aprovação Nível 3.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::sync::Arc;

use nucleo_agenda::agendados::{
    AvisoSinoAgenda, FutAgenda, HostAgendados, PedidoItemAgenda, PessoaAgenda,
};
use nucleo_agenda::c6::execucao::EstadoAprovacaoScript;
use nucleo_agenda::c6::redacao::RedatorSegredos;
use nucleo_agenda::c6::repositorio::RepositorioC6;
use nucleo_agenda::rotina_aprovacao::{ChaveAprovacao, OpcoesChaveAprovacao};
use nucleo_agenda::rotinas_so::{
    EntradaAprovarRotina, EntradaCriarRotina, EntradaEditarRotina, EntradaRotinasChat,
    HostRotinasSo, ServicoRotinasSo,
};
use nucleo_arquivos_eventos::eventos::ServicoEventos;
use nucleo_fundacao::esquema::{ConjuntoBancos, abrir_conjunto_bancos};
use sqlx::SqlitePool;

type Res = Result<(), Box<dyn std::error::Error>>;

const T0_S: i64 = 1_800_000_000;
const T0_MS: i64 = T0_S * 1_000;
const EMAIL: &str = "leo@exemplo.com";
const PESSOA: &str = "leo";
const HASH_SENHA_TESTE: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHRlc3RlMTIzNA$aGFzaHRlc3RlMTIzNDU2Nzg5MDEyMzQ1Ng";
const HASH_C3: &str = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";

fn pessoa_tela() -> PessoaAgenda {
    PessoaAgenda {
        email: EMAIL.to_owned(),
        nome: "Leo".to_owned(),
        via: "tela".to_owned(),
        usuario: PESSOA.to_owned(),
        eh_ponte: false,
    }
}

fn pessoa_chat() -> PessoaAgenda {
    PessoaAgenda {
        email: EMAIL.to_owned(),
        nome: "Leo".to_owned(),
        via: "mcp".to_owned(),
        usuario: PESSOA.to_owned(),
        eh_ponte: false,
    }
}

struct HostMinimo {
    raiz_area: String,
}

impl HostAgendados for HostMinimo {
    fn criar_item<'a>(
        &'a self,
        _pessoa: &'a PessoaAgenda,
        pedido: PedidoItemAgenda,
    ) -> FutAgenda<'a, (i64, String)> {
        let texto = pedido.texto;
        Box::pin(async move { Ok((1, texto)) })
    }

    fn avisar_sino(&self, _aviso: AvisoSinoAgenda) {}
}

impl HostRotinasSo for HostMinimo {
    fn criar_item<'a>(
        &'a self,
        pessoa: &'a PessoaAgenda,
        pedido: PedidoItemAgenda,
    ) -> FutAgenda<'a, (i64, String)> {
        HostAgendados::criar_item(self, pessoa, pedido)
    }

    fn pasta_da_area(&self, _area: &str) -> String {
        self.raiz_area.clone()
    }
}

async fn setup(
    prefixo: &str,
) -> Result<
    (
        tempfile::TempDir,
        ConjuntoBancos,
        RepositorioC6,
        ServicoRotinasSo,
    ),
    Box<dyn std::error::Error>,
> {
    let tmp = tempfile::Builder::new().prefix(prefixo).tempdir()?;
    let bancos = abrir_conjunto_bancos(tmp.path()).await?;
    let pool = bancos.nucleo.pool.clone();

    let repo = RepositorioC6::abrir_sobre_esquema_oficial(
        pool.clone(),
        bancos.eventos.pool.clone(),
    )
    .await?;

    sqlx::query(
        "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, \
            senha_hash, usuario_so, uid_so, criado_em, atualizado_em) \
         VALUES (?1, ?2, 'Leo', 'administrador', 'completo', 'ativa', 'local', ?3, NULL, NULL, \
            ?4, ?4)",
    )
    .bind(PESSOA)
    .bind(EMAIL)
    .bind(HASH_SENHA_TESTE)
    .bind(T0_S)
    .execute(&pool)
    .await?;

    sqlx::query(
        "INSERT OR REPLACE INTO pessoas (email, nome, usuario, criado_em, visto_em) \
         VALUES (?1, 'Leo', ?2, ?3, ?3)",
    )
    .bind(EMAIL)
    .bind(PESSOA)
    .bind(T0_MS)
    .execute(&pool)
    .await?;

    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, arquivada, criado_em, atualizado_em, dono_pessoa) \
         VALUES ('trabalho', 'Trabalho', 'trabalho', 0, ?1, ?1, ?2)",
    )
    .bind(T0_S)
    .bind(PESSOA)
    .execute(&pool)
    .await?;

    let host = Arc::new(HostMinimo {
        raiz_area: "/srv/corppane/areas/trabalho".to_owned(),
    });
    let eventos = Arc::new(ServicoEventos::novo(
        pool.clone(),
        bancos.eventos.pool.clone(),
    ));
    let svc = ServicoRotinasSo::novo(
        pool,
        bancos.eventos.pool.clone(),
        Some(eventos),
        tmp.path().join("dados"),
        OpcoesChaveAprovacao::default(),
        host,
    );

    Ok((tmp, bancos, repo, svc))
}

async fn criar_desafio_n3(pool: &SqlitePool, id: &str, acao: &str, hash: &str) -> Res {
    sqlx::query(
        "INSERT INTO auth_desafios (id, tipo, pessoa, acao_codigo, acao_hash_sha256, estado, \
            criado_em, expira_em, consumido_em) \
         VALUES (?1, 'admin_nivel3', ?2, ?3, ?4, 'consumido', ?5, ?5 + 120, ?5)",
    )
    .bind(id)
    .bind(PESSOA)
    .bind(acao)
    .bind(hash)
    .bind(T0_S)
    .execute(pool)
    .await?;
    Ok(())
}

#[tokio::test]
async fn criar_rotina_shell_e_gate_materializa_a6_pendente_n3_e_ignora_sem_shell() -> Res {
    let (_tmp, bancos, _repo, svc) = setup("ponte-a6-criar").await?;
    let pool = &bancos.nucleo.pool;
    let leo = pessoa_tela();

    // 1) Rotina agente com gate_cmd (caso so-vigia-corppane)
    let (id_gate, _, _, _) = svc
        .criar(
            &leo,
            &EntradaCriarRotina {
                slug: Some("so-vigia-corppane".to_owned()),
                nome: "Vigia CorpPane".to_owned(),
                descricao: "Confere commits novos no CorpPane".to_owned(),
                modo: "agente".to_owned(),
                cron: "0 * * * *".to_owned(),
                fuso: Some("America/Sao_Paulo".to_owned()),
                ligada: Some(true),
                teto_min: Some(45),
                cwd: "/srv/corppane/areas/trabalho".to_owned(),
                gate_cmd: "bash scripts/orquestrador-gate.sh vigia-corppane".to_owned(),
                prompt: "Revisar commits".to_owned(),
                area_trabalho: Some("trabalho".to_owned()),
                ..Default::default()
            },
            "trabalho",
            T0_MS,
        )
        .await?;

    let item_gate: (String, String, String, i64, String, Option<String>, i64) = sqlx::query_as(
        "SELECT id, tipo, dono_motor, ligada, suspensa_por, area_id, teto_min \
           FROM agenda_itens WHERE rotina_so_id = ?1",
    )
    .bind(id_gate)
    .fetch_one(pool)
    .await?;
    assert_eq!(item_gate.1, "rotina_agente");
    assert_eq!(item_gate.2, "novo");
    assert_eq!(item_gate.3, 0, "não pode ligar antes do selo N3");
    assert_eq!(item_gate.4, "manual");
    assert_eq!(item_gate.5.as_deref(), Some("trabalho"));
    assert_eq!(item_gate.6, 45);

    let script_gate: (String, String, String, Option<i64>, String, i64) = sqlx::query_as(
        "SELECT modo_exec, comando_shell, cwd_rel, codigo_vazia, estado_aprovacao, length(hash_exec_sha256) \
           FROM agenda_scripts WHERE item_id = ?1",
    )
    .bind(&item_gate.0)
    .fetch_one(pool)
    .await?;
    assert_eq!(script_gate.0, "shell");
    assert_eq!(
        script_gate.1,
        "bash scripts/orquestrador-gate.sh vigia-corppane"
    );
    assert_eq!(script_gate.2, "");
    assert_eq!(script_gate.3, Some(1));
    assert_eq!(script_gate.4, "pendente_n3");
    assert_eq!(script_gate.5, 64);

    let lease_estado: String =
        sqlx::query_scalar("SELECT estado FROM agenda_leases WHERE item_id = ?1")
            .bind(&item_gate.0)
            .fetch_one(pool)
            .await?;
    assert_eq!(lease_estado, "livre");

    // 2) Script VPS com subpasta e teto > 240 (deve limitar teto_min em 240 e extrair cwd_rel)
    let (id_scr, _, _, _) = svc
        .criar(
            &leo,
            &EntradaCriarRotina {
                slug: Some("so-bot-puxador-runner".to_owned()),
                nome: "Puxador runner".to_owned(),
                modo: "script".to_owned(),
                cron: "*/15 * * * *".to_owned(),
                ligada: Some(true),
                teto_min: Some(300),
                cwd: "/srv/corppane/areas/trabalho/scripts".to_owned(),
                comando: "node puxador.mjs".to_owned(),
                executar_em: Some("vps".to_owned()),
                area_trabalho: Some("trabalho".to_owned()),
                ..Default::default()
            },
            "trabalho",
            T0_MS + 1000,
        )
        .await?;

    let item_scr: (String, String, i64, String) = sqlx::query_as(
        "SELECT id, tipo, teto_min, dono_motor FROM agenda_itens WHERE rotina_so_id = ?1",
    )
    .bind(id_scr)
    .fetch_one(pool)
    .await?;
    assert_eq!(item_scr.1, "script");
    assert_eq!(item_scr.2, 240);
    assert_eq!(item_scr.3, "novo");

    let script_scr: (String, String, Option<i64>, String) = sqlx::query_as(
        "SELECT comando_shell, cwd_rel, codigo_vazia, estado_aprovacao \
           FROM agenda_scripts WHERE item_id = ?1",
    )
    .bind(&item_scr.0)
    .fetch_one(pool)
    .await?;
    assert_eq!(script_scr.0, "node puxador.mjs");
    assert_eq!(script_scr.1, "scripts");
    assert_eq!(script_scr.2, None);
    assert_eq!(script_scr.3, "pendente_n3");

    // 3) Agente sem gate_cmd e script de PC NÃO devem materializar em agenda_itens
    let (id_direto, _, _, _) = svc
        .criar(
            &leo,
            &EntradaCriarRotina {
                slug: Some("agente-direto-ok".to_owned()),
                nome: "Agente direto".to_owned(),
                modo: "agente".to_owned(),
                cron: "0 9 * * *".to_owned(),
                prompt: "Fazer resumo".to_owned(),
                area_trabalho: Some("trabalho".to_owned()),
                ..Default::default()
            },
            "trabalho",
            T0_MS + 2000,
        )
        .await?;
    let (id_pc, _, _, _) = svc
        .criar(
            &leo,
            &EntradaCriarRotina {
                slug: Some("script-no-pc".to_owned()),
                nome: "Script PC".to_owned(),
                modo: "script".to_owned(),
                cron: "0 9 * * *".to_owned(),
                comando: "echo pc".to_owned(),
                executar_em: Some("pc".to_owned()),
                area_trabalho: Some("trabalho".to_owned()),
                ..Default::default()
            },
            "trabalho",
            T0_MS + 3000,
        )
        .await?;

    let qtd_fora: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agenda_itens WHERE rotina_so_id IN (?1, ?2)",
    )
    .bind(id_direto)
    .bind(id_pc)
    .fetch_one(pool)
    .await?;
    assert_eq!(qtd_fora, 0);

    bancos.fechar().await;
    Ok(())
}

#[tokio::test]
async fn reconciliacao_na_partida_resgata_ativa_limpa_rodando_e_ignora_legado_e_proposta() -> Res {
    let (_tmp, bancos, repo, _svc) = setup("ponte-a6-reconciliar").await?;
    let pool = &bancos.nucleo.pool;

    // 1) Rotina ligada com gate e execução travada (cenário real do #137 so-vigia-corppane)
    let id_ativa: i64 = sqlx::query_scalar(
        "INSERT INTO rotinas_so \
         (email, slug, nome, descricao, grupo, modo, cron, fuso, ligada, teto_min, cwd, comando, \
          gate_cmd, prompt, executar_em, no_desktop_slug, area_trabalho, rodando_desde, execucao_atual, \
          aprov_por, criado_em, atualizado_em) \
         VALUES (?1, 'so-vigia-corppane', 'Vigia CorpPane', 'Vigia', '', 'agente', '0 * * * *', \
                 'America/Sao_Paulo', 1, 45, '/srv/corppane/areas/trabalho', '', \
                 'bash scripts/orquestrador-gate.sh vigia-corppane', 'Checar', 'vps', '', \
                 'trabalho', ?2, '137xpreso', ?1, ?2, ?2) \
         RETURNING id",
    )
    .bind(EMAIL)
    .bind(T0_MS)
    .fetch_one(pool)
    .await?;

    sqlx::query(
        "INSERT INTO rotinas_execucoes \
         (rotina_id, email, chave, origem, gatilho, estado, inicio, autoridade, cauda_log) \
         VALUES (?1, ?2, '137xpreso', 'cron', '', 'rodando', ?3, 'servidor', '')",
    )
    .bind(id_ativa)
    .bind(EMAIL)
    .bind(T0_MS - 60_000)
    .execute(pool)
    .await?;

    // 2) Proposta criar pendente (ligada = 0, proposta != '')
    let id_prop: i64 = sqlx::query_scalar(
        "INSERT INTO rotinas_so \
         (email, slug, nome, descricao, grupo, modo, cron, fuso, ligada, teto_min, cwd, comando, \
          gate_cmd, prompt, executar_em, no_desktop_slug, area_trabalho, proposta, criado_em, atualizado_em) \
         VALUES (?1, 'so-p0-proposta', 'P0', '', '', 'agente', '0 * * * *', 'UTC', 0, 30, \
                 '/srv/corppane/areas/trabalho', '', 'bash scripts/gate.sh p0', 'P0', 'vps', '', \
                 'trabalho', '{\"tipo\":\"criar\",\"nota\":\"P0\",\"por\":\"leo\",\"em\":1}', ?2, ?2) \
         RETURNING id",
    )
    .bind(EMAIL)
    .bind(T0_MS)
    .fetch_one(pool)
    .await?;

    // 3) Legado aposentado desligado (ligada = 0, proposta = '')
    let id_legado: i64 = sqlx::query_scalar(
        "INSERT INTO rotinas_so \
         (email, slug, nome, descricao, grupo, modo, cron, fuso, ligada, teto_min, cwd, comando, \
          gate_cmd, prompt, executar_em, no_desktop_slug, area_trabalho, criado_em, atualizado_em) \
         VALUES (?1, 'legado-morto', 'Legado', '', '', 'script', '0 3 * * *', 'UTC', 0, 30, \
                 '/srv/corppane/areas/trabalho', 'echo legado', '', '', 'vps', '', 'trabalho', ?2, ?2) \
         RETURNING id",
    )
    .bind(EMAIL)
    .bind(T0_MS)
    .fetch_one(pool)
    .await?;

    let criadas_1 = repo
        .reconciliar_rotinas_so_shell_na_partida(T0_MS + 5_000)
        .await?;
    assert_eq!(criadas_1.len(), 1);

    let (rod_desde, exec_atual): (Option<i64>, String) = sqlx::query_as(
        "SELECT rodando_desde, execucao_atual FROM rotinas_so WHERE id = ?1",
    )
    .bind(id_ativa)
    .fetch_one(pool)
    .await?;
    assert_eq!(rod_desde, None);
    assert_eq!(exec_atual, "");

    let exec_estado: String = sqlx::query_scalar(
        "SELECT estado FROM rotinas_execucoes WHERE rotina_id = ?1 AND chave = '137xpreso'",
    )
    .bind(id_ativa)
    .fetch_one(pool)
    .await?;
    assert_eq!(exec_estado, "cancelada");

    let nao_migradas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agenda_itens WHERE rotina_so_id IN (?1, ?2)",
    )
    .bind(id_prop)
    .bind(id_legado)
    .fetch_one(pool)
    .await?;
    assert_eq!(nao_migradas, 0);

    // Idempotência na segunda execução
    let criadas_2 = repo
        .reconciliar_rotinas_so_shell_na_partida(T0_MS + 10_000)
        .await?;
    assert!(criadas_2.is_empty());

    bancos.fechar().await;
    Ok(())
}

#[tokio::test]
async fn proposta_entra_no_a6_ao_aprovar_espelho_nao_fura_n3_e_bloqueia_via_roteador() -> Res {
    let (tmp, bancos, _repo, svc) = setup("ponte-a6-proposta").await?;
    let pool = &bancos.nucleo.pool;
    let chat = pessoa_chat();
    let leo = pessoa_tela();

    // 1) Propor rotina com gate pelo chat -> fica só em rotinas_so (Por ti)
    let _msg = svc
        .chamar_pelo_chat(
            &chat,
            &EntradaRotinasChat {
                acao: "propor".to_owned(),
                slug: Some("so-bot-clientes-saude".to_owned()),
                nome: Some("Saúde clientes".to_owned()),
                modo: Some("agente".to_owned()),
                cron: Some("0 */6 * * *".to_owned()),
                cwd: Some("/srv/corppane/areas/trabalho".to_owned()),
                gate_cmd: Some("bash scripts/orquestrador-gate.sh bot-clientes-saude".to_owned()),
                prompt: Some("Analisar saúde".to_owned()),
                area_trabalho: Some("trabalho".to_owned()),
                ..Default::default()
            },
            T0_MS,
        )
        .await?;

    let rid: i64 = sqlx::query_scalar(
        "SELECT id FROM rotinas_so WHERE email = ?1 AND slug = 'so-bot-clientes-saude'",
    )
    .bind(EMAIL)
    .fetch_one(pool)
    .await?;

    let antes: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agenda_itens WHERE rotina_so_id = ?1")
            .bind(rid)
            .fetch_one(pool)
            .await?;
    assert_eq!(antes, 0);

    // 2) Aprovar e ligar em "Por ti" -> materializa no A6 como pendente_n3, mantendo ligada=0
    let (ligada_so, _) = svc
        .aprovar_proposta(
            &leo,
            rid,
            &EntradaAprovarRotina {
                ligar: true,
                esperado_atualizado_em: None,
                hash_revisao: None,
            },
            T0_MS + 1_000,
        )
        .await?;
    assert!(ligada_so);

    let (item_id, ligada_a6, susp_a6): (String, i64, String) = sqlx::query_as(
        "SELECT id, ligada, suspensa_por FROM agenda_itens WHERE rotina_so_id = ?1",
    )
    .bind(rid)
    .fetch_one(pool)
    .await?;
    assert_eq!(ligada_a6, 0, "espelho não pode ligar item pendente_n3");
    assert_eq!(susp_a6, "manual");

    // 3) Tentar alternar/ligar novamente também não fura a trava N3
    let _ = svc
        .alternar(&leo, rid, Some(true), T0_MS + 2_000)
        .await?;
    let ligada_apos_alt: i64 =
        sqlx::query_scalar("SELECT ligada FROM agenda_itens WHERE id = ?1")
            .bind(&item_id)
            .fetch_one(pool)
            .await?;
    assert_eq!(ligada_apos_alt, 0);

    // 4) Disparo manual encaminha ao motor novo A6 (503 no stub HostMinimo) e nunca grava
    // rotina-*.json na fila legada morta
    let err = svc
        .disparar_manual(&leo, rid, T0_MS + 3_000)
        .await
        .expect_err("disparo manual de rotina shell em banco C6 deve recusar sem cair na fila legada");
    assert_eq!(err.status, 503);
    let fila_dir = tmp.path().join("dados").join("fila").join(PESSOA);
    let tem_arquivos_fila = fila_dir
        .exists()
        .then(|| fs::read_dir(&fila_dir).ok().map(|d| d.count()).unwrap_or(0))
        .unwrap_or(0);
    assert_eq!(tem_arquivos_fila, 0);

    bancos.fechar().await;
    Ok(())
}

#[tokio::test]
async fn editar_metadados_preserva_selo_n3_e_editar_gate_rebaixa_para_pendente_n3() -> Res {
    let (_tmp, bancos, repo, svc) = setup("ponte-a6-editar").await?;
    let pool = &bancos.nucleo.pool;
    let leo = pessoa_tela();

    let (rid, _, _, _) = svc
        .criar(
            &leo,
            &EntradaCriarRotina {
                slug: Some("vigia-editar".to_owned()),
                nome: "Vigia Editar".to_owned(),
                modo: "agente".to_owned(),
                cron: "0 * * * *".to_owned(),
                ligada: Some(true),
                cwd: "/srv/corppane/areas/trabalho".to_owned(),
                gate_cmd: "bash scripts/orquestrador-gate.sh vigia-v1".to_owned(),
                prompt: "Rodar v1".to_owned(),
                area_trabalho: Some("trabalho".to_owned()),
                ..Default::default()
            },
            "trabalho",
            T0_MS,
        )
        .await?;

    let (item_id, hash_v1): (String, String) = sqlx::query_as(
        "SELECT i.id, s.hash_exec_sha256 \
           FROM agenda_itens i \
           JOIN agenda_scripts s ON s.item_id = i.id \
          WHERE i.rotina_so_id = ?1",
    )
    .bind(rid)
    .fetch_one(pool)
    .await?;

    // Aprovação Nível 3 real
    const DESAFIO_N3_ID: &str = "desafio-ponte-n3-0123456789abcdef0123456789";
    criar_desafio_n3(pool, DESAFIO_N3_ID, "agenda.rotina.aprovar", HASH_C3).await?;
    let chave = ChaveAprovacao::de_bytes([0x42u8; 32]);
    let red = RedatorSegredos::novo();
    let aprovado = repo
        .aprovar_script_nivel3_com_prova(
            &item_id,
            PESSOA,
            DESAFIO_N3_ID,
            HASH_C3,
            &hash_v1,
            &chave,
            T0_S + 10,
            &red,
        )
        .await?;
    assert_eq!(aprovado.estado_aprovacao, EstadoAprovacaoScript::Aprovado);
    let selo_v1 = aprovado.aprov_selo_hmac.clone().unwrap();

    let (lig_ap, susp_ap): (i64, String) =
        sqlx::query_as("SELECT ligada, suspensa_por FROM agenda_itens WHERE id = ?1")
            .bind(&item_id)
            .fetch_one(pool)
            .await?;
    assert_eq!(lig_ap, 1);
    assert_eq!(susp_ap, "");

    // 1) Editar apenas cron e nome: preserva aprovação e selo HMAC intactos
    svc.editar(
        &leo,
        rid,
        &EntradaEditarRotina {
            nome: Some("Vigia Editar v2".to_owned()),
            cron: Some("*/30 * * * *".to_owned()),
            ..Default::default()
        },
        T0_MS + 20_000,
    )
    .await?;

    let (est_meta, selo_meta): (String, Option<String>) = sqlx::query_as(
        "SELECT estado_aprovacao, aprov_selo_hmac FROM agenda_scripts WHERE item_id = ?1",
    )
    .bind(&item_id)
    .fetch_one(pool)
    .await?;
    assert_eq!(est_meta, "aprovado");
    assert_eq!(selo_meta.as_deref(), Some(selo_v1.as_str()));

    let (nome_a6, cron_a6, lig_meta): (String, String, i64) =
        sqlx::query_as("SELECT nome, cron_expr, ligada FROM agenda_itens WHERE id = ?1")
            .bind(&item_id)
            .fetch_one(pool)
            .await?;
    assert_eq!(nome_a6, "Vigia Editar v2");
    assert_eq!(cron_a6, "*/30 * * * *");
    assert_eq!(lig_meta, 1);

    // 2) Editar gate_cmd: rebaixa para pendente_n3, zera selo e pausa agenda_itens
    svc.editar(
        &leo,
        rid,
        &EntradaEditarRotina {
            gate_cmd: Some("bash scripts/orquestrador-gate.sh vigia-v2".to_owned()),
            ..Default::default()
        },
        T0_MS + 30_000,
    )
    .await?;

    let (est_pos, selo_pos, hash_v2, cmd_v2): (String, Option<String>, String, String) =
        sqlx::query_as(
            "SELECT estado_aprovacao, aprov_selo_hmac, hash_exec_sha256, comando_shell \
               FROM agenda_scripts WHERE item_id = ?1",
        )
        .bind(&item_id)
        .fetch_one(pool)
        .await?;
    assert_eq!(est_pos, "pendente_n3");
    assert_eq!(selo_pos, None);
    assert_ne!(hash_v2, hash_v1);
    assert_eq!(cmd_v2, "bash scripts/orquestrador-gate.sh vigia-v2");

    let (lig_pos, susp_pos): (i64, String) =
        sqlx::query_as("SELECT ligada, suspensa_por FROM agenda_itens WHERE id = ?1")
            .bind(&item_id)
            .fetch_one(pool)
            .await?;
    assert_eq!(lig_pos, 0);
    assert_eq!(susp_pos, "manual");

    bancos.fechar().await;
    Ok(())
}

#[tokio::test]
async fn aprovar_script_em_rotina_pausada_preserva_ligada_0_e_suspensa_manual() -> Res {
    let (_tmp, bancos, repo, svc) = setup("ponte-a6-pausada").await?;
    let pool = &bancos.nucleo.pool;
    let leo = pessoa_tela();

    let (rid, _, _, _) = svc
        .criar(
            &leo,
            &EntradaCriarRotina {
                slug: Some("so-melhores-tech-pausada".to_owned()),
                nome: "Melhores Tech".to_owned(),
                modo: "script".to_owned(),
                cron: "7 12 * * *".to_owned(),
                ligada: Some(true),
                cwd: String::new(),
                comando: "node scripts/melhores-tech.mjs".to_owned(),
                executar_em: Some("vps".to_owned()),
                area_trabalho: Some("trabalho".to_owned()),
                ..Default::default()
            },
            "trabalho",
            T0_MS,
        )
        .await?;

    let (item_id, hash_v1): (String, String) = sqlx::query_as(
        "SELECT i.id, s.hash_exec_sha256 \
           FROM agenda_itens i \
           JOIN agenda_scripts s ON s.item_id = i.id \
          WHERE i.rotina_so_id = ?1",
    )
    .bind(rid)
    .fetch_one(pool)
    .await?;

    let chave = ChaveAprovacao::de_bytes([0x42u8; 32]);
    let red = RedatorSegredos::novo();

    // 1) Aprovação inicial com rotina ligada (`rotinas_so.ligada = 1`) liga `agenda_itens`.
    const D1: &str = "desafio-pausa-d1-0123456789abcdef0123456789";
    criar_desafio_n3(pool, D1, "agenda.script.aprovar", HASH_C3).await?;
    let _ = repo
        .aprovar_script_nivel3_com_prova(
            &item_id,
            PESSOA,
            D1,
            HASH_C3,
            &hash_v1,
            &chave,
            T0_S + 10,
            &red,
        )
        .await?;
    let (lig1, susp1): (i64, String) =
        sqlx::query_as("SELECT ligada, suspensa_por FROM agenda_itens WHERE id = ?1")
            .bind(&item_id)
            .fetch_one(pool)
            .await?;
    assert_eq!((lig1, susp1.as_str()), (1, ""));

    // 2) Pausar manualmente via `rotinas_so.alternar(false)`: desliga ambos (`ligada=0`, `manual`).
    let _ = svc
        .alternar(&leo, rid, Some(false), T0_MS + 20_000)
        .await?;
    let rot_lig: i64 = sqlx::query_scalar("SELECT ligada FROM rotinas_so WHERE id = ?1")
        .bind(rid)
        .fetch_one(pool)
        .await?;
    let (lig_p, susp_p): (i64, String) =
        sqlx::query_as("SELECT ligada, suspensa_por FROM agenda_itens WHERE id = ?1")
            .bind(&item_id)
            .fetch_one(pool)
            .await?;
    assert_eq!(rot_lig, 0);
    assert_eq!((lig_p, susp_p.as_str()), (0, "manual"));

    // 3) Regravar proposta e reaprovar com `aprovar_script_nivel3_com_prova` e `aprovar_script_nivel3`:
    //    `rotinas_so.ligada == 0`, então `agenda_itens` DEVE continuar pausado (`0, 'manual'`).
    let script_atual = repo.obter_script(&item_id).await?.unwrap();
    let mut spec = nucleo_agenda::c6::repositorio::NovoScriptC6 {
        item_id: item_id.clone(),
        modo_exec: script_atual.modo_exec,
        executavel: script_atual.executavel,
        args: script_atual.args,
        comando_shell: script_atual.comando_shell,
        cwd_rel: script_atual.cwd_rel,
        env_nao_secreto: script_atual.env_nao_secreto,
        chaves_refs: script_atual.chaves_refs,
        codigo_vazia: script_atual.codigo_vazia,
    };
    spec.env_nao_secreto
        .insert("CORPPANE_AREA_V2".to_owned(), "1".to_owned());
    let prop2 = repo.salvar_proposta_script(&spec, T0_S + 30).await?;
    const D2: &str = "desafio-pausa-d2-0123456789abcdef0123456789";
    criar_desafio_n3(pool, D2, "agenda.script.aprovar", HASH_C3).await?;
    let ap2 = repo
        .aprovar_script_nivel3_com_prova(
            &item_id,
            PESSOA,
            D2,
            HASH_C3,
            &prop2.hash_exec_sha256,
            &chave,
            T0_S + 31,
            &red,
        )
        .await?;
    assert_eq!(ap2.estado_aprovacao, EstadoAprovacaoScript::Aprovado);
    let (lig2, susp2): (i64, String) =
        sqlx::query_as("SELECT ligada, suspensa_por FROM agenda_itens WHERE id = ?1")
            .bind(&item_id)
            .fetch_one(pool)
            .await?;
    assert_eq!(
        (lig2, susp2.as_str()),
        (0, "manual"),
        "aprovar_script_nivel3_com_prova não pode religar rotina pausada"
    );

    // 4) Remover env e reaprovar via `aprovar_script_nivel3`: segue pausada (`0, 'manual'`).
    spec.env_nao_secreto.remove("CORPPANE_AREA_V2");
    let prop3 = repo.salvar_proposta_script(&spec, T0_S + 40).await?;
    const D3: &str = "desafio-pausa-d3-0123456789abcdef0123456789";
    criar_desafio_n3(pool, D3, "agenda.script.aprovar", &prop3.hash_exec_sha256).await?;
    let ap3 = repo
        .aprovar_script_nivel3(&item_id, PESSOA, D3, &chave, T0_S + 41, &red)
        .await?;
    assert_eq!(ap3.estado_aprovacao, EstadoAprovacaoScript::Aprovado);
    let (lig3, susp3): (i64, String) =
        sqlx::query_as("SELECT ligada, suspensa_por FROM agenda_itens WHERE id = ?1")
            .bind(&item_id)
            .fetch_one(pool)
            .await?;
    let rot_lig3: i64 = sqlx::query_scalar("SELECT ligada FROM rotinas_so WHERE id = ?1")
        .bind(rid)
        .fetch_one(pool)
        .await?;
    assert_eq!(
        (lig3, susp3.as_str(), rot_lig3),
        (0, "manual", 0),
        "aprovar_script_nivel3 não pode religar rotina pausada"
    );

    bancos.fechar().await;
    Ok(())
}

#[tokio::test]
async fn sincronizar_preserva_env_chaves_e_area_previa_em_rotina_aprovar_e_alternar() -> Res {
    let (_tmp, bancos, repo, svc) = setup("ponte-a6-preserva-env-chaves").await?;
    let pool = &bancos.nucleo.pool;
    let leo = pessoa_tela();

    let (rid, _, _, _) = svc
        .criar(
            &leo,
            &EntradaCriarRotina {
                slug: Some("so-vigia-saude-chaves".to_owned()),
                nome: "Vigia Saúde".to_owned(),
                modo: "agente".to_owned(),
                cron: "*/15 * * * *".to_owned(),
                ligada: Some(true),
                cwd: String::new(),
                gate_cmd: "bash scripts/orquestrador-gate.sh vigia-saude".to_owned(),
                prompt: "Checar health".to_owned(),
                area_trabalho: Some("trabalho".to_owned()),
                ..Default::default()
            },
            "trabalho",
            T0_MS,
        )
        .await?;

    let item_id: String =
        sqlx::query_scalar("SELECT id FROM agenda_itens WHERE rotina_so_id = ?1")
            .bind(rid)
            .fetch_one(pool)
            .await?;

    // Configura `env_nao_secreto` + `chaves_refs` no C6 e aprova com N3.
    let script_inicial = repo.obter_script(&item_id).await?.unwrap();
    let mut spec = nucleo_agenda::c6::repositorio::NovoScriptC6 {
        item_id: item_id.clone(),
        modo_exec: script_inicial.modo_exec,
        executavel: script_inicial.executavel,
        args: script_inicial.args,
        comando_shell: script_inicial.comando_shell,
        cwd_rel: script_inicial.cwd_rel,
        env_nao_secreto: script_inicial.env_nao_secreto,
        chaves_refs: script_inicial.chaves_refs,
        codigo_vazia: script_inicial.codigo_vazia,
    };
    spec.env_nao_secreto
        .insert("NODE_PATH".to_owned(), "deps/node_modules".to_owned());
    spec.chaves_refs = vec![
        "PAINEL_LEITURA_CLIENT_ID".to_owned(),
        "PAINEL_LEITURA_CLIENT_SECRET".to_owned(),
    ];
    let prop = repo.salvar_proposta_script(&spec, T0_S + 5).await?;

    const D1: &str = "desafio-env-chaves-d1-0123456789abcdef0123456789";
    criar_desafio_n3(pool, D1, "agenda.rotina.aprovar", HASH_C3).await?;
    let chave = ChaveAprovacao::de_bytes([0x42u8; 32]);
    let red = RedatorSegredos::novo();
    let ap1 = repo
        .aprovar_script_nivel3_com_prova(
            &item_id,
            PESSOA,
            D1,
            HASH_C3,
            &prop.hash_exec_sha256,
            &chave,
            T0_S + 10,
            &red,
        )
        .await?;
    assert_eq!(ap1.estado_aprovacao, EstadoAprovacaoScript::Aprovado);
    let selo_v1 = ap1.aprov_selo_hmac.clone().unwrap();

    // 1) `rotina-aprovar` pela tela em rotina já ligada e aprovada com env/chaves:
    //    deve preservar aprovação, selo HMAC, env, chaves e `agenda_itens.ligada = 1`.
    let (lig_so, _) = svc
        .aprovar_proposta(
            &leo,
            rid,
            &EntradaAprovarRotina {
                ligar: true,
                esperado_atualizado_em: None,
                hash_revisao: None,
            },
            T0_MS + 20_000,
        )
        .await?;
    assert!(lig_so);

    let sc_pos_aprovar = repo.obter_script(&item_id).await?.unwrap();
    assert_eq!(
        sc_pos_aprovar.estado_aprovacao,
        EstadoAprovacaoScript::Aprovado,
        "rotina-aprovar não pode derrubar aprovação N3 quando só há env/chaves no C6"
    );
    assert_eq!(sc_pos_aprovar.aprov_selo_hmac.as_deref(), Some(selo_v1.as_str()));
    assert_eq!(
        sc_pos_aprovar.env_nao_secreto.get("NODE_PATH").map(String::as_str),
        Some("deps/node_modules")
    );
    assert_eq!(sc_pos_aprovar.chaves_refs, spec.chaves_refs);
    let (lig_a6, susp_a6): (i64, String) =
        sqlx::query_as("SELECT ligada, suspensa_por FROM agenda_itens WHERE id = ?1")
            .bind(&item_id)
            .fetch_one(pool)
            .await?;
    assert_eq!((lig_a6, susp_a6.as_str()), (1, ""));

    // 2) Pausar e religar via `alternar` também preserva aprovação, env e chaves.
    svc.alternar(&leo, rid, Some(false), T0_MS + 30_000).await?;
    svc.alternar(&leo, rid, Some(true), T0_MS + 40_000).await?;
    let sc_pos_alt = repo.obter_script(&item_id).await?.unwrap();
    assert_eq!(sc_pos_alt.estado_aprovacao, EstadoAprovacaoScript::Aprovado);
    assert_eq!(sc_pos_alt.aprov_selo_hmac.as_deref(), Some(selo_v1.as_str()));
    assert_eq!(sc_pos_alt.chaves_refs, spec.chaves_refs);
    let lig_alt: i64 = sqlx::query_scalar("SELECT ligada FROM agenda_itens WHERE id = ?1")
        .bind(&item_id)
        .fetch_one(pool)
        .await?;
    assert_eq!(lig_alt, 1);

    // 3) Rotina legada com `rotinas_so.area_trabalho = ''` e `agenda_itens.area_id = 'trabalho'`:
    //    sincronizar preserva `area_id = 'trabalho'` e aprovação N3.
    sqlx::query("UPDATE rotinas_so SET area_trabalho = '' WHERE id = ?1")
        .bind(rid)
        .execute(pool)
        .await?;
    svc.aprovar_proposta(
        &leo,
        rid,
        &EntradaAprovarRotina {
            ligar: true,
            esperado_atualizado_em: None,
            hash_revisao: None,
        },
        T0_MS + 50_000,
    )
    .await?;
    let (area_pos, lig_area_pos): (Option<String>, i64) =
        sqlx::query_as("SELECT area_id, ligada FROM agenda_itens WHERE id = ?1")
            .bind(&item_id)
            .fetch_one(pool)
            .await?;
    let sc_area_pos = repo.obter_script(&item_id).await?.unwrap();
    assert_eq!(area_pos.as_deref(), Some("trabalho"));
    assert_eq!(lig_area_pos, 1);
    assert_eq!(sc_area_pos.estado_aprovacao, EstadoAprovacaoScript::Aprovado);
    assert_eq!(sc_area_pos.aprov_selo_hmac.as_deref(), Some(selo_v1.as_str()));

    // 4) Alterar `gate_cmd` continua rebaixando para `pendente_n3` e pausando (C6-09.3),
    //    mas preserva `env_nao_secreto` e `chaves_refs` no registro atualizado.
    svc.editar(
        &leo,
        rid,
        &EntradaEditarRotina {
            gate_cmd: Some("bash scripts/orquestrador-gate.sh vigia-saude-v2".to_owned()),
            ..Default::default()
        },
        T0_MS + 60_000,
    )
    .await?;
    let sc_edit = repo.obter_script(&item_id).await?.unwrap();
    assert_eq!(sc_edit.estado_aprovacao, EstadoAprovacaoScript::PendenteN3);
    assert_eq!(sc_edit.aprov_selo_hmac, None);
    assert_eq!(
        sc_edit.comando_shell,
        "bash scripts/orquestrador-gate.sh vigia-saude-v2"
    );
    assert_eq!(
        sc_edit.env_nao_secreto.get("NODE_PATH").map(String::as_str),
        Some("deps/node_modules"),
        "editar gate_cmd não pode zerar env_nao_secreto"
    );
    assert_eq!(
        sc_edit.chaves_refs, spec.chaves_refs,
        "editar gate_cmd não pode zerar chaves_refs"
    );
    let (lig_edit, susp_edit): (i64, String) =
        sqlx::query_as("SELECT ligada, suspensa_por FROM agenda_itens WHERE id = ?1")
            .bind(&item_id)
            .fetch_one(pool)
            .await?;
    assert_eq!((lig_edit, susp_edit.as_str()), (0, "manual"));

    bancos.fechar().await;
    Ok(())
}
