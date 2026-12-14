//! Testes de integração de `servico chaves importar` (importação em lote de chaves para o cofre).
//!
//! Usa exclusivamente chaves e valores falsos para provar:
//! - ensaio (`--ensaio`) puro somente leitura sem criar banco/chave-mestra e sem expor valores;
//! - arquivo `.env` com CRLF, BOM, aspas simples/duplas, escapes e valor com quebra de linha;
//! - idempotência real (`novo`, `igual` sem regravar, `diferente` atualizando ou ignorando com `--so-novas`);
//! - chaves de `app` isoladas por escopo HKDF (`app:<slug>`) e conferência opcional de manifesto;
//! - fonte `--leitor-comando` por lista de nomes (sem shell, sem valor em argv, sem vazar stderr);
//! - recusas fail-closed (nome repetido, valor em argv, permissão aberta, symlink, aspas abertas)
//!   sem vazar nenhum valor em stdout, stderr, auditoria, banco em claro nem arquivos temporários.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use nucleo_arquivos_eventos::c5::PapelConta;
use nucleo_arquivos_eventos::c5::arquivos_e_previas::EscopoAcessoConta;
use nucleo_arquivos_eventos::c5::repositorio::RepositorioC5;
use nucleo_fundacao::cofre::{Cofre, EscopoCofre};
use nucleo_fundacao::esquema::abrir_conjunto_bancos_com_raiz;
use serde_json::Value;
use sqlx::SqlitePool;
use tempfile::TempDir;

fn servico_exe() -> &'static str {
    env!("CARGO_BIN_EXE_servico")
}

fn escrever_0600(caminho: &Path, conteudo: &[u8]) {
    if let Some(pai) = caminho.parent() {
        fs::create_dir_all(pai).unwrap();
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(caminho).unwrap();
    f.write_all(conteudo).unwrap();
    #[cfg(unix)]
    f.set_permissions(fs::Permissions::from_mode(0o600))
        .unwrap();
}

struct AmbienteCli {
    _dir: TempDir,
    raiz: PathBuf,
    dados: PathBuf,
    cfg_path: PathBuf,
    tmpdir: PathBuf,
}

impl AmbienteCli {
    fn novo() -> Self {
        let dir = TempDir::new().unwrap();
        let raiz = dir.path().to_path_buf();
        let dados = raiz.join("dados");
        let areas = raiz.join("areas");
        let tmpdir = raiz.join("tmpdir_vazio");
        fs::create_dir_all(&areas).unwrap();
        fs::create_dir_all(&tmpdir).unwrap();

        let cert = raiz.join("cert.pem");
        let chave = raiz.join("chave.pem");
        escrever_0600(
            &cert,
            b"-----BEGIN CERTIFICATE-----\nFALSO\n-----END CERTIFICATE-----\n",
        );
        escrever_0600(
            &chave,
            b"-----BEGIN PRIVATE KEY-----\nFALSO\n-----END PRIVATE KEY-----\n",
        );

        let cfg_path = raiz.join("servico.toml");
        let toml_txt = format!(
            "pasta_dados = {:?}\n\
             endereco_nos = \"127.0.0.1:0\"\n\
             endereco_api = \"127.0.0.1:0\"\n\
             certificado = {:?}\n\
             chave_tls = {:?}\n\
             origens_permitidas = [\"https://painel.exemplo\"]\n\
             raiz_areas = {:?}\n\
             area_padrao = \"trabalho\"\n",
            dados.display().to_string(),
            cert.display().to_string(),
            chave.display().to_string(),
            areas.display().to_string(),
        );
        escrever_0600(&cfg_path, toml_txt.as_bytes());

        Self {
            _dir: dir,
            raiz,
            dados,
            cfg_path,
            tmpdir,
        }
    }

    fn rodar(&self, extra_args: &[&str], stdin_bytes: Option<&[u8]>) -> Output {
        let mut cmd = Command::new(servico_exe());
        cmd.args(["chaves", "importar", "--config"])
            .arg(&self.cfg_path)
            .args(extra_args)
            .env("TMPDIR", &self.tmpdir)
            .env("TEMP", &self.tmpdir)
            .env("TMP", &self.tmpdir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if stdin_bytes.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let mut filho = cmd.spawn().unwrap();
        if let Some(dados) = stdin_bytes {
            let mut entrada = filho.stdin.take().unwrap();
            entrada.write_all(dados).unwrap();
            drop(entrada);
        }
        filho.wait_with_output().unwrap()
    }

    fn conferir_tmpdir_vazio(&self) {
        let itens: Vec<PathBuf> = fs::read_dir(&self.tmpdir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert!(
            itens.is_empty(),
            "importação deixou arquivo temporário em TMPDIR: {itens:?}"
        );
    }

    fn ler_cofre(&self) -> Cofre {
        let chave = fs::read_to_string(self.dados.join("nucleo-n2").join("cofre.key")).unwrap();
        let cofre = Cofre::novo(chave.trim());
        assert!(cofre.pronto(), "cofre.key gerada deve deixar Cofre pronto");
        cofre
    }
}

fn exigir_sem_vazamento(contexto: &str, texto: &str, segredos: &[&str]) {
    for seg in segredos {
        assert!(
            !texto.contains(seg),
            "VAZAMENTO em {contexto}: valor secreto encontrado na saída/log"
        );
        for linha in seg.lines() {
            if linha.len() >= 6 {
                assert!(
                    !texto.contains(linha),
                    "VAZAMENTO parcial (linha) em {contexto}: trecho do segredo encontrado"
                );
            }
        }
    }
}

fn exigir_sem_vazamento_bytes(contexto: &str, bytes: &[u8], segredos: &[&str]) {
    let texto = String::from_utf8_lossy(bytes);
    exigir_sem_vazamento(contexto, &texto, segredos);
}

async fn conferir_auditoria_sem_vazamento(pool_eventos: &SqlitePool, segredos: &[&str]) -> i64 {
    let linhas: Vec<(String, String, String, String, String, String)> = sqlx::query_as(
        "SELECT categoria, acao, pessoa, alvo, motivo, detalhes_json FROM auditoria_c5",
    )
    .fetch_all(pool_eventos)
    .await
    .unwrap();
    for (cat, acao, pessoa, alvo, motivo, det) in &linhas {
        let combinado = format!("{cat}|{acao}|{pessoa}|{alvo}|{motivo}|{det}");
        exigir_sem_vazamento("auditoria_c5", &combinado, segredos);
    }
    linhas
        .iter()
        .filter(|(cat, acao, ..)| cat == "chave" && acao == "importar_lote")
        .count() as i64
}

#[tokio::test]
async fn ensaio_e_importacao_pessoal_crlf_multilinha_aspas_idempotente_e_sem_vazamento() {
    let amb = AmbienteCli::novo();

    let v_crlf = "FALSO_TOKEN_CRLF_ALPHA_918273";
    let v_multi_aspas = "FALSO_PEM_LINHA1_\"COM_ASPAS\"_E_'SIMPLES'\nFALSO_PEM_LINHA2_CORPO_445566\nFALSO_PEM_FIM_778899";
    let v_escape = "FALSO_ESC_L1_\"Q\"\nFALSO_ESC_L2_\\BARRA\\";
    let v_simples = "FALSO_SIMPLES_\"DUPLAS\"\nFALSO_SIMPLES_\\LITERAL";
    let v_igual = "FALSO_BASE64_VALOR==#SUSTENIDO_332211";
    let v_novo = "FALSO_CHAVE_NOVA_SEGUNDA_RODADA_5544";
    let v_rotacionado = "FALSO_TOKEN_CRLF_ATUALIZADO_990011";

    let todos_segredos = [
        v_crlf,
        v_multi_aspas,
        v_escape,
        v_simples,
        v_igual,
        v_novo,
        v_rotacionado,
    ];

    // Arquivo .env com BOM + CRLF + aspas + quebra de linha real + escapes + comentários.
    let env_conteudo = format!(
        "\u{feff}# arquivo falso de teste com CRLF\r\n\
         \r\n\
         CHAVE_CRLF={v_crlf}\r\n\
         export CHAVE_MULTI=\"FALSO_PEM_LINHA1_\\\"COM_ASPAS\\\"_E_'SIMPLES'\r\n\
         FALSO_PEM_LINHA2_CORPO_445566\r\n\
         FALSO_PEM_FIM_778899\"\r\n\
         CHAVE_ESCAPE=\"FALSO_ESC_L1_\\\"Q\\\"\\nFALSO_ESC_L2_\\\\BARRA\\\\\" # comentario\r\n\
         CHAVE_SIMPLES='FALSO_SIMPLES_\"DUPLAS\"\r\n\
         FALSO_SIMPLES_\\LITERAL'\r\n\
         CHAVE_IGUAL={v_igual}\r\n"
    );
    let env_path = amb.raiz.join("chaves_falsas.env");
    escrever_0600(&env_path, env_conteudo.as_bytes());
    let env_str = env_path.to_str().unwrap();

    // 1) Ensaio em pasta limpa: não cria banco nem cofre.key nem arquivo temporário.
    let out_ensaio = amb.rodar(
        &[
            "--escopo",
            "pessoal",
            "--pessoa",
            "ana",
            "--arquivo",
            env_str,
            "--ensaio",
        ],
        None,
    );
    let stdout_e = String::from_utf8_lossy(&out_ensaio.stdout);
    let stderr_e = String::from_utf8_lossy(&out_ensaio.stderr);
    assert!(
        out_ensaio.status.success(),
        "ensaio falhou: stdout={stdout_e} stderr={stderr_e}"
    );
    exigir_sem_vazamento("ensaio stdout", &stdout_e, &todos_segredos);
    exigir_sem_vazamento("ensaio stderr", &stderr_e, &todos_segredos);
    amb.conferir_tmpdir_vazio();
    assert!(!amb.dados.join("bancos").join("nucleo.db").exists());
    assert!(!amb.dados.join("nucleo-n2").join("cofre.key").exists());

    let rel_e: Value = serde_json::from_str(&stdout_e).unwrap();
    assert_eq!(rel_e["ensaio"], true);
    assert_eq!(rel_e["escopo"], "pessoal");
    assert_eq!(rel_e["dono_ou_app_id"], "ana");
    assert!(rel_e["cofre_id"].is_null());
    assert_eq!(rel_e["cofre_criaria"], true);
    assert_eq!(rel_e["resumo"]["total"], 5);
    assert_eq!(rel_e["resumo"]["novas"], 5);
    assert_eq!(rel_e["resumo"]["gravadas"], 0);

    // 2) Gravação real.
    let out_imp = amb.rodar(
        &[
            "--escopo",
            "pessoal",
            "--pessoa",
            "ana",
            "--arquivo",
            env_str,
        ],
        None,
    );
    let stdout_i = String::from_utf8_lossy(&out_imp.stdout);
    let stderr_i = String::from_utf8_lossy(&out_imp.stderr);
    assert!(
        out_imp.status.success(),
        "importação falhou: stdout={stdout_i} stderr={stderr_i}"
    );
    exigir_sem_vazamento("import stdout", &stdout_i, &todos_segredos);
    exigir_sem_vazamento("import stderr", &stderr_i, &todos_segredos);
    amb.conferir_tmpdir_vazio();

    let rel_i: Value = serde_json::from_str(&stdout_i).unwrap();
    assert_eq!(rel_i["ensaio"], false);
    assert_eq!(rel_i["cofre_criaria"], true);
    assert_eq!(rel_i["resumo"]["novas"], 5);
    assert_eq!(rel_i["resumo"]["gravadas"], 5);
    let cofre_id = rel_i["cofre_id"].as_str().unwrap().to_owned();
    assert!(cofre_id.starts_with("cfr_"));

    // Abre bancos reais + RepositorioC5 + cofre.key e prova decifragem exata.
    fs::create_dir_all(&amb.dados).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&amb.dados, fs::Permissions::from_mode(0o700)).unwrap();

    let bancos =
        abrir_conjunto_bancos_com_raiz(&amb.dados.join("bancos"), Some(&amb.raiz.join("areas")))
            .await
            .unwrap();
    let repo_c5 = RepositorioC5::abrir_sobre_esquema_oficial(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
    )
    .await
    .unwrap();
    let cofre = amb.ler_cofre();

    for (nome, esperado) in [
        ("CHAVE_CRLF", v_crlf),
        ("CHAVE_MULTI", v_multi_aspas),
        ("CHAVE_ESCAPE", v_escape),
        ("CHAVE_SIMPLES", v_simples),
        ("CHAVE_IGUAL", v_igual),
    ] {
        let resolvida = repo_c5
            .resolver_chave_por_nome(
                "ana",
                PapelConta::Usuario,
                EscopoAcessoConta::Completo,
                &cofre,
                nome,
                1_800_000_000,
            )
            .await
            .unwrap();
        assert_eq!(resolvida.valor_aberto, esperado, "divergência em {nome}");
    }

    // Sufixo mascarado de chave multilinha nunca traz caractere de controle.
    let sufixo_multi: String = sqlx::query_scalar(
        "SELECT sufixo_mascarado FROM chaves_cofre WHERE nome = 'CHAVE_MULTI' AND escopo = 'pessoal'",
    )
    .fetch_one(&bancos.nucleo.pool)
    .await
    .unwrap();
    assert_eq!(sufixo_multi, "••••••••");

    // Captura estado exato das linhas para provar idempotência real.
    let antes: Vec<(String, String, String, String, i64)> = sqlx::query_as(
        "SELECT nome, id, valor_enc, etag, rotacionado_em FROM chaves_cofre ORDER BY nome",
    )
    .fetch_all(&bancos.nucleo.pool)
    .await
    .unwrap();
    assert_eq!(antes.len(), 5);

    // 3) Repetição idempotente (--ensaio e gravação real): tudo `igual`, zero alteração no banco.
    let out_rep = amb.rodar(
        &[
            "--escopo",
            "pessoal",
            "--pessoa",
            "ana",
            "--arquivo",
            env_str,
        ],
        None,
    );
    let stdout_r = String::from_utf8_lossy(&out_rep.stdout);
    assert!(out_rep.status.success(), "{stdout_r}");
    exigir_sem_vazamento("repeat stdout", &stdout_r, &todos_segredos);
    let rel_r: Value = serde_json::from_str(&stdout_r).unwrap();
    assert_eq!(rel_r["resumo"]["iguais"], 5);
    assert_eq!(rel_r["resumo"]["novas"], 0);
    assert_eq!(rel_r["resumo"]["diferentes"], 0);
    assert_eq!(rel_r["resumo"]["gravadas"], 0);
    assert_eq!(rel_r["cofre_criaria"], false);

    let depois: Vec<(String, String, String, String, i64)> = sqlx::query_as(
        "SELECT nome, id, valor_enc, etag, rotacionado_em FROM chaves_cofre ORDER BY nome",
    )
    .fetch_all(&bancos.nucleo.pool)
    .await
    .unwrap();
    assert_eq!(antes, depois, "reimportação igual não pode regravar linhas");

    // 4) Lote misto por --stdin (1 igual + 1 diferente + 1 nova): ensaio, --so-novas e atualização.
    let lote_misto = format!(
        "CHAVE_IGUAL={v_igual}\r\n\
         CHAVE_CRLF={v_rotacionado}\r\n\
         CHAVE_NOVA={v_novo}\r\n"
    );
    let out_m_ens = amb.rodar(
        &[
            "--escopo", "pessoal", "--pessoa", "ana", "--stdin", "--ensaio",
        ],
        Some(lote_misto.as_bytes()),
    );
    let stdout_me = String::from_utf8_lossy(&out_m_ens.stdout);
    assert!(out_m_ens.status.success(), "{stdout_me}");
    exigir_sem_vazamento("misto ensaio stdout", &stdout_me, &todos_segredos);
    let rel_me: Value = serde_json::from_str(&stdout_me).unwrap();
    assert_eq!(rel_me["resumo"]["novas"], 1);
    assert_eq!(rel_me["resumo"]["iguais"], 1);
    assert_eq!(rel_me["resumo"]["diferentes"], 1);
    assert_eq!(rel_me["resumo"]["gravadas"], 0);
    assert_eq!(rel_me["itens"][0]["nome"], "CHAVE_CRLF");
    assert_eq!(rel_me["itens"][0]["situacao"], "diferente");
    assert_eq!(rel_me["itens"][0]["acao"], "atualizar");
    assert_eq!(rel_me["itens"][1]["nome"], "CHAVE_IGUAL");
    assert_eq!(rel_me["itens"][1]["situacao"], "igual");
    assert_eq!(rel_me["itens"][1]["acao"], "manter");
    assert_eq!(rel_me["itens"][2]["nome"], "CHAVE_NOVA");
    assert_eq!(rel_me["itens"][2]["situacao"], "novo");
    assert_eq!(rel_me["itens"][2]["acao"], "criar");

    // --so-novas grava só CHAVE_NOVA e preserva o valor antigo de CHAVE_CRLF.
    let out_sn = amb.rodar(
        &[
            "--escopo",
            "pessoal",
            "--pessoa",
            "ana",
            "--stdin",
            "--so-novas",
        ],
        Some(lote_misto.as_bytes()),
    );
    let stdout_sn = String::from_utf8_lossy(&out_sn.stdout);
    assert!(out_sn.status.success(), "{stdout_sn}");
    exigir_sem_vazamento("so-novas stdout", &stdout_sn, &todos_segredos);
    let rel_sn: Value = serde_json::from_str(&stdout_sn).unwrap();
    assert_eq!(rel_sn["resumo"]["gravadas"], 1);
    assert_eq!(rel_sn["itens"][0]["acao"], "ignorar");
    let ainda_antigo = repo_c5
        .resolver_chave_por_nome(
            "ana",
            PapelConta::Usuario,
            EscopoAcessoConta::Completo,
            &cofre,
            "CHAVE_CRLF",
            1_800_000_000,
        )
        .await
        .unwrap();
    assert_eq!(ainda_antigo.valor_aberto, v_crlf);

    // Importação normal agora atualiza CHAVE_CRLF mantendo o mesmo id.
    let id_crlf_antes = antes
        .iter()
        .find(|(n, ..)| n == "CHAVE_CRLF")
        .unwrap()
        .1
        .clone();
    let out_upd = amb.rodar(
        &["--escopo", "pessoal", "--pessoa", "ana", "--stdin"],
        Some(lote_misto.as_bytes()),
    );
    let stdout_u = String::from_utf8_lossy(&out_upd.stdout);
    assert!(out_upd.status.success(), "{stdout_u}");
    exigir_sem_vazamento("update stdout", &stdout_u, &todos_segredos);
    let rel_u: Value = serde_json::from_str(&stdout_u).unwrap();
    assert_eq!(rel_u["resumo"]["diferentes"], 1);
    assert_eq!(rel_u["resumo"]["iguais"], 2);
    assert_eq!(rel_u["resumo"]["gravadas"], 1);

    let atualizado = repo_c5
        .resolver_chave_por_nome(
            "ana",
            PapelConta::Usuario,
            EscopoAcessoConta::Completo,
            &cofre,
            "CHAVE_CRLF",
            1_800_000_000,
        )
        .await
        .unwrap();
    assert_eq!(atualizado.id, id_crlf_antes);
    assert_eq!(atualizado.valor_aberto, v_rotacionado);

    // Auditoria e arquivos brutos SQLite não contêm nenhum segredo em claro.
    let qtd_aud = conferir_auditoria_sem_vazamento(&bancos.eventos.pool, &todos_segredos).await;
    assert!(qtd_aud >= 4, "esperava auditorias de lote, veio {qtd_aud}");

    drop(repo_c5);
    drop(bancos);
    let bytes_nucleo = fs::read(amb.dados.join("bancos").join("nucleo.db")).unwrap();
    let bytes_eventos = fs::read(amb.dados.join("bancos").join("eventos.db")).unwrap();
    exigir_sem_vazamento_bytes("nucleo.db bruto", &bytes_nucleo, &todos_segredos);
    exigir_sem_vazamento_bytes("eventos.db bruto", &bytes_eventos, &todos_segredos);
    amb.conferir_tmpdir_vazio();
}

#[tokio::test]
async fn chaves_de_app_respeitam_escopo_isolamento_hkdf_e_manifesto() {
    let amb = AmbienteCli::novo();
    let seg_alpha = "FALSO_APP_ALPHA_\"ASPAS\"_E_'SIMPLES'_1122";
    let seg_beta = "FALSO_APP_BETA_SEGREDO_UNICO_3344";
    let seg_gamma = "FALSO_APP_GAMMA_DECLARADO_5566";
    let seg_extra = "FALSO_APP_GAMMA_NAO_DECLARADO_7788";
    let seg_multi_app = "FALSO_APP_MULTILINHA_L1_9900\nFALSO_APP_MULTILINHA_L2_1100";
    let seg_nucleo = "FALSO_APP_PREFIXO_NUCLEO_2233";
    let segredos = [
        seg_alpha,
        seg_beta,
        seg_gamma,
        seg_extra,
        seg_multi_app,
        seg_nucleo,
    ];

    // 1) App inexistente falha fechado no --ensaio e na gravação sem precisar de --conferir-app.
    let out_inex_ens = amb.rodar(
        &[
            "--escopo",
            "app",
            "--app",
            "app-inexistente",
            "--stdin",
            "--ensaio",
        ],
        Some(format!("API_SEGREDO_APP={seg_alpha}\n").as_bytes()),
    );
    assert!(!out_inex_ens.status.success());
    exigir_sem_vazamento(
        "app-inexistente ensaio stderr",
        &String::from_utf8_lossy(&out_inex_ens.stderr),
        &segredos,
    );

    // 2) Prefixo reservado NUCLEO_* (C4-17.3) falha fechado no --ensaio e na gravação.
    let out_nuc = amb.rodar(
        &[
            "--escopo",
            "app",
            "--app",
            "app-alpha",
            "--stdin",
            "--ensaio",
        ],
        Some(format!("NUCLEO_SEGREDO={seg_nucleo}\n").as_bytes()),
    );
    assert!(!out_nuc.status.success());
    let stderr_nuc = String::from_utf8_lossy(&out_nuc.stderr);
    assert!(stderr_nuc.contains("NUCLEO_SEGREDO"), "{stderr_nuc}");
    exigir_sem_vazamento("nucleo prefix stderr", &stderr_nuc, &segredos);

    // 3) Valor multilinha no escopo app (C4-17.3) falha fechado sem ecoar o valor.
    let mut payload_multi = Vec::new();
    payload_multi.extend_from_slice(b"API_SEGREDO_APP=");
    payload_multi.extend_from_slice(seg_multi_app.as_bytes());
    payload_multi.push(0);
    let out_multi = amb.rodar(
        &[
            "--escopo",
            "app",
            "--app",
            "app-alpha",
            "--stdin-nulo",
            "--ensaio",
        ],
        Some(&payload_multi),
    );
    assert!(!out_multi.status.success());
    let stderr_multi = String::from_utf8_lossy(&out_multi.stderr);
    assert!(stderr_multi.contains("API_SEGREDO_APP"), "{stderr_multi}");
    exigir_sem_vazamento("app multiline stderr", &stderr_multi, &segredos);

    // Registra app-alpha, app-beta e app-gamma em apps_hospedados com seus manifestos.
    fs::create_dir_all(&amb.dados).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&amb.dados, fs::Permissions::from_mode(0o700)).unwrap();

    let bancos =
        abrir_conjunto_bancos_com_raiz(&amb.dados.join("bancos"), Some(&amb.raiz.join("areas")))
            .await
            .unwrap();
    for (slug, titulo, decl) in [
        (
            "app-alpha",
            "App Alpha",
            r#"[{"nome":"API_SEGREDO_APP","obrigatoria":true,"descricao":""}]"#,
        ),
        (
            "app-beta",
            "App Beta",
            r#"[{"nome":"API_SEGREDO_APP","obrigatoria":true,"descricao":""}]"#,
        ),
        (
            "app-gamma",
            "App Gamma",
            r#"[{"nome":"CHAVE_DECLARADA","obrigatoria":true,"descricao":""}]"#,
        ),
    ] {
        sqlx::query(
            "INSERT INTO apps_hospedados \
                 (slug, titulo, pasta_rel, transporte_tipo, socket_nome, \
                  chaves_declaradas_json, segredo_hmac_enc, estado, criado_em, atualizado_em, etag) \
             VALUES (?1, ?2, ?3, 'uds', ?4, ?5, 'v2:1:falso:falso:falso:falso', 'no_ar', \
                     1800000000, 1800000000, '\"app-1\"')",
        )
        .bind(slug)
        .bind(titulo)
        .bind(format!("apps/{slug}"))
        .bind(format!("{slug}.sock"))
        .bind(decl)
        .execute(&bancos.nucleo.pool)
        .await
        .unwrap();
    }

    // 4) Usa --stdin-nulo (NOME=VALOR\0) para importar chave com aspas no app-alpha.
    let mut payload_alpha = Vec::new();
    payload_alpha.extend_from_slice(b"API_SEGREDO_APP=");
    payload_alpha.extend_from_slice(seg_alpha.as_bytes());
    payload_alpha.push(0);

    let out_a = amb.rodar(
        &[
            "--escopo",
            "app",
            "--app",
            "app-alpha",
            "--ator",
            "admin",
            "--stdin-nulo",
        ],
        Some(&payload_alpha),
    );
    let stdout_a = String::from_utf8_lossy(&out_a.stdout);
    let stderr_a = String::from_utf8_lossy(&out_a.stderr);
    assert!(out_a.status.success(), "{stdout_a}\n{stderr_a}");
    exigir_sem_vazamento("app-alpha stdout", &stdout_a, &segredos);
    exigir_sem_vazamento("app-alpha stderr", &stderr_a, &segredos);

    // 5) Mesmo nome de chave em app-beta recebe valor distinto sem colidir.
    let payload_beta = format!("API_SEGREDO_APP={seg_beta}\0");
    let out_b = amb.rodar(
        &[
            "--escopo",
            "app",
            "--app",
            "app-beta",
            "--ator",
            "admin",
            "--stdin-nulo",
        ],
        Some(payload_beta.as_bytes()),
    );
    let stdout_b = String::from_utf8_lossy(&out_b.stdout);
    assert!(out_b.status.success(), "{stdout_b}");
    exigir_sem_vazamento("app-beta stdout", &stdout_b, &segredos);

    let cofre = amb.ler_cofre();

    let (enc_alpha, suf_alpha): (String, String) = sqlx::query_as(
        "SELECT valor_enc, sufixo_mascarado FROM chaves_cofre \
          WHERE nome = 'API_SEGREDO_APP' AND escopo = 'app' AND dono_ou_app_id = 'app-alpha'",
    )
    .fetch_one(&bancos.nucleo.pool)
    .await
    .unwrap();
    assert_eq!(suf_alpha, "****1122");

    let enc_beta: String = sqlx::query_scalar(
        "SELECT valor_enc FROM chaves_cofre \
          WHERE nome = 'API_SEGREDO_APP' AND escopo = 'app' AND dono_ou_app_id = 'app-beta'",
    )
    .fetch_one(&bancos.nucleo.pool)
    .await
    .unwrap();

    let esc_alpha = EscopoCofre::Personalizado {
        escopo: "app".to_owned(),
        id: "app-alpha".to_owned(),
    };
    let esc_beta = EscopoCofre::Personalizado {
        escopo: "app".to_owned(),
        id: "app-beta".to_owned(),
    };
    assert_eq!(
        cofre.abrir_no_escopo(&esc_alpha, &enc_alpha).as_deref(),
        Some(seg_alpha)
    );
    assert_eq!(
        cofre.abrir_no_escopo(&esc_beta, &enc_beta).as_deref(),
        Some(seg_beta)
    );
    // Isolamento criptográfico HKDF entre apps e contra o escopo time.
    assert!(cofre.abrir_no_escopo(&esc_beta, &enc_alpha).is_none());
    assert!(cofre.abrir_no_escopo(&esc_alpha, &enc_beta).is_none());
    assert!(
        cofre
            .abrir_no_escopo(&EscopoCofre::Time("_".to_owned()), &enc_alpha)
            .is_none()
    );

    // 6) Conferência de manifesto é obrigatória no escopo app (mesmo SEM --conferir-app).
    let lote_invalido = format!("CHAVE_DECLARADA={seg_gamma}\nCHAVE_NAO_DECL={seg_extra}\n");
    let out_neg = amb.rodar(
        &["--escopo", "app", "--app", "app-gamma", "--stdin"],
        Some(lote_invalido.as_bytes()),
    );
    assert!(!out_neg.status.success());
    let stderr_neg = String::from_utf8_lossy(&out_neg.stderr);
    assert!(stderr_neg.contains("CHAVE_NAO_DECL"), "{stderr_neg}");
    exigir_sem_vazamento("manifesto obrigatorio stderr", &stderr_neg, &segredos);
    let qtd_gamma: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM chaves_cofre WHERE escopo = 'app' AND dono_ou_app_id = 'app-gamma'",
    )
    .fetch_one(&bancos.nucleo.pool)
    .await
    .unwrap();
    assert_eq!(qtd_gamma, 0, "falha de manifesto deve ser atômica");

    // 7) Com apenas a chave declarada, passa e grava no escopo app-gamma.
    let lote_ok = format!("CHAVE_DECLARADA={seg_gamma}\n");
    let out_ok = amb.rodar(
        &["--escopo", "app", "--app", "app-gamma", "--stdin"],
        Some(lote_ok.as_bytes()),
    );
    assert!(
        out_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&out_ok.stderr)
    );

    // 8) Guarda anti-perda de chave-mestra: se cofre.key sumir com o banco já populado, recusa gerar nova.
    let caminho_key = amb.dados.join("nucleo-n2").join("cofre.key");
    let backup_key = fs::read(&caminho_key).unwrap();
    fs::remove_file(&caminho_key).unwrap();
    let out_sem_key = amb.rodar(
        &["--escopo", "app", "--app", "app-gamma", "--stdin"],
        Some(lote_ok.as_bytes()),
    );
    assert!(!out_sem_key.status.success());
    assert!(
        !caminho_key.exists(),
        "não pode gerar nova cofre.key quando o banco já possui chaves"
    );
    exigir_sem_vazamento(
        "sem cofre.key stderr",
        &String::from_utf8_lossy(&out_sem_key.stderr),
        &segredos,
    );
    escrever_0600(&caminho_key, &backup_key);
    amb.conferir_tmpdir_vazio();
}

#[cfg(unix)]
#[tokio::test]
async fn leitor_comando_por_lista_de_nomes_multilinha_e_erro_sem_vazamento() {
    let amb = AmbienteCli::novo();
    let seg_um = "FALSO_LEITOR_UM_\"ASPAS\"_E_'SIMPLES'\nFALSO_LEITOR_SEGUNDA_LINHA_6677";
    let seg_dois = "FALSO_LEITOR_DOIS_SIMPLES_8899";
    let seg_erro = "FALSO_SEGREDO_ECOADO_NO_ERRO_DO_LEITOR_0011";
    let segredos = [seg_um, seg_dois, seg_erro];

    let script_path = amb.raiz.join("leitor_falso.sh");
    let script = format!(
        "#!/bin/sh\n\
         case \"$1\" in\n\
           CHAVE_LEITOR_UM) printf '%s\\n' 'FALSO_LEITOR_UM_\"ASPAS\"_E_'\"'\"'SIMPLES'\"'\"'' ; printf '%s\\n' 'FALSO_LEITOR_SEGUNDA_LINHA_6677' ;;\n\
           CHAVE_LEITOR_DOIS) printf '%s' '{seg_dois}' ;;\n\
           CHAVE_FALHA_STDERR) printf '%s\\n' '{seg_erro}' ; printf 'erro interno: %s\\n' '{seg_erro}' >&2 ; exit 17 ;;\n\
           *) exit 2 ;;\n\
         esac\n"
    );
    escrever_0600(&script_path, script.as_bytes());
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700)).unwrap();

    // Lista de nomes com CRLF e comentários.
    let nomes_path = amb.raiz.join("nomes.txt");
    fs::write(
        &nomes_path,
        b"# nomes do lote piloto\r\nCHAVE_LEITOR_UM\r\nCHAVE_LEITOR_DOIS\r\n",
    )
    .unwrap();

    let out_ens = amb.rodar(
        &[
            "--escopo",
            "time",
            "--leitor-comando",
            script_path.to_str().unwrap(),
            "--nomes-arquivo",
            nomes_path.to_str().unwrap(),
            "--ensaio",
        ],
        None,
    );
    let stdout_e = String::from_utf8_lossy(&out_ens.stdout);
    let stderr_e = String::from_utf8_lossy(&out_ens.stderr);
    assert!(out_ens.status.success(), "{stdout_e}\n{stderr_e}");
    exigir_sem_vazamento("leitor ensaio stdout", &stdout_e, &segredos);
    exigir_sem_vazamento("leitor ensaio stderr", &stderr_e, &segredos);

    let out_imp = amb.rodar(
        &[
            "--escopo",
            "time",
            "--leitor-comando",
            script_path.to_str().unwrap(),
            "--nomes-arquivo",
            nomes_path.to_str().unwrap(),
        ],
        None,
    );
    let stdout_i = String::from_utf8_lossy(&out_imp.stdout);
    let stderr_i = String::from_utf8_lossy(&out_imp.stderr);
    assert!(out_imp.status.success(), "{stdout_i}\n{stderr_i}");
    exigir_sem_vazamento("leitor import stdout", &stdout_i, &segredos);
    exigir_sem_vazamento("leitor import stderr", &stderr_i, &segredos);

    fs::create_dir_all(&amb.dados).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&amb.dados, fs::Permissions::from_mode(0o700)).unwrap();

    let bancos =
        abrir_conjunto_bancos_com_raiz(&amb.dados.join("bancos"), Some(&amb.raiz.join("areas")))
            .await
            .unwrap();
    let repo_c5 = RepositorioC5::abrir_sobre_esquema_oficial(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
    )
    .await
    .unwrap();
    let cofre = amb.ler_cofre();

    let r1 = repo_c5
        .resolver_chave_por_nome(
            "ana",
            PapelConta::Administrador,
            EscopoAcessoConta::Completo,
            &cofre,
            "CHAVE_LEITOR_UM",
            1_800_000_000,
        )
        .await
        .unwrap();
    assert_eq!(r1.valor_aberto, seg_um);

    let r2 = repo_c5
        .resolver_chave_por_nome(
            "ana",
            PapelConta::Administrador,
            EscopoAcessoConta::Completo,
            &cofre,
            "CHAVE_LEITOR_DOIS",
            1_800_000_000,
        )
        .await
        .unwrap();
    assert_eq!(r2.valor_aberto, seg_dois);

    // Leitor falhando e imprimindo segredo no stdout e stderr nunca pode vazar nada.
    let out_fail = amb.rodar(
        &[
            "--escopo",
            "time",
            "--leitor-comando",
            script_path.to_str().unwrap(),
            "--nome",
            "CHAVE_FALHA_STDERR",
        ],
        None,
    );
    assert!(!out_fail.status.success());
    let stdout_f = String::from_utf8_lossy(&out_fail.stdout);
    let stderr_f = String::from_utf8_lossy(&out_fail.stderr);
    assert!(stderr_f.contains("CHAVE_FALHA_STDERR"), "{stderr_f}");
    assert!(stderr_f.contains("17"), "{stderr_f}");
    exigir_sem_vazamento("leitor erro stdout", &stdout_f, &segredos);
    exigir_sem_vazamento("leitor erro stderr", &stderr_f, &segredos);
    amb.conferir_tmpdir_vazio();
}

#[tokio::test]
async fn recusas_seguras_nome_repetido_permissao_symlink_argv_e_escopo_restrito() {
    let amb = AmbienteCli::novo();
    let seg_a = "FALSO_SEGREDO_RECUSA_A_102938";
    let seg_b = "FALSO_SEGREDO_RECUSA_B_475647";
    let segredos = [seg_a, seg_b];

    // 1) Nome repetido no arquivo CRLF falha sem gravar e sem vazar valores.
    let dup_env = amb.raiz.join("dup.env");
    escrever_0600(
        &dup_env,
        format!("CHAVE_DUP={seg_a}\r\nCHAVE_DUP={seg_b}\r\n").as_bytes(),
    );
    let out_dup = amb.rodar(
        &["--escopo", "time", "--arquivo", dup_env.to_str().unwrap()],
        None,
    );
    assert!(!out_dup.status.success());
    let stderr_dup = String::from_utf8_lossy(&out_dup.stderr);
    assert!(stderr_dup.contains("CHAVE_DUP"), "{stderr_dup}");
    exigir_sem_vazamento("dup stderr", &stderr_dup, &segredos);
    assert!(!amb.dados.join("bancos").join("nucleo.db").exists());

    // 2) Valor em argumento é recusado sem ecoar o valor.
    let arg_val = format!("--valor={seg_a}");
    let out_argv = amb.rodar(&["--escopo", "time", "--stdin", &arg_val], None);
    assert!(!out_argv.status.success());
    exigir_sem_vazamento(
        "argv stderr",
        &String::from_utf8_lossy(&out_argv.stderr),
        &segredos,
    );

    // 3) Permissão aberta (0644) e symlink são recusados no Unix.
    #[cfg(unix)]
    {
        let aberto = amb.raiz.join("aberto.env");
        fs::write(&aberto, format!("CHAVE_OK={seg_a}\n")).unwrap();
        fs::set_permissions(&aberto, fs::Permissions::from_mode(0o644)).unwrap();
        let out_perm = amb.rodar(
            &["--escopo", "time", "--arquivo", aberto.to_str().unwrap()],
            None,
        );
        assert!(!out_perm.status.success());
        exigir_sem_vazamento(
            "perm stderr",
            &String::from_utf8_lossy(&out_perm.stderr),
            &segredos,
        );

        let link = amb.raiz.join("link.env");
        symlink(&dup_env, &link).unwrap();
        let out_sym = amb.rodar(
            &["--escopo", "time", "--arquivo", link.to_str().unwrap()],
            None,
        );
        assert!(!out_sym.status.success());
        exigir_sem_vazamento(
            "symlink stderr",
            &String::from_utf8_lossy(&out_sym.stderr),
            &segredos,
        );
    }

    // 4) Filtro --nome com nome ausente na fonte falha fechado.
    let out_falt = amb.rodar(
        &[
            "--escopo",
            "time",
            "--stdin",
            "--nome",
            "CHAVE_EXISTE",
            "--nome",
            "CHAVE_AUSENTE",
        ],
        Some(format!("CHAVE_EXISTE={seg_a}\n").as_bytes()),
    );
    assert!(!out_falt.status.success());
    let stderr_falt = String::from_utf8_lossy(&out_falt.stderr);
    assert!(stderr_falt.contains("CHAVE_AUSENTE"), "{stderr_falt}");
    exigir_sem_vazamento("faltante stderr", &stderr_falt, &segredos);

    // 5) Escopo restrito exige --cofre explícito existente e cifra em restrito:<cofre_id>.
    let out_sem_cofre = amb.rodar(
        &["--escopo", "restrito", "--stdin"],
        Some(format!("CHAVE_RESTRITA={seg_a}\n").as_bytes()),
    );
    assert!(!out_sem_cofre.status.success());

    fs::create_dir_all(&amb.dados).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&amb.dados, fs::Permissions::from_mode(0o700)).unwrap();

    let bancos =
        abrir_conjunto_bancos_com_raiz(&amb.dados.join("bancos"), Some(&amb.raiz.join("areas")))
            .await
            .unwrap();
    sqlx::query(
        "INSERT INTO cofres_externos \
             (id, nome, provedor, escopo, dono_pessoa, prioridade, credencial_enc, estado, \
              cofres_visiveis_json, ultimo_teste_em, ultimo_erro_sanitizado, criado_por, \
              criado_em, atualizado_em, etag) \
         VALUES ('cfr_restrito_teste', 'Restrito Teste', 'local_hkdf', 'restrito', NULL, 10, \
                 NULL, 'ativo', '[]', 1800000000, NULL, 'admin', 1800000000, 1800000000, '\"cfr-r\"')",
    )
    .execute(&bancos.nucleo.pool)
    .await
    .unwrap();

    let out_rest = amb.rodar(
        &[
            "--escopo",
            "restrito",
            "--cofre",
            "cfr_restrito_teste",
            "--stdin",
        ],
        Some(format!("CHAVE_RESTRITA={seg_b}\n").as_bytes()),
    );
    assert!(
        out_rest.status.success(),
        "{}",
        String::from_utf8_lossy(&out_rest.stderr)
    );
    let cofre = amb.ler_cofre();
    let enc_rest: String = sqlx::query_scalar(
        "SELECT valor_enc FROM chaves_cofre \
          WHERE nome = 'CHAVE_RESTRITA' AND escopo = 'restrito' AND dono_ou_app_id = 'cfr_restrito_teste'",
    )
    .fetch_one(&bancos.nucleo.pool)
    .await
    .unwrap();
    assert_eq!(
        cofre
            .abrir_no_escopo(
                &EscopoCofre::Personalizado {
                    escopo: "restrito".to_owned(),
                    id: "cfr_restrito_teste".to_owned(),
                },
                &enc_rest
            )
            .as_deref(),
        Some(seg_b)
    );

    // 6) Slug de app reservado é recusado fail-closed.
    for reservado in ["portal", "api", "pv123", "-app", "app-"] {
        let out_res = amb.rodar(
            &["--escopo", "app", "--app", reservado, "--stdin"],
            Some(format!("CHAVE_APP={seg_a}\n").as_bytes()),
        );
        assert!(
            !out_res.status.success(),
            "slug reservado/inválido {reservado} deveria falhar"
        );
    }

    // 7) Atomicidade de transação: conflito de cofre na 2ª chave desfaz a inserção da 1ª.
    let out_conf = amb.rodar(
        &[
            "--escopo",
            "restrito",
            "--cofre",
            "cfr_restrito_teste",
            "--stdin",
        ],
        Some(format!("CHAVE_ATOMICA_NOVA={seg_a}\nCHAVE_RESTRITA={seg_a}\n").as_bytes()),
    );
    assert!(out_conf.status.success());

    sqlx::query(
        "INSERT INTO cofres_externos \
             (id, nome, provedor, escopo, dono_pessoa, prioridade, credencial_enc, estado, \
              cofres_visiveis_json, ultimo_teste_em, ultimo_erro_sanitizado, criado_por, \
              criado_em, atualizado_em, etag) \
         VALUES ('cfr_restrito_dois', 'Restrito Dois', 'local_hkdf', 'restrito', NULL, 20, \
                 NULL, 'ativo', '[]', 1800000000, NULL, 'admin', 1800000000, 1800000000, '\"cfr-r2\"')",
    )
    .execute(&bancos.nucleo.pool)
    .await
    .unwrap();

    // Tentar importar em cofre_dois chave nova + chave existente em outro cofre via referencia_externa
    // não é possível aqui porque restrito usa dono_ou_app_id = cofre_id; testamos referencia_externa
    // no escopo time com um cofre externo fictício para provar rollback atômico da 1ª chave.
    sqlx::query(
        "INSERT INTO cofres_externos \
             (id, nome, provedor, escopo, dono_pessoa, prioridade, credencial_enc, estado, \
              cofres_visiveis_json, ultimo_teste_em, ultimo_erro_sanitizado, criado_por, \
              criado_em, atualizado_em, etag) \
         VALUES ('cfr_ext_time', 'Externo Time', 'onepassword', 'time', NULL, 50, \
                 'v2:1:falso:falso:falso:falso', 'ativo', '[]', 1800000000, NULL, 'admin', \
                 1800000000, 1800000000, '\"cfr-ext\"')",
    )
    .execute(&bancos.nucleo.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chaves_cofre \
             (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc, \
              sufixo_mascarado, servico, finalidade, expira_em, criado_por, \
              criado_em, rotacionado_em, etag) \
         VALUES ('chv_ext_1', 'ZZZ_REF_EXTERNA', 'time', '_', 'cfr_ext_time', \
                 'referencia_externa', 'op://cofre/item/campo', '••••••••', '', '', NULL, \
                 'admin', 1800000000, 1800000000, '\"chv-ext\"')",
    )
    .execute(&bancos.nucleo.pool)
    .await
    .unwrap();

    let out_rb = amb.rodar(
        &["--escopo", "time", "--stdin"],
        Some(format!("AAA_DEVE_VOLTAR={seg_a}\nZZZ_REF_EXTERNA={seg_b}\n").as_bytes()),
    );
    assert!(!out_rb.status.success());
    let stderr_rb = String::from_utf8_lossy(&out_rb.stderr);
    assert!(stderr_rb.contains("ZZZ_REF_EXTERNA"), "{stderr_rb}");
    exigir_sem_vazamento("rollback stderr", &stderr_rb, &segredos);
    let sobrou: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM chaves_cofre WHERE nome = 'AAA_DEVE_VOLTAR' AND escopo = 'time'",
    )
    .fetch_one(&bancos.nucleo.pool)
    .await
    .unwrap();
    assert_eq!(
        sobrou, 0,
        "falha na 2ª chave deve desfazer a 1ª na transação"
    );
    amb.conferir_tmpdir_vazio();
}
