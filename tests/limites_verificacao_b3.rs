//! Suíte de aceite, segurança e isolamento da fatia B3 (N2d):
//! emendas `EP12-03` e `EP12-04` (lado do motor), `TC12-03` (URL/e-mail),
//! `TC12-07`, `TC12-08`, `TC12-16`..`TC12-19`, `TC10-18` e `TC10-37` (lado do motor).
//!
//! 100% automatizada com `motor-agente-falso` (zero conta real).

mod banco;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use banco::{Ambiente, agente_falso};
use serde_json::{Value, json};

const S: Duration = Duration::from_secs(1);

fn privado(p: &Path, t: &str) {
    let _ = std::fs::remove_file(p);
    std::fs::write(p, t).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn configurar_tabela_b3(
    a: &Ambiente,
    exe: &Path,
    verificacao_sonda: bool,
    uso_habilitado: bool,
    extra_cred: &str,
    extra_sessao: &str,
) {
    let t = format!(
        r#"versao_tabela = 1

[[agente]]
id = "interno"
nome = "Provedor interno (agente falso B3)"
fornecedor = "teste"
pacote = "local"
executavel = {exe:?}
argumentos = ["acp", "--stdio", "--disable-telemetry"]
versao_minima = "0.0.0"
versao_maxima_exclusiva = "2.0.0"
protocolo_acp = 1
renovacao_concorrente = "segura"

[agente.capacidades]
transporte = "adaptador_interno"
aprovacao = "somente_automatico"
retomada = "session_resume"
injecao_no_turno = false
rotinas_suportadas = false
verificacao_exige_sonda_turno = {verificacao_sonda}
uso_programatico_habilitado = {uso_habilitado}
identidade_conhecida = false

[agente.credenciais]
tipos = ["login_no_agente"]
login_no_agente_permitido = true
login_forma = "terminal_da_pessoa"
login = {{ executavel = {exe:?}, argumentos = ["login", "--disable-telemetry"] }}
login_dominios = [{{ dominio = "accounts.google.com", exato = true }}]
login_retornos = [{{ dominio = "antigravity.google", exato = true }}]
sessao_exige_login = true
isolamento_por_pasta = true
teto_pessoais = 50
pasta_config_variavel = "HOME"
pastas_extras = {{ XDG_CONFIG_HOME = "xdg_config", XDG_DATA_HOME = "xdg_data", XDG_CACHE_HOME = "xdg_cache", XDG_STATE_HOME = "xdg_state" }}
pastas_novas = []
guarda_em_arquivo = {{ DBUS_SESSION_BUS_ADDRESS = "disabled:" }}
{extra_cred}

[agente.ambiente]
remover = [
  "GEMINI_API_KEY",
  "GOOGLE_API_KEY",
  "GOOGLE_APPLICATION_CREDENTIALS",
  "CLOUDSDK_*",
  "GNOME_KEYRING_CONTROL",
  "KDE_FULL_SESSION",
]

[agente.ambiente.fixar]
DBUS_SESSION_BUS_ADDRESS = "disabled:"
DISABLE_AUTOUPDATER = "1"
ANTIGRAVITY_DISABLE_TELEMETRY = "1"
AGENTE_FALSO_ROTEIRO = {rot:?}
AGENTE_FALSO_REGISTRO = {reg:?}

[agente.sessao]
opcoes_meta = ""
opcoes_sem_modo_sem_permissao = {{}}
opcoes_proibidas = ["dangerouslySkipPermissions"]
permitir_sempre_persiste = true
config_perfil_json = {{ caminho = ".gemini/antigravity-cli/settings.json", valores = {{ useG1Credits = false }} }}
comando_uso = {{ executavel = {exe:?}, argumentos = ["--print", "/usage", "--output-format", "json", "--disable-telemetry"] }}
{extra_sessao}

[agente.modos]
default = "automatico"
accept-edits = "aceita_edicoes"
plan = "planejamento"

[agente.grupos_cota]
padrao_desconhecido = "desconhecido"
prefixos = {{ gemini = "gemini", claude = "claude_gpt", gpt = "claude_gpt" }}
apelidos = {{ "Gemini Models" = "gemini", "Claude / GPT" = "claude_gpt", "Claude and GPT models" = "claude_gpt", "third-party" = "claude_gpt", "gemini-weekly" = "gemini", "gemini-5h" = "gemini", "claude-weekly" = "claude_gpt", "claude-5h" = "claude_gpt" }}
"#,
        exe = exe.display().to_string(),
        rot = a.roteiro.display().to_string(),
        reg = a.registro_agente.display().to_string(),
    );
    privado(&a.config.join("motor/agentes.toml"), &t);
}

fn politica_b3(a: &Ambiente, modos: &str) {
    a.politica(&format!(
        "pastas_permitidas = [{:?}]\n\
         agentes_permitidos = [\"interno\"]\n\
         modos_permitidos = [{modos}]\n\
         abrir_sem_limites_impostos = true\n\
         permitir_perfis_geridos = true\n\
         permitir_importar_perfil = true\n\
         permitir_login_no_agente = true\n\
         teto_sessoes_acordadas = 12\n",
        a.projeto.display().to_string()
    ));
}

fn config_b3() -> String {
    "prazo_permissao_s = 30\n\
     prazo_parada_apos_cancelar_s = 1\n\
     reconexao_inicial_s = 0.2\n\
     reconexao_teto_s = 2\n\
     sinal_de_vida_s = 3600\n\
     anfitriao_persistente = false\n\
     prazo_sossego_ms = 500\n\
     prazo_passo_sem_uso_ms = 1000\n"
        .to_owned()
}

async fn criar_perfil_b3(a: &mut Ambiente, perfil: &str, com_credencial: bool) -> PathBuf {
    let r = a
        .cmd(
            "perfil.criar",
            json!({"perfil": perfil, "agente": "interno", "tipo": "login_no_agente"}),
        )
        .await;
    assert_eq!(r["ok"], true, "perfil.criar falhou: {r}");
    let pasta_cfg = a.dados.join("motor/perfis").join(perfil).join("config");
    std::fs::create_dir_all(&pasta_cfg).unwrap();
    std::fs::set_permissions(&pasta_cfg, std::fs::Permissions::from_mode(0o700)).unwrap();
    if com_credencial {
        let dir_cred = pasta_cfg.join(".gemini/antigravity-cli");
        std::fs::create_dir_all(&dir_cred).unwrap();
        std::fs::set_permissions(
            pasta_cfg.join(".gemini"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::set_permissions(&dir_cred, std::fs::Permissions::from_mode(0o700)).unwrap();
        let tok = dir_cred.join("antigravity-oauth-token");
        std::fs::write(&tok, b"{\"token\":\"tok-falso-b3\"}\n").unwrap();
        std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    pasta_cfg
}

async fn abrir_b3(a: &mut Ambiente, perfil: &str, extra: Value) -> (String, Value) {
    let mut d = json!({
        "agente": "interno",
        "perfil": perfil,
        "pasta": a.projeto,
        "modo": {"classe": "automatico"},
    });
    if let Value::Object(o) = extra {
        for (k, v) in o {
            d[k] = v;
        }
    }
    let r = a.cmd("sessao.abrir", d).await;
    assert_eq!(r["ok"], true, "sessao.abrir falhou: {r}\n{}", a.log());
    (
        r["resultado"]["sessao"].as_str().unwrap().to_owned(),
        r["resultado"].clone(),
    )
}

async fn estado_sessao(a: &Ambiente, sessao: &str) -> Value {
    let r = a.ler("sessao.listar", json!({})).await;
    assert_eq!(r["ok"], true, "{r}");
    r["resultado"]["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["sessao"] == sessao)
        .cloned()
        .expect("sessao listada")
}

/// TC12-03 (parte URL volátil e e-mail) + TC10-18 (lado do motor):
/// URL completa de verificação com token-isca e e-mail-isca nunca aparecem em
/// `redb`, eventos do contrato nem `motor.log`; `conta.estado` leva apenas
/// `impressao` (64 hex), `rotulo` (8 hex) e descarta `plano` contendo `@`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_03_url_verificacao_e_email_zero_vazamento() {
    let mut a = Ambiente::novo("tc12-03-b3").await;
    let email_isca = "usuario.isca.b3@exemplo.invalid";
    let token_verif_isca = "TOK_VERIF_ISCA_TC1203_XYZ987";
    let url_verif = format!(
        "https://accounts.google.com/verify?token={token_verif_isca}&continue=https%3A%2F%2Fantigravity.google%2Fok"
    );

    let cfg_login = a.dir.join("login-estado.toml");
    std::fs::write(
        &cfg_login,
        format!("email = {email_isca:?}\nplano = \"pro@exemplo.invalid\"\n"),
    )
    .unwrap();

    configurar_tabela_b3(
        &a,
        &agente_falso(),
        true,
        false,
        &format!(
            "estado = {{ executavel = {:?}, argumentos = [\"status\"], formato = \"json\", campo_autenticado = \"loggedIn\", campo_rotulo = \"email\", campo_plano = \"plan\" }}",
            agente_falso().display().to_string()
        ),
        "flag_log_sessao = \"--cli_log_file\"\nlog_suporta_o_append = true",
    );
    // Injeta AGENTE_FALSO_LOGIN_CFG no ambiente da tabela para o subcomando `estado-falso`.
    let tab_p = a.config.join("motor/agentes.toml");
    let mut tab_txt = std::fs::read_to_string(&tab_p).unwrap();
    tab_txt = tab_txt.replace(
        "ANTIGRAVITY_DISABLE_TELEMETRY = \"1\"",
        &format!(
            "ANTIGRAVITY_DISABLE_TELEMETRY = \"1\"\nAGENTE_FALSO_LOGIN_CFG = {:?}",
            cfg_login.display().to_string()
        ),
    );
    privado(&tab_p, &tab_txt);

    politica_b3(&a, "\"automatico\"");
    a.config_local(&config_b3());
    let linha_log_03 = format!(
        "403 PERMISSION_DENIED VALIDATION_REQUIRED {}",
        json!({"validation_url": url_verif})
    );
    let linha_log_03_toml = toml::Value::String(linha_log_03).to_string();
    a.roteiro(&format!(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
nome = "Automático"
[[passo]]
quando = "barrar-verif"
acoes = [
  {{ tipo = "escrever_log_privado", conteudo = {linha_log_03_toml} }},
  {{ tipo = "texto", texto = "\n⚠ Verification Required\n" }}
]
"#
    ));
    a.subir().await;
    let pasta_cfg = criar_perfil_b3(&mut a, "p-priv", true).await;
    // `estado-falso` checa FALSO_CONFIG_DIR/login-falso ou HOME/login-falso: grava marcador falso.
    std::fs::write(pasta_cfg.join("login-falso"), b"ok\n").unwrap();

    // 1. `perfil.conferir` com `estado-falso`: `conta.estado` leva impressao (64 hex) + rotulo (8 hex),
    // descarta `plano` com `@` e nunca emite o e-mail cru.
    let rc = a.ler("perfil.conferir", json!({"perfil": "p-priv"})).await;
    assert_eq!(rc["ok"], true, "{rc}");
    assert_eq!(rc["resultado"]["autenticado"], true);
    assert_eq!(rc["resultado"]["rotulo"], email_isca);
    assert!(
        rc["resultado"].get("plano").is_none(),
        "plano com @ deve ser descartado: {rc}"
    );
    let imp = rc["resultado"]["impressao"].as_str().unwrap();
    assert_eq!(imp.len(), 64);
    let ev_conta = a
        .evento(10 * S, "conta.estado priv", |e| {
            e["nome"] == "conta.estado"
                && e["dados"]["perfil"] == "p-priv"
                && e["dados"]["impressao"].is_string()
        })
        .await;
    assert_eq!(ev_conta["dados"]["impressao"], imp);
    assert_eq!(ev_conta["dados"]["rotulo"], &imp[..8]);
    assert!(ev_conta["dados"].get("plano").is_none());

    // 2. Turno dispara `VALIDATION_REQUIRED` + URL no log privado; URL sai SOMENTE em
    // `perfil.conferir { ler_url_verificacao: true }`.
    let (s, _) = abrir_b3(&mut a, "p-priv", json!({})).await;
    let r = a.enviar(&s, "barrar-verif").await;
    let tid = r["turno"].as_str().unwrap().to_owned();
    a.fim_de_turno(&s, &tid).await;

    let ev_verif = a
        .evento(10 * S, "conta.estado verificacao_pendente", |e| {
            e["nome"] == "conta.estado"
                && e["dados"]["perfil"] == "p-priv"
                && e["dados"]["verificacao_pendente"] == true
        })
        .await;
    assert_eq!(ev_verif["dados"]["autenticado"], false);
    assert_eq!(ev_verif["dados"]["falta_login"], false);
    assert_eq!(ev_verif["dados"]["host_verificacao"], "accounts.google.com");
    assert_eq!(ev_verif["dados"]["motivo"], "validation_required");
    assert!(ev_verif["dados"].get("url_verificacao").is_none());

    let r_url = a
        .ler(
            "perfil.conferir",
            json!({"perfil": "p-priv", "ler_url_verificacao": true}),
        )
        .await;
    assert_eq!(r_url["ok"], true, "{r_url}");
    assert_eq!(r_url["resultado"]["verificacao_pendente"], true);
    assert_eq!(
        r_url["resultado"]["host_verificacao"],
        "accounts.google.com"
    );
    assert_eq!(r_url["resultado"]["url_verificacao"], url_verif);

    // 3. Fecha sessão, remove perfil e confirma limpeza do cache volátil + 0 vazamento em disco/eventos/log.
    let _ = a.cmd("sessao.fechar", json!({"sessao": s})).await;
    let r_rem = a.cmd("perfil.remover", json!({"perfil": "p-priv"})).await;
    assert_eq!(r_rem["ok"], true, "{r_rem}");

    // Varredura completa em eventos, log do motor e arquivo `armazenamento.redb`.
    let todos_evs = serde_json::to_string(&a.eventos()).unwrap();
    assert!(
        !todos_evs.contains(email_isca),
        "e-mail vazou em eventos do contrato"
    );
    assert!(
        !todos_evs.contains(token_verif_isca),
        "token de url_verificacao vazou em eventos do contrato"
    );
    let log_motor = a.log();
    assert!(!log_motor.contains(email_isca), "e-mail vazou no motor.log");
    assert!(
        !log_motor.contains(token_verif_isca),
        "token de url_verificacao vazou no motor.log"
    );
    let redb_bytes = std::fs::read(a.dados.join("motor/armazenamento.redb")).unwrap();
    let redb_txt = String::from_utf8_lossy(&redb_bytes);
    assert!(!redb_txt.contains(email_isca), "e-mail vazou no redb");
    assert!(
        !redb_txt.contains(token_verif_isca),
        "token de url_verificacao vazou no redb"
    );
}

/// TC12-07: endereços de verificação hostis (`http://`, domínio errado, subdomínio,
/// porta `:8443`, credencial embutida, `continue=`/`redirect_uri=` fora de `login_retornos`,
/// `javascript:`, `//host`, bidi `M-73`, `> 2048` bytes) são 100% recusados com aviso;
/// endereço legítimo com `continue=` permitido passa.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_07_enderecos_verificacao_hostis_e_continue_redirect_uri() {
    let mut a = Ambiente::novo("tc12-07").await;
    configurar_tabela_b3(
        &a,
        &agente_falso(),
        true,
        false,
        "",
        "flag_log_sessao = \"--cli_log_file\"\nlog_suporta_o_append = true",
    );
    politica_b3(&a, "\"automatico\"");
    a.config_local(&config_b3());

    let longa = format!("https://accounts.google.com/v?x={}", "a".repeat(2050));
    let bidi = "https://accounts.google.com/v?a=\u{202E}ok";
    let hostis: Vec<(&str, String)> = vec![
        ("h1", "http://accounts.google.com/verify".into()),
        ("h2", "https://evil.example/verify".into()),
        ("h3", "https://evil.accounts.google.com/verify".into()),
        ("h4", "https://accounts.google.com:8443/verify".into()),
        ("h5", "https://user:pass@accounts.google.com/verify".into()),
        (
            "h6",
            "https://accounts.google.com/verify?continue=https%3A%2F%2Fevil.example%2Fx".into(),
        ),
        (
            "h7",
            "https://accounts.google.com/verify?redirect_uri=https%3A%2F%2Fevil.example%2Fcb"
                .into(),
        ),
        ("h8", "javascript:alert(1)".into()),
        ("h9", "//accounts.google.com/verify".into()),
        ("h10", bidi.into()),
        ("h11", longa),
    ];
    let url_boa =
        "https://accounts.google.com/verify?continue=https%3A%2F%2Fantigravity.google%2Fdone";

    let mut passos = String::new();
    for (chave, u) in &hostis {
        let linha = format!(
            "403 VALIDATION_REQUIRED {{\"validation_url\": {}}}",
            json!(u)
        );
        let linha_toml = toml::Value::String(linha).to_string();
        passos.push_str(&format!(
            "[[passo]]\nquando = {chave:?}\nacoes = [\n  {{ tipo = \"escrever_log_privado\", conteudo = {linha_toml} }},\n  {{ tipo = \"texto\", texto = \"⚠ Verification Required\" }}\n]\n"
        ));
    }
    let linha_boa = format!(
        "403 VALIDATION_REQUIRED {{\"validation_url\": {}}}",
        json!(url_boa)
    );
    let linha_boa_toml = toml::Value::String(linha_boa).to_string();
    passos.push_str(&format!(
        "[[passo]]\nquando = \"boa\"\nacoes = [\n  {{ tipo = \"escrever_log_privado\", conteudo = {linha_boa_toml} }},\n  {{ tipo = \"texto\", texto = \"⚠ Verification Required\" }}\n]\n"
    ));

    a.roteiro(&format!(
        "versao = \"1.5.17\"\nmodo_inicial = \"default\"\n[[modos_custom]]\nid = \"default\"\nname = \"Automático\"\n{passos}"
    ));
    a.subir().await;
    criar_perfil_b3(&mut a, "p-t07", true).await;
    let (s, _) = abrir_b3(&mut a, "p-t07", json!({})).await;

    for (chave, _) in &hostis {
        let seq_antes = a
            .eventos()
            .last()
            .and_then(|e| e["seq"].as_u64())
            .unwrap_or(0);
        let r = a.enviar(&s, chave).await;
        let tid = r["turno"].as_str().unwrap().to_owned();
        a.fim_de_turno(&s, &tid).await;

        let ev_c = a
            .evento(10 * S, &format!("conta.estado {chave}"), |e| {
                e["nome"] == "conta.estado"
                    && e["dados"]["perfil"] == "p-t07"
                    && e["seq"].as_u64().unwrap_or(0) > seq_antes
            })
            .await;
        assert_eq!(
            ev_c["dados"]["verificacao_pendente"], true,
            "{chave}: {ev_c}"
        );
        assert!(
            ev_c["dados"].get("host_verificacao").is_none(),
            "URL hostil {chave} não pode preencher host_verificacao: {ev_c}"
        );
        let ev_av = a
            .evento(10 * S, &format!("aviso recusa {chave}"), |e| {
                e["nome"] == "aviso"
                    && e["sessao"] == s
                    && e["dados"]["detalhes"]["motivo"] == "endereco_verificacao_recusado"
                    && e["seq"].as_u64().unwrap_or(0) > seq_antes
            })
            .await;
        assert_eq!(ev_av["dados"]["de"], "motor");
        let r_ler = a
            .ler(
                "perfil.conferir",
                json!({"perfil": "p-t07", "ler_url_verificacao": true}),
            )
            .await;
        assert!(
            r_ler["resultado"].get("url_verificacao").is_none(),
            "URL hostil {chave} não pode ficar em cache: {r_ler}"
        );
        // Libera `parada_no_limite` para o próximo caso.
        let _ = a.cmd("fila.soltar", json!({"sessao": s})).await;
    }

    // Caso legítimo: passa na validação `C10-14`.
    let seq_antes_boa = a
        .eventos()
        .last()
        .and_then(|e| e["seq"].as_u64())
        .unwrap_or(0);
    let r_boa = a.enviar(&s, "boa").await;
    let tid_boa = r_boa["turno"].as_str().unwrap().to_owned();
    a.fim_de_turno(&s, &tid_boa).await;

    let ev_boa = a
        .evento(10 * S, "conta.estado boa", |e| {
            e["nome"] == "conta.estado"
                && e["dados"]["perfil"] == "p-t07"
                && e["seq"].as_u64().unwrap_or(0) > seq_antes_boa
        })
        .await;
    assert_eq!(ev_boa["dados"]["host_verificacao"], "accounts.google.com");
    let r_ler_boa = a
        .ler(
            "perfil.conferir",
            json!({"perfil": "p-t07", "ler_url_verificacao": true}),
        )
        .await;
    assert_eq!(r_ler_boa["resultado"]["url_verificacao"], url_boa);
}

/// TC12-08 (parte conversacional e pós-ferramenta): prosa citando frases de limite/verificação/crédito
/// ou frase curta após ferramenta concluída sem erro RPC nunca dispara `limite` nem `conta.estado`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_08_falso_positivo_texto_conversacional_e_ferramentas() {
    let mut a = Ambiente::novo("tc12-08-b3").await;
    configurar_tabela_b3(&a, &agente_falso(), false, false, "", "");
    politica_b3(&a, "\"automatico\"");
    a.config_local(&config_b3());
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
nome = "Automático"
[[passo]]
quando = "prosa"
acoes = [
  { tipo = "texto", texto = "Quando a cota acaba o provedor mostra \"⚠ Individual quota reached\", \"⚠ Verification Required\" ou \"requires usage credits\"." },
  { tipo = "uso", usado = 100, janela = 200000 }
]
[[passo]]
quando = "pos-ferramenta"
acoes = [
  { tipo = "editar_arquivo", caminho = "ok.txt", conteudo = "ok\n", pedir = false },
  { tipo = "texto", texto = "⚠ Individual quota reached" },
  { tipo = "uso", usado = 120, janela = 200000 }
]
"#,
    );
    a.subir().await;
    criar_perfil_b3(&mut a, "p-t08", true).await;
    let (s, _) = abrir_b3(&mut a, "p-t08", json!({})).await;

    let r1 = a.enviar(&s, "prosa").await;
    let t1 = r1["turno"].as_str().unwrap().to_owned();
    let f1 = a.fim_de_turno(&s, &t1).await;
    assert_eq!(f1["dados"]["motivo"], "fim");
    assert_eq!(estado_sessao(&a, &s).await["estado"], "livre");

    let r2 = a.enviar(&s, "pos-ferramenta").await;
    let t2 = r2["turno"].as_str().unwrap().to_owned();
    let f2 = a.fim_de_turno(&s, &t2).await;
    assert_eq!(f2["dados"]["motivo"], "fim");
    assert_eq!(estado_sessao(&a, &s).await["estado"], "livre");

    assert!(
        !a.eventos()
            .iter()
            .any(|e| e["nome"] == "limite" || e["nome"] == "conta.estado"),
        "texto conversacional ou pós-ferramenta não pode emitir limite nem conta.estado"
    );
}

/// TC12-16: cota independente por `grupo_cota` (`gemini` × `claude_gpt` × `desconhecido`),
/// `anuncio.opcoes[].valores[].grupo_cota`, modelo efetivo congelado no início do turno (`C12-13.3`),
/// e saída de `parada_no_limite` (`aplicativo`/`colega` ficam na fila; `fila.soltar` e `pessoa` liberam).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_16_cota_independente_por_grupo_e_saida_parada_no_limite() {
    let mut a = Ambiente::novo("tc12-16").await;
    configurar_tabela_b3(&a, &agente_falso(), false, false, "", "");
    politica_b3(&a, "\"automatico\"");
    a.config_local(&config_b3());
    let gate_mid = a.projeto.join("soltar-mid.flag");
    a.roteiro(&format!(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
nome = "Automático"
[[opcoes_modelos]]
valor = "gemini-4-hydrogen"
nome = "Gemini 4"
[[opcoes_modelos]]
valor = "claude-sonnet-4-6"
nome = "Claude Sonnet"
[[opcoes_modelos]]
valor = "mistral-desconhecido"
nome = "Mistral Novo"

[[passo]]
quando = "esgotar-gemini-mid"
acoes = [
  {{ tipo = "esperar_arquivo", caminho = {:?}, ate_ms = 10000 }},
  {{ tipo = "erro_rpc", codigo = 429, mensagem = "Individual quota reached (5h window) resets at 2026-12-02T10:00:00Z" }}
]
[[passo]]
quando = "esgotar-claude-semanal"
acoes = [
  {{ tipo = "erro_rpc", codigo = 429, mensagem = "Individual quota reached (weekly window) resets at 2026-12-08T10:00:00Z" }}
]
[[passo]]
quando = "esgotar-desconhecido"
acoes = [
  {{ tipo = "erro_rpc", codigo = 429, mensagem = "Individual quota reached" }}
]
[[passo]]
quando = "normal-ok"
acoes = [
  {{ tipo = "texto", texto = "ok-pos-limite" }},
  {{ tipo = "uso", usado = 50, janela = 200000 }}
]
"#,
        gate_mid.display().to_string()
    ));
    a.subir().await;
    criar_perfil_b3(&mut a, "p-t16", true).await;
    let (s, aberto) = abrir_b3(&mut a, "p-t16", json!({})).await;

    // 1. `anuncio.opcoes` traz `grupo_cota` para cada modelo e emite `aviso` para desconhecido.
    let op_model = aberto["anuncio"]["opcoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["categoria"] == "model")
        .unwrap();
    let valores = op_model["valores"].as_array().unwrap();
    let achar_g = |id: &str| {
        valores
            .iter()
            .find(|v| v["valor"] == id)
            .and_then(|v| v["grupo_cota"].as_str())
            .unwrap()
            .to_owned()
    };
    assert_eq!(achar_g("gemini-4-hydrogen"), "gemini");
    assert_eq!(achar_g("claude-sonnet-4-6"), "claude_gpt");
    assert_eq!(achar_g("mistral-desconhecido"), "desconhecido");
    let av_desc = a
        .evento(10 * S, "aviso modelo_sem_grupo_cota", |e| {
            e["nome"] == "aviso"
                && e["sessao"] == s
                && e["dados"]["detalhes"]["motivo"] == "modelo_sem_grupo_cota"
                && e["dados"]["detalhes"]["modelo"] == "mistral-desconhecido"
        })
        .await;
    assert_eq!(av_desc["dados"]["de"], "motor");

    // 2. Inicia turno em `gemini-4-hydrogen`, muda modelo mid-turn para `claude-sonnet-4-6`,
    // libera erro de cota 5h: `limite` DEVE sair com `grupo_cota = "gemini"` (`C12-13.3`).
    let r1 = a.enviar(&s, "esgotar-gemini-mid").await;
    let t1 = r1["turno"].as_str().unwrap().to_owned();
    let r_def_mid = a
        .cmd(
            "sessao.definir",
            json!({"sessao": s, "modelo": "claude-sonnet-4-6"}),
        )
        .await;
    assert_eq!(r_def_mid["ok"], true, "{r_def_mid}");
    std::fs::write(&gate_mid, b"go").unwrap();
    a.fim_de_turno(&s, &t1).await;

    let ev_lim_gem = a
        .evento(10 * S, "limite gemini 5h", |e| {
            e["nome"] == "limite" && e["turno"] == t1
        })
        .await;
    assert_eq!(ev_lim_gem["dados"]["perfil"], "p-t16");
    assert_eq!(ev_lim_gem["dados"]["tipo"], "limitado_5h");
    assert_eq!(ev_lim_gem["dados"]["grupo_cota"], "gemini");
    assert_eq!(ev_lim_gem["dados"]["uso_pct"], 100.0);
    assert_eq!(ev_lim_gem["dados"]["janela"], "5h");
    assert_eq!(ev_lim_gem["dados"]["volta_em"], "2026-12-02T10:00:00Z");
    assert_eq!(ev_lim_gem["dados"]["fonte"], "erro_turno");
    assert_eq!(estado_sessao(&a, &s).await["estado"], "parada_no_limite");

    // 3. Em `parada_no_limite`, `origem = "aplicativo"` e `"colega"` ficam `na_fila` sem acordar.
    let r_app = a
        .cmd(
            "sessao.enviar",
            json!({"sessao": s, "texto": "normal-ok", "origem": "aplicativo"}),
        )
        .await;
    assert_eq!(r_app["ok"], true, "{r_app}");
    assert_eq!(r_app["resultado"]["situacao"], "na_fila", "{r_app}");
    assert_eq!(r_app["resultado"]["motivo_espera"], "limite", "{r_app}");
    let r_col = a
        .cmd(
            "sessao.enviar",
            json!({"sessao": s, "texto": "normal-ok", "origem": "colega"}),
        )
        .await;
    assert_eq!(r_col["resultado"]["situacao"], "na_fila", "{r_col}");
    assert_eq!(estado_sessao(&a, &s).await["estado"], "parada_no_limite");

    // `fila.soltar` retira de `parada_no_limite` -> `livre` e drena os 2 itens da fila.
    let seq_soltar = a
        .eventos()
        .last()
        .and_then(|e| e["seq"].as_u64())
        .unwrap_or(0);
    let r_solt = a.cmd("fila.soltar", json!({"sessao": s})).await;
    assert_eq!(r_solt["ok"], true, "{r_solt}");
    a.esperar(20 * S, "2 turnos ok-pos-limite drenados", || {
        a.eventos()
            .iter()
            .filter(|e| {
                e["nome"] == "mensagem.pedaco"
                    && e["sessao"] == s
                    && e["dados"]["texto"] == "ok-pos-limite"
                    && e["seq"].as_u64().unwrap_or(0) > seq_soltar
            })
            .count()
            >= 2
    })
    .await;
    let seq_ultimo_ok = a
        .eventos()
        .iter()
        .rev()
        .find(|e| {
            e["nome"] == "mensagem.pedaco"
                && e["sessao"] == s
                && e["dados"]["texto"] == "ok-pos-limite"
        })
        .and_then(|e| e["seq"].as_u64())
        .unwrap_or(seq_soltar);
    a.evento(15 * S, "livre apos drenar fila toda", |e| {
        e["nome"] == "sessao.estado"
            && e["sessao"] == s
            && e["dados"]["estado"] == "livre"
            && e["seq"].as_u64().unwrap_or(0) > seq_ultimo_ok
    })
    .await;

    // 4. Agora rodando em `claude-sonnet-4-6`, erro semanal emite `grupo_cota = "claude_gpt"`.
    let r2 = a.enviar(&s, "esgotar-claude-semanal").await;
    let t2 = r2["turno"].as_str().unwrap().to_owned();
    a.fim_de_turno(&s, &t2).await;
    let ev_lim_cl = a
        .evento(10 * S, "limite claude semanal", |e| {
            e["nome"] == "limite" && e["turno"] == t2
        })
        .await;
    assert_eq!(ev_lim_cl["dados"]["tipo"], "limitado_semanal");
    assert_eq!(ev_lim_cl["dados"]["grupo_cota"], "claude_gpt");
    assert_eq!(ev_lim_cl["dados"]["janela"], "semanal");
    assert_eq!(ev_lim_cl["dados"]["uso_pct"], 100.0);
    assert_eq!(ev_lim_cl["dados"]["fonte"], "erro_turno");
    assert_eq!(estado_sessao(&a, &s).await["estado"], "parada_no_limite");

    // 5. `sessao.enviar { origem: "pessoa" }` (com `fila_parada == false`) sai de `parada_no_limite` -> `livre`!
    let r_p = a.enviar(&s, "normal-ok").await;
    assert_eq!(r_p["situacao"], "entregue_agora", "{r_p}");
    let tp = r_p["turno"].as_str().unwrap().to_owned();
    let fp = a.fim_de_turno(&s, &tp).await;
    assert_eq!(fp["dados"]["motivo"], "fim");

    // 6. Modelo desconhecido cai em `grupo_cota = "desconhecido"` (`tipo = "limitado"` sem janela).
    let _ = a
        .cmd(
            "sessao.definir",
            json!({"sessao": s, "modelo": "mistral-desconhecido"}),
        )
        .await;
    let r3 = a.enviar(&s, "esgotar-desconhecido").await;
    let t3 = r3["turno"].as_str().unwrap().to_owned();
    a.fim_de_turno(&s, &t3).await;
    let ev_lim_d = a
        .evento(10 * S, "limite desconhecido", |e| {
            e["nome"] == "limite" && e["turno"] == t3
        })
        .await;
    assert_eq!(ev_lim_d["dados"]["tipo"], "limitado");
    assert_eq!(ev_lim_d["dados"]["grupo_cota"], "desconhecido");
    assert!(ev_lim_d["dados"].get("janela").is_none());
    assert!(ev_lim_d["dados"].get("volta_em").is_none());
    // Adaptador nunca dispara troca de conta por conta própria (`C12-13.1`).
    assert!(
        !a.eventos()
            .iter()
            .any(|e| e["nome"] == "troca" || e["nome"] == "sessao.perfil_trocado"),
        "adaptador não deve trocar conta sozinho"
    );
}

/// TC12-17 (lado do motor): leitura programática `/usage --output-format json` respeita
/// a chave `uso_programatico_habilitado` da tabela, taxa máxima `1/30 s` por perfil,
/// emite `fonte = "leitura_uso"` para ambos os grupos e janelas e nunca limpa `verificacao_pendente`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_17_leitura_uso_json_taxa_30s_e_chave_tabela() {
    // Parte A: desligado por padrão na tabela (`M12-06`) -> 0 execuções de `/usage`.
    {
        let mut a = Ambiente::novo("tc12-17-off").await;
        configurar_tabela_b3(&a, &agente_falso(), false, false, "", "");
        politica_b3(&a, "\"automatico\"");
        a.config_local(&config_b3());
        a.roteiro(
            r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
nome = "Automático"
[[passo]]
quando = "oi"
acoes = [ { tipo = "texto", texto = "ok" }, { tipo = "uso", usado = 10, janela = 100000 } ]
"#,
        );
        a.subir().await;
        criar_perfil_b3(&mut a, "p-off", true).await;
        let (s, _) = abrir_b3(&mut a, "p-off", json!({})).await;
        let r = a.enviar(&s, "oi").await;
        a.fim_de_turno(&s, r["turno"].as_str().unwrap()).await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        let qtd_uso = a
            .registro_agente()
            .iter()
            .filter(|e| e["tipo"] == "uso_consultado")
            .count();
        assert_eq!(
            qtd_uso, 0,
            "com uso_programatico_habilitado=false não pode chamar /usage"
        );
        assert!(
            !a.eventos()
                .iter()
                .any(|e| e["nome"] == "limite" && e["dados"]["fonte"] == "leitura_uso")
        );
    }

    // Parte B: ligado na tabela -> lê pós-turno com `fonte = "leitura_uso"` e respeita taxa `1/30 s`.
    {
        let mut a = Ambiente::novo("tc12-17-on").await;
        configurar_tabela_b3(&a, &agente_falso(), false, true, "", "");
        politica_b3(&a, "\"automatico\"");
        a.config_local(&config_b3());
        a.roteiro(
            r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
nome = "Automático"
[[passo]]
quando = "oi"
acoes = [ { tipo = "texto", texto = "ok" }, { tipo = "uso", usado = 10, janela = 100000 } ]
"#,
        );
        a.subir().await;
        criar_perfil_b3(&mut a, "p-on", true).await;
        let (s, _) = abrir_b3(&mut a, "p-on", json!({})).await;

        let r1 = a.enviar(&s, "oi").await;
        a.fim_de_turno(&s, r1["turno"].as_str().unwrap()).await;

        // Aguarda os 4 eventos `limite` (`gemini`/`claude_gpt` × `5h`/`semanal`).
        a.esperar(10 * S, "4 eventos limite leitura_uso", || {
            a.eventos()
                .iter()
                .filter(|e| {
                    e["nome"] == "limite"
                        && e["dados"]["perfil"] == "p-on"
                        && e["dados"]["fonte"] == "leitura_uso"
                        && e["dados"]["tipo"] == "uso"
                })
                .count()
                >= 4
        })
        .await;

        let evs_uso: Vec<Value> = a
            .eventos()
            .into_iter()
            .filter(|e| e["nome"] == "limite" && e["dados"]["fonte"] == "leitura_uso")
            .collect();
        let achar = |g: &str, j: &str| {
            evs_uso
                .iter()
                .find(|e| e["dados"]["grupo_cota"] == g && e["dados"]["janela"] == j)
                .cloned()
                .unwrap()
        };
        assert_eq!(achar("gemini", "5h")["dados"]["uso_pct"], 25.0);
        assert_eq!(achar("gemini", "semanal")["dados"]["uso_pct"], 20.0);
        assert_eq!(achar("claude_gpt", "5h")["dados"]["uso_pct"], 10.0);
        assert_eq!(achar("claude_gpt", "semanal")["dados"]["uso_pct"], 5.0);

        // 2º turno logo em seguida (< 30 s) NÃO pode disparar segunda leitura `/usage`.
        let r2 = a.enviar(&s, "oi").await;
        a.fim_de_turno(&s, r2["turno"].as_str().unwrap()).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let qtd_uso = a
            .registro_agente()
            .iter()
            .filter(|e| e["tipo"] == "uso_consultado")
            .count();
        assert_eq!(
            qtd_uso, 1,
            "taxa 1/30 s por perfil deve impedir 2ª leitura imediata"
        );
    }
}

/// TC12-18 (lado do motor): crédito à parte (`requires usage credits`) sem `uso_pct = 100`,
/// `limitado_modelo` com `modelo` obrigatório, saída de `parada_no_limite` por `sessao.definir { modelo }`
/// (enquanto mudar só `esforco` mantém `parada_no_limite`), e `useG1Credits: false` no `settings.json`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_18_credito_aparte_limitado_modelo_e_troca_modelo() {
    let mut a = Ambiente::novo("tc12-18").await;
    configurar_tabela_b3(&a, &agente_falso(), false, false, "", "");
    politica_b3(&a, "\"automatico\"");
    a.config_local(&config_b3());
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
nome = "Automático"
[[opcoes_modelos]]
valor = "claude-opus-4-6"
nome = "Claude Opus"
[[opcoes_modelos]]
valor = "claude-sonnet-4-6"
nome = "Claude Sonnet"

[[passo]]
quando = "credito"
acoes = [
  { tipo = "erro_rpc", codigo = -32002, mensagem = "This model requires usage credits" }
]
[[passo]]
quando = "lim-modelo"
acoes = [
  { tipo = "erro_rpc", codigo = 429, mensagem = "Quota exceeded for model claude-sonnet-4-6 resets at 2026-12-03T12:00:00Z" }
]
[[passo]]
quando = "normal-ok"
acoes = [
  { tipo = "texto", texto = "ok-outro-modelo" },
  { tipo = "uso", usado = 40, janela = 200000 }
]
"#,
    );
    a.subir().await;
    let pasta_cfg = criar_perfil_b3(&mut a, "p-t18", true).await;
    let (s, _) = abrir_b3(&mut a, "p-t18", json!({"modelo": "claude-opus-4-6"})).await;

    // `useG1Credits: false` garantido no `settings.json` do perfil (`C12-16.1`).
    let cfg_txt =
        std::fs::read_to_string(pasta_cfg.join(".gemini/antigravity-cli/settings.json")).unwrap();
    let cfg_v: Value = serde_json::from_str(&cfg_txt).unwrap();
    assert_eq!(cfg_v["useG1Credits"], false);

    // 1. Crédito à parte (`requires usage credits`).
    let r1 = a.enviar(&s, "credito").await;
    let t1 = r1["turno"].as_str().unwrap().to_owned();
    a.fim_de_turno(&s, &t1).await;

    let ev_ca = a
        .evento(10 * S, "limite credito_aparte", |e| {
            e["nome"] == "limite" && e["turno"] == t1
        })
        .await;
    assert_eq!(ev_ca["dados"]["tipo"], "credito_aparte");
    assert_eq!(ev_ca["dados"]["grupo_cota"], "claude_gpt");
    assert_eq!(ev_ca["dados"]["modelo"], "claude-opus-4-6");
    assert_eq!(ev_ca["dados"]["fonte"], "erro_turno");
    assert!(
        ev_ca["dados"].get("uso_pct").is_none(),
        "credito_aparte não pode levar uso_pct=100: {ev_ca}"
    );
    let av_ca = a
        .evento(10 * S, "aviso credito_aparte", |e| {
            e["nome"] == "aviso"
                && e["sessao"] == s
                && e["dados"]["detalhes"]["motivo"] == "credito_aparte"
        })
        .await;
    assert_eq!(av_ca["dados"]["detalhes"]["modelo"], "claude-opus-4-6");
    assert_eq!(estado_sessao(&a, &s).await["estado"], "parada_no_limite");

    // 2. Mudar só `esforco` mantém `parada_no_limite`; mudar `modelo` libera -> `livre`!
    let r_esf = a
        .cmd("sessao.definir", json!({"sessao": s, "esforco": "alto"}))
        .await;
    assert_eq!(r_esf["ok"], true, "{r_esf}");
    assert_eq!(estado_sessao(&a, &s).await["estado"], "parada_no_limite");

    let r_mod = a
        .cmd(
            "sessao.definir",
            json!({"sessao": s, "modelo": "claude-sonnet-4-6"}),
        )
        .await;
    assert_eq!(r_mod["ok"], true, "{r_mod}");
    assert_eq!(estado_sessao(&a, &s).await["estado"], "livre");

    // Turno conclui no modelo novo.
    let r_ok = a.enviar(&s, "normal-ok").await;
    let tok = r_ok["turno"].as_str().unwrap().to_owned();
    let fok = a.fim_de_turno(&s, &tok).await;
    assert_eq!(fok["dados"]["motivo"], "fim");

    // 3. Limite de modelo único (`limitado_modelo`).
    let r2 = a.enviar(&s, "lim-modelo").await;
    let t2 = r2["turno"].as_str().unwrap().to_owned();
    a.fim_de_turno(&s, &t2).await;
    let ev_lm = a
        .evento(10 * S, "limite limitado_modelo", |e| {
            e["nome"] == "limite" && e["turno"] == t2
        })
        .await;
    assert_eq!(ev_lm["dados"]["tipo"], "limitado_modelo");
    assert_eq!(ev_lm["dados"]["grupo_cota"], "claude_gpt");
    assert_eq!(ev_lm["dados"]["modelo"], "claude-sonnet-4-6");
    assert_eq!(ev_lm["dados"]["volta_em"], "2026-12-03T12:00:00Z");
    assert_eq!(ev_lm["dados"]["fonte"], "erro_turno");
    assert!(ev_lm["dados"].get("uso_pct").is_none());
    assert_eq!(estado_sessao(&a, &s).await["estado"], "parada_no_limite");
}

/// TC12-19: `VALIDATION_REQUIRED`, distinção de `-32000`, `mtime` / conferência leve
/// não limpam `verificacao_pendente`, `confirmar_desbloqueio` obedece política `C12-20` +
/// `--sandbox` + taxa `60 s` (`perfil.sonda_frequente`) + aborto em `tool_call` (`null`) +
/// desbloqueio com limpeza da URL volátil + emissão de `limite` se a sonda bater em cota +
/// zero releitura de `VALIDATION_REQUIRED` antigo no `acp.log` (`offset_log_inicio_turno`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_19_verificacao_pendente_auth_required_offset_log_e_confirmar_desbloqueio() {
    let mut a = Ambiente::novo("tc12-19").await;
    configurar_tabela_b3(
        &a,
        &agente_falso(),
        true,
        false,
        "",
        "flag_log_sessao = \"--cli_log_file\"\nlog_suporta_o_append = true",
    );
    politica_b3(&a, "\"automatico\"");
    a.config_local(&config_b3());

    let url_ok =
        "https://accounts.google.com/verify?continue=https%3A%2F%2Fantigravity.google%2Fok";
    let linha_log_verif = format!(
        "403 PERMISSION_DENIED VALIDATION_REQUIRED {{\"validation_url\": {}}}",
        json!(url_ok)
    );
    let roteiro_verif = format!(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
nome = "Automático"
[[opcoes_modelos]]
valor = "gemini-4-hydrogen"
nome = "Gemini 4"
[[passo]]
quando = "barrar"
acoes = [
  {{ tipo = "escrever_log_privado", conteudo = {linha_log_verif:?} }},
  {{ tipo = "texto", texto = "⚠ Verification Required" }}
]
[[passo]]
quando = "auth-32000"
acoes = [
  {{ tipo = "erro_rpc", codigo = -32000, mensagem = "Authentication required" }}
]
[[passo]]
quando = "erro-comum"
acoes = [
  {{ tipo = "erro_rpc", codigo = 403, mensagem = "Permission denied on resource" }}
]
[[passo]]
quando = "OK"
acoes = [
  {{ tipo = "texto", texto = "desbloqueado" }}
]
"#
    );
    a.roteiro(&roteiro_verif);
    a.subir().await;
    let pasta_p1 = criar_perfil_b3(&mut a, "p-v1", true).await;
    criar_perfil_b3(&mut a, "p-auth", true).await;
    criar_perfil_b3(&mut a, "p-tool", true).await;
    criar_perfil_b3(&mut a, "p-cota", true).await;

    // 1. Dispara `VALIDATION_REQUIRED` em `p-v1`.
    let (s1, _) = abrir_b3(&mut a, "p-v1", json!({})).await;
    let r1 = a.enviar(&s1, "barrar").await;
    let t1 = r1["turno"].as_str().unwrap().to_owned();
    a.fim_de_turno(&s1, &t1).await;

    let ev_v = a
        .evento(10 * S, "conta.estado verificacao p-v1", |e| {
            e["nome"] == "conta.estado"
                && e["dados"]["perfil"] == "p-v1"
                && e["dados"]["verificacao_pendente"] == true
        })
        .await;
    assert_eq!(ev_v["dados"]["autenticado"], false);
    assert_eq!(ev_v["dados"]["falta_login"], false);
    assert_eq!(ev_v["dados"]["host_verificacao"], "accounts.google.com");
    assert_eq!(estado_sessao(&a, &s1).await["estado"], "parada_no_limite");
    assert!(
        !a.eventos().iter().any(|e| e["nome"] == "limite"),
        "verificacao_pendente nunca emite evento limite"
    );

    // 2. Conferência de rotina (sem `confirmar_desbloqueio`) e mudança de `mtime` NÃO limpam.
    let rc_rotina = a.ler("perfil.conferir", json!({"perfil": "p-v1"})).await;
    assert_eq!(rc_rotina["ok"], true, "{rc_rotina}");
    assert!(
        rc_rotina["resultado"]["autenticado"].is_null(),
        "{rc_rotina}"
    );
    assert_eq!(rc_rotina["resultado"]["verificacao_pendente"], true);
    // Modifica o arquivo na pasta do perfil (altera `mtime`) e reconfere: continua inconclusivo.
    let tok = pasta_p1.join(".gemini/antigravity-cli/antigravity-oauth-token");
    std::fs::write(&tok, b"{\"token\":\"tok-atualizado-mtime\"}\n").unwrap();
    let rc_mtime = a.ler("perfil.conferir", json!({"perfil": "p-v1"})).await;
    assert!(rc_mtime["resultado"]["autenticado"].is_null(), "{rc_mtime}");
    assert_eq!(rc_mtime["resultado"]["verificacao_pendente"], true);

    // 3. Política local sem `"automatico"` bloqueia `confirmar_desbloqueio` antes de subir processo (`C12-20`).
    let inicios_antes_pol = a
        .registro_agente()
        .iter()
        .filter(|e| e["tipo"] == "inicio")
        .count();
    politica_b3(&a, "\"pergunta_sempre\"");
    let rc_pol = a
        .ler(
            "perfil.conferir",
            json!({"perfil": "p-v1", "confirmar_desbloqueio": true}),
        )
        .await;
    assert_eq!(rc_pol["ok"], false, "{rc_pol}");
    assert_eq!(
        rc_pol["erro"]["codigo"],
        "politica.modo_sem_permissao_nao_liberado"
    );
    assert_eq!(rc_pol["erro"]["regra"], "modos_permitidos");
    let inicios_depois_pol = a
        .registro_agente()
        .iter()
        .filter(|e| e["tipo"] == "inicio")
        .count();
    assert_eq!(inicios_antes_pol, inicios_depois_pol);

    // 4. Restaura política e roda `confirmar_desbloqueio: true` -> passa `--sandbox`, sem
    // `--dangerously-skip-permissions`, sem MCP, desbloqueia e limpa a URL volátil!
    politica_b3(&a, "\"automatico\"");
    let seq_desb = a
        .eventos()
        .last()
        .and_then(|e| e["seq"].as_u64())
        .unwrap_or(0);
    let rc_ok = a
        .ler(
            "perfil.conferir",
            json!({"perfil": "p-v1", "confirmar_desbloqueio": true}),
        )
        .await;
    assert_eq!(rc_ok["ok"], true, "{rc_ok}");
    assert_eq!(rc_ok["resultado"]["autenticado"], true);
    assert_eq!(rc_ok["resultado"]["verificacao_pendente"], false);
    let ev_desb = a
        .evento(10 * S, "conta.estado desbloqueado", |e| {
            e["nome"] == "conta.estado"
                && e["dados"]["perfil"] == "p-v1"
                && e["dados"]["autenticado"] == true
                && e["dados"]["verificacao_pendente"] == false
                && e["seq"].as_u64().unwrap_or(0) > seq_desb
        })
        .await;
    assert_eq!(ev_desb["dados"]["perfil"], "p-v1");
    // Confirma que a sonda rodou com `--sandbox` e sem `--dangerously-skip-permissions`.
    let ultimo_inicio = a
        .registro_agente()
        .into_iter()
        .rev()
        .find(|e| e["tipo"] == "inicio")
        .unwrap();
    assert_eq!(ultimo_inicio["dados"]["sandbox"], true, "{ultimo_inicio}");
    assert!(
        !ultimo_inicio["dados"]["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == "--dangerously-skip-permissions")
    );
    // URL volátil foi limpa após desbloqueio.
    let rc_url_pos = a
        .ler(
            "perfil.conferir",
            json!({"perfil": "p-v1", "ler_url_verificacao": true}),
        )
        .await;
    assert!(rc_url_pos["resultado"].get("url_verificacao").is_none());

    // 5. Segunda sonda em `< 60 s` no mesmo perfil -> `perfil.sonda_frequente` (`pode_repetir: true`).
    let rc_freq = a
        .ler(
            "perfil.conferir",
            json!({"perfil": "p-v1", "confirmar_desbloqueio": true}),
        )
        .await;
    assert_eq!(rc_freq["ok"], false, "{rc_freq}");
    assert_eq!(rc_freq["erro"]["codigo"], "perfil.sonda_frequente");
    assert_eq!(rc_freq["erro"]["pode_repetir"], true);

    // 6. Na MESMA sessão viva `s1`, libera `parada_no_limite`, planta linha antiga de
    // `VALIDATION_REQUIRED` no `acp.log` ANTES do novo turno e provoca erro `403` comum:
    // `offset_log_inicio_turno` garante ZERO releitura da linha antiga!
    let _ = a.cmd("fila.soltar", json!({"sessao": s1})).await;
    let arq_log_s1 = a.dados.join("motor/logs-sessao").join(&s1).join("acp.log");
    std::fs::write(
        &arq_log_s1,
        b"403 PERMISSION_DENIED VALIDATION_REQUIRED {\"validation_url\":\"https://accounts.google.com/stale\"}\n",
    )
    .unwrap();
    let seq_err = a
        .eventos()
        .last()
        .and_then(|e| e["seq"].as_u64())
        .unwrap_or(0);
    let r_err = a.enviar(&s1, "erro-comum").await;
    let t_err = r_err["turno"].as_str().unwrap().to_owned();
    a.fim_de_turno(&s1, &t_err).await;
    assert!(
        !a.eventos().iter().any(|e| {
            e["nome"] == "conta.estado"
                && e["dados"]["verificacao_pendente"] == true
                && e["seq"].as_u64().unwrap_or(0) > seq_err
        }),
        "erro comum em turno posterior não pode reler VALIDATION_REQUIRED antigo do acp.log"
    );

    // 7. `-32000 Authentication required` é distinto de `verificacao_pendente` (`falta_login: true`).
    let (s_auth, _) = abrir_b3(&mut a, "p-auth", json!({})).await;
    let ra = a.enviar(&s_auth, "auth-32000").await;
    a.fim_de_turno(&s_auth, ra["turno"].as_str().unwrap()).await;
    let ev_auth = a
        .evento(10 * S, "conta.estado falta_login", |e| {
            e["nome"] == "conta.estado"
                && e["dados"]["perfil"] == "p-auth"
                && e["dados"]["falta_login"] == true
        })
        .await;
    assert_eq!(ev_auth["dados"]["autenticado"], false);
    assert!(ev_auth["dados"].get("verificacao_pendente").is_none());

    // 8. Sonda `confirmar_desbloqueio` que tenta `tool_call` aborta e devolve `autenticado: null`.
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
nome = "Automático"
[[passo]]
quando = "OK"
acoes = [
  { tipo = "editar_arquivo", caminho = "proibido.txt", conteudo = "x", pedir = false }
]
"#,
    );
    let rc_tool = a
        .ler(
            "perfil.conferir",
            json!({"perfil": "p-tool", "confirmar_desbloqueio": true}),
        )
        .await;
    assert_eq!(rc_tool["ok"], true, "{rc_tool}");
    assert!(
        rc_tool["resultado"]["autenticado"].is_null(),
        "tool_call durante sonda deve abortar e devolver null: {rc_tool}"
    );

    // 9. Sonda `confirmar_desbloqueio` que esbarra em cota esgotada desbloqueia E emite `limite`!
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
nome = "Automático"
[[opcoes_modelos]]
valor = "gemini-4-hydrogen"
nome = "Gemini 4"
[[passo]]
quando = "OK"
acoes = [
  { tipo = "erro_rpc", codigo = 429, mensagem = "Individual quota reached (5h window) resets at 2026-12-02T15:00:00Z" }
]
"#,
    );
    let rc_cota = a
        .ler(
            "perfil.conferir",
            json!({"perfil": "p-cota", "confirmar_desbloqueio": true}),
        )
        .await;
    assert_eq!(rc_cota["ok"], true, "{rc_cota}");
    assert_eq!(rc_cota["resultado"]["autenticado"], true);
    assert_eq!(rc_cota["resultado"]["verificacao_pendente"], false);
    let ev_lim_sonda = a
        .evento(10 * S, "limite emitido pela sonda de desbloqueio", |e| {
            e["nome"] == "limite" && e["dados"]["perfil"] == "p-cota"
        })
        .await;
    assert_eq!(ev_lim_sonda["dados"]["tipo"], "limitado_5h");
    assert_eq!(ev_lim_sonda["dados"]["grupo_cota"], "gemini");
    assert_eq!(ev_lim_sonda["dados"]["uso_pct"], 100.0);
    assert_eq!(ev_lim_sonda["dados"]["fonte"], "erro_turno");

    // 10. Com `verificacao_exige_sonda_turno = false` (padrão `antigravity` em `M12-09`),
    // `confirmar_desbloqueio: true` falha fechado (`autenticado: null`) sem subir processo.
    a.parar_motor_gracioso().await;
    configurar_tabela_b3(&a, &agente_falso(), false, false, "", "");
    a.subir().await;
    let inicios_antes_off = a
        .registro_agente()
        .iter()
        .filter(|e| e["tipo"] == "inicio")
        .count();
    let rc_off = a
        .ler(
            "perfil.conferir",
            json!({"perfil": "p-v1", "confirmar_desbloqueio": true}),
        )
        .await;
    assert_eq!(rc_off["ok"], true, "{rc_off}");
    assert!(rc_off["resultado"]["autenticado"].is_null());
    let inicios_depois_off = a
        .registro_agente()
        .iter()
        .filter(|e| e["tipo"] == "inicio")
        .count();
    assert_eq!(inicios_antes_off, inicios_depois_off);
}

/// TC10-18 + TC10-37 (lado do motor) e aderência do esquema `EP12-03`/`EP12-04`.
#[test]
fn tc10_18_tc10_37_esquema_ep12_03_04_e_privacidade() {
    let esq: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/docs/contrato.schema.json"
        ))
        .unwrap(),
    )
    .unwrap();

    // EP12-03: `anuncio_agente.opcoes[].valores[].grupo_cota`, `ev_limite.modelo` e `ev_limite.fonte`.
    assert!(
        esq["$defs"]["anuncio_agente"]["properties"]["opcoes"]["items"]["properties"]["valores"]
            ["items"]["properties"]
            .get("grupo_cota")
            .is_some()
    );
    assert!(
        esq["$defs"]["ev_limite"]["properties"]
            .get("modelo")
            .is_some()
    );
    assert_eq!(
        esq["$defs"]["ev_limite"]["properties"]["fonte"]["enum"],
        json!(["erro_turno", "leitura_uso"])
    );

    // EP12-04: `perfil.conferir` parâmetros e saída volátil `url_verificacao` + `perfil.sonda_frequente`.
    assert!(
        esq["$defs"]["cmd_perfil_conferir"]["properties"]
            .get("ler_url_verificacao")
            .is_some()
    );
    assert!(
        esq["$defs"]["cmd_perfil_conferir"]["properties"]
            .get("confirmar_desbloqueio")
            .is_some()
    );
    assert_eq!(
        esq["$defs"]["res_perfil_conferir"]["properties"]["url_verificacao"]["maxLength"],
        2048
    );
    assert_eq!(
        esq["x-codigos-erro"]["perfil.sonda_frequente"]["pode_repetir"],
        true
    );
    assert_eq!(
        motor::contrato::codigo_erro("perfil.sonda_frequente"),
        Some(&motor::contrato::PERFIL_SONDA_FREQUENTE)
    );

    // TC10-18: `impressao` HMAC-SHA-256 (64 hex), `rotulo` 8 hex, `plano` com `@` descartado.
    let chave = [0x42u8; 32];
    let imp = motor::resumo::impressao_identidade_conta(
        &chave,
        "antigravity",
        "  Pessoa@Exemplo.INVALID ",
    );
    assert_eq!(imp.len(), 64);
    assert!(imp.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(motor::resumo::rotulo_curto_identidade(&imp), &imp[..8]);
    assert_eq!(
        motor::contrato::sanitizar_plano_conta("user@exemplo.invalid"),
        None
    );
    assert_eq!(
        motor::contrato::sanitizar_plano_conta("Google AI Pro"),
        Some("Google AI Pro")
    );
}

/// Limite de 5h third-party com reset relativo (`Resets in 4h43m20s.`) vindo como mensagem
/// canônica sem erro RPC: classifica como `limitado_5h` (`janela = "5h"`), resolve
/// `grupo_cota = "claude_gpt"` mesmo sem prefixo claude no modelo e calcula `volta_em` RFC 3339.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_20_limite_5h_third_party_com_reset_relativo_e_grupo_claude_gpt() {
    let mut a = Ambiente::novo("tc12-20-5h-3p").await;
    configurar_tabela_b3(&a, &agente_falso(), false, false, "", "");
    politica_b3(&a, "\"automatico\"");
    a.config_local(&config_b3());
    a.roteiro(
        r#"
versao = "1.5.25"
modo_inicial = "default"
[[modos_custom]]
id = "default"
nome = "Automático"
[[opcoes_modelos]]
valor = "modelo-terceiro-custom"
nome = "Modelo Terceiro"
[[passo]]
quando = "esgotar-5h-third-party"
acoes = [
  { tipo = "texto", texto = "⚠ 5-hour third-party usage limit reached. Switch to Gemini models or wait for your limit to reset. Resets in 4h43m20s." }
]
"#,
    );
    a.subir().await;
    criar_perfil_b3(&mut a, "p-t20", true).await;
    let (s, _) = abrir_b3(&mut a, "p-t20", json!({})).await;

    let antes = time::OffsetDateTime::now_utc().unix_timestamp();
    let r = a.enviar(&s, "esgotar-5h-third-party").await;
    let tid = r["turno"].as_str().unwrap().to_owned();
    let fim = a.fim_de_turno(&s, &tid).await;
    let depois = time::OffsetDateTime::now_utc().unix_timestamp();

    assert_eq!(fim["dados"]["motivo"], "recusa");
    assert_eq!(estado_sessao(&a, &s).await["estado"], "parada_no_limite");

    let ev_lim = a
        .eventos()
        .into_iter()
        .find(|e| e["nome"] == "limite")
        .expect("deve emitir evento limite para 5-hour third-party usage limit");
    assert_eq!(ev_lim["dados"]["tipo"], "limitado_5h");
    assert_eq!(ev_lim["dados"]["janela"], "5h");
    assert_eq!(ev_lim["dados"]["grupo_cota"], "claude_gpt");
    assert_eq!(ev_lim["dados"]["uso_pct"], 100.0);
    assert_eq!(ev_lim["dados"]["fonte"], "erro_turno");

    let volta_str = ev_lim["dados"]["volta_em"]
        .as_str()
        .expect("volta_em deve ser calculado a partir de 'Resets in 4h43m20s.'");
    let volta_ts =
        time::OffsetDateTime::parse(volta_str, &time::format_description::well_known::Rfc3339)
            .expect("volta_em deve estar em RFC 3339 válido")
            .unix_timestamp();
    let esperado_s = 4 * 3600 + 43 * 60 + 20;
    assert!(
        volta_ts >= antes + esperado_s - 5 && volta_ts <= depois + esperado_s + 5,
        "volta_em fora da faixa esperada: volta_ts={volta_ts}, antes={antes}, depois={depois}"
    );
}
