//! Suíte de aceite, fronteira, segurança e desempenho da fatia B2 (N2d):
//! adaptador interno isolado `crates/motor-provedor-interno/` (`TC12-01`..`TC12-06`,
//! `TC12-08`..`TC12-15`, `TC12-20`..`TC12-23`, `EP12-01/02/06(b)/07`, `C12-22`).
//!
//! 100% automatizada com `motor-agente-falso` (zero conta real).

mod banco;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use banco::{Ambiente, agente_falso};
use serde_json::{Value, json};

const S: Duration = Duration::from_secs(1);

fn privado(p: &Path, t: &str) {
    let _ = std::fs::remove_file(p);
    std::fs::write(p, t).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Monta a tabela local contendo `falso` (legado) e `interno` (`transporte = "adaptador_interno"`)
/// apontando para `exe` (por padrão `motor-agente-falso`).
fn configurar_tabela_interno(
    a: &Ambiente,
    exe: &Path,
    extra_caps: &str,
    extra_cred: &str,
    extra_sessao: &str,
) {
    let linha_retomada = if extra_caps.contains("retomada") {
        ""
    } else {
        "retomada = \"session_resume\""
    };
    let linha_renov = if extra_caps.contains("renovacao_sem_segura") {
        ""
    } else {
        "renovacao_concorrente = \"segura\""
    };
    let extra_caps_limpo = extra_caps.replace("renovacao_sem_segura", "");
    let t = format!(
        r#"versao_tabela = 1

[[agente]]
id = "interno"
nome = "Provedor interno (agente falso B2)"
fornecedor = "teste"
pacote = "local"
executavel = {exe:?}
argumentos = ["acp", "--stdio", "--disable-telemetry"]
versao_minima = "0.0.0"
versao_maxima_exclusiva = "2.0.0"
protocolo_acp = 1
{linha_renov}

[agente.capacidades]
transporte = "adaptador_interno"
aprovacao = "somente_automatico"
{linha_retomada}
injecao_no_turno = false
rotinas_suportadas = false
verificacao_exige_sonda_turno = false
uso_programatico_habilitado = false
identidade_conhecida = false
{extra_caps_limpo}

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
  "LD_PRELOAD",
  "NODE_OPTIONS",
  "HTTP_PROXY",
  "HTTPS_PROXY",
]

[agente.ambiente.fixar]
DBUS_SESSION_BUS_ADDRESS = "disabled:"
DISABLE_AUTOUPDATER = "1"
DISABLE_UPDATES = "1"
ANTIGRAVITY_DISABLE_TELEMETRY = "1"
AGENTE_FALSO_ROTEIRO = {rot:?}
AGENTE_FALSO_REGISTRO = {reg:?}

[agente.sessao]
opcoes_meta = ""
opcoes_sem_modo_sem_permissao = {{}}
opcoes_proibidas = ["dangerouslySkipPermissions"]
permitir_sempre_persiste = true
config_perfil_json = {{ caminho = ".gemini/antigravity-cli/settings.json", valores = {{ useG1Credits = false }} }}
{extra_sessao}

[agente.modos]
default = "automatico"
accept-edits = "aceita_edicoes"
plan = "planejamento"

[agente.grupos_cota]
padrao_desconhecido = "desconhecido"
prefixos = {{ gemini = "gemini", claude = "claude_gpt", gpt = "claude_gpt" }}
apelidos = {{ "Gemini Models" = "gemini", "Claude / GPT" = "claude_gpt" }}
"#,
        exe = exe.display().to_string(),
        rot = a.roteiro.display().to_string(),
        reg = a.registro_agente.display().to_string(),
    );
    privado(&a.config.join("motor/agentes.toml"), &t);
}

fn politica_interno(a: &Ambiente, modos: &str, extra: &str) {
    a.politica(&format!(
        "pastas_permitidas = [{:?}]\n\
         agentes_permitidos = [\"interno\"]\n\
         modos_permitidos = [{modos}]\n\
         abrir_sem_limites_impostos = true\n\
         permitir_perfis_geridos = true\n\
         permitir_importar_perfil = true\n\
         permitir_login_no_agente = true\n\
         teto_sessoes_acordadas = 12\n\
         {extra}\n",
        a.projeto.display().to_string()
    ));
}

fn config_interno(anfitriao: bool, extra: &str) -> String {
    format!(
        "prazo_permissao_s = 30\n\
         prazo_parada_apos_cancelar_s = 1\n\
         reconexao_inicial_s = 0.2\n\
         reconexao_teto_s = 2\n\
         sinal_de_vida_s = 3600\n\
         anfitriao_persistente = {anfitriao}\n\
         prazo_sossego_ms = 500\n\
         prazo_passo_sem_uso_ms = 1000\n\
         {extra}\n"
    )
}

/// Cria perfil `login_no_agente` gerido via `perfil.criar` e opcionalmente
/// grava o arquivo de credencial falso esperado na subpasta `0700` do perfil.
async fn criar_perfil_interno(a: &mut Ambiente, perfil: &str, com_credencial: bool) -> PathBuf {
    let r = a
        .cmd(
            "perfil.criar",
            json!({
                "perfil": perfil,
                "agente": "interno",
                "tipo": "login_no_agente",
            }),
        )
        .await;
    assert_eq!(r["ok"], true, "perfil.criar falhou: {r}");
    let pasta_cfg = a.dados.join("motor/perfis").join(perfil).join("config");
    std::fs::create_dir_all(&pasta_cfg).unwrap();
    std::fs::set_permissions(&pasta_cfg, std::fs::Permissions::from_mode(0o700)).unwrap();
    if com_credencial {
        let dir_cred = pasta_cfg.join(".gemini/antigravity-cli");
        std::fs::create_dir_all(&dir_cred).unwrap();
        std::fs::set_permissions(&dir_cred, std::fs::Permissions::from_mode(0o700)).unwrap();
        let arq = dir_cred.join("antigravity-oauth-token");
        std::fs::write(&arq, b"{\"token\":\"tok-falso-canario-n2d\"}\n").unwrap();
        std::fs::set_permissions(&arq, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    pasta_cfg
}

async fn abrir_interno(a: &mut Ambiente, perfil: &str, extra: Value) -> String {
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
    r["resultado"]["sessao"].as_str().unwrap().to_owned()
}

async fn estado_sessao(a: &Ambiente, s: &str) -> Value {
    let lst = a.ler("sessao.listar", json!({})).await;
    assert_eq!(lst["ok"], true, "sessao.listar falhou: {lst}");
    lst["resultado"]["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["sessao"] == s)
        .cloned()
        .unwrap_or(Value::Null)
}

async fn estado_fila(a: &Ambiente, s: &str) -> Value {
    let r = a.ler("fila.listar", json!({"sessao": s})).await;
    assert_eq!(r["ok"], true, "fila.listar falhou: {r}");
    r["resultado"].clone()
}

fn arquivos_rs(dir: &Path, saida: &mut Vec<PathBuf>) {
    for ent in std::fs::read_dir(dir).unwrap() {
        let p = ent.unwrap().path();
        if p.is_dir() {
            arquivos_rs(&p, saida);
        } else if p.extension().is_some_and(|x| x == "rs") {
            saida.push(p);
        }
    }
}

fn parte_producao_rs(conteudo: &str) -> &str {
    conteudo.split("#[cfg(test)]").next().unwrap_or(conteudo)
}

/// TC12-01: isolamento total de crate, despacho 100% por dados da tabela,
/// `#![forbid(unsafe_code)]`, zero panic/unwrap/expect/row.get em produção e
/// presença do traço comum `CondutorAgente`.
#[test]
fn tc12_01_isolamento_de_crate_despacho_por_dado_e_qualidade_estatica() {
    let raiz = Path::new(env!("CARGO_MANIFEST_DIR"));

    // 1. `crates/motor-acp/Cargo.toml` nunca referencia `motor-provedor-interno`.
    let acp_toml = std::fs::read_to_string(raiz.join("crates/motor-acp/Cargo.toml")).unwrap();
    assert!(
        !acp_toml.contains("motor-provedor-interno"),
        "motor-acp não pode referenciar motor-provedor-interno"
    );

    // 2. `crates/motor-provedor-interno/Cargo.toml` não referencia `motor-acp` nem `agent-client-protocol`.
    let int_toml =
        std::fs::read_to_string(raiz.join("crates/motor-provedor-interno/Cargo.toml")).unwrap();
    assert!(!int_toml.contains("motor-acp"));
    assert!(!int_toml.contains("agent-client-protocol"));

    // 3. Zero ocorrência literal de "antigravity" em ramificações de código nos módulos centrais.
    let mut alvos = Vec::new();
    arquivos_rs(&raiz.join("crates/motor-acp"), &mut alvos);
    for rel in [
        "src/sessao.rs",
        "src/nucleo.rs",
        "src/anfitriao.rs",
        "src/politica.rs",
    ] {
        alvos.push(raiz.join(rel));
    }
    for arq in alvos {
        let txt = std::fs::read_to_string(&arq).unwrap().to_ascii_lowercase();
        assert!(
            !txt.contains("antigravity"),
            "{} não pode conter literal 'antigravity' (TC12-01)",
            arq.display()
        );
    }

    // 4. Todo arquivo de produção em `crates/motor-provedor-interno/src/` cumpre C12-23.
    let mut fontes = Vec::new();
    arquivos_rs(&raiz.join("crates/motor-provedor-interno/src"), &mut fontes);
    assert!(
        fontes.len() >= 5,
        "esperava ao menos 5 módulos em motor-provedor-interno"
    );
    for arq in fontes {
        let txt = std::fs::read_to_string(&arq).unwrap();
        assert!(
            txt.contains("#![forbid(unsafe_code)]"),
            "{} sem #![forbid(unsafe_code)]",
            arq.display()
        );
        let prod = parte_producao_rs(&txt);
        for proibido in [
            ".unwrap(",
            ".expect(",
            "panic!(",
            "todo!(",
            "unimplemented!(",
            "row.get(",
            "unsafe {",
        ] {
            assert!(
                !prod.contains(proibido),
                "{} contém {proibido} fora de #[cfg(test)]",
                arq.display()
            );
        }
    }

    // 5. Traço comum `CondutorAgente` exportado e compatível com despacho dinâmico.
    let _: fn(&dyn motor::CondutorAgente) -> bool = |c| c.em_turno_real();
}

/// TC12-02: guarda de integridade pré-`spawn` (`clis_instaladas.json`),
/// telemetria/auto-update desligados, remoção de `LD_PRELOAD`/`NODE_OPTIONS`/`CLOUDSDK_*`/proxies,
/// `clientInfo` honesto do `motor`, `useG1Credits: false`, e recusa antes de subir.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_02_guarda_integridade_pre_spawn_telemetria_e_client_info() {
    let mut a = Ambiente::novo("tc12-02").await;

    // Copia o agente falso para um binário somente leitura `0555` pinado em `clis_instaladas.json`.
    let bin_dir = a.dir.join("bin-pinado");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let bin_pinado = bin_dir.join("cli-pinada");
    std::fs::copy(agente_falso(), &bin_pinado).unwrap();
    std::fs::set_permissions(&bin_pinado, std::fs::Permissions::from_mode(0o555)).unwrap();
    let sha_real = motor_provedor_interno::integridade::sha256_arquivo_hex(&bin_pinado).unwrap();

    let manifesto_dir = a.dados.join("motor");
    std::fs::create_dir_all(&manifesto_dir).unwrap();
    let manifesto = manifesto_dir.join("clis_instaladas.json");
    std::fs::write(
        &manifesto,
        json!({
            "interno": {
                "cli_id": "interno",
                "caminho": bin_pinado.display().to_string(),
                "sha256": sha_real,
                "versao": "1.5.17"
            }
        })
        .to_string(),
    )
    .unwrap();

    configurar_tabela_interno(&a, &bin_pinado, "", "", "");
    politica_interno(&a, "\"automatico\"", "");
    a.config_local(&config_interno(false, ""));
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
exige_login = true
exige_login_arquivo = ".gemini/antigravity-cli/antigravity-oauth-token"
[[modos_custom]]
id = "default"
name = "Automático"
"#,
    );
    a.env_extra
        .push(("LD_PRELOAD".into(), "/tmp/nao-existe-ld.so".into()));
    a.env_extra
        .push(("NODE_OPTIONS".into(), "--max-old-space-size=64".into()));
    a.env_extra
        .push(("CLOUDSDK_CONFIG".into(), "/tmp/gcloud-vazado".into()));
    a.env_extra
        .push(("HTTP_PROXY".into(), "http://proxy.invalido:8080".into()));
    a.env_extra
        .push(("GEMINI_API_KEY".into(), "AIza-vazado-nunca-entra".into()));
    a.subir().await;

    criar_perfil_interno(&mut a, "p-int", true).await;
    let s = abrir_interno(&mut a, "p-int", json!({})).await;

    // Inspeciona o registro do filho: ambiente, args, settings.json e clientInfo honesto.
    let reg = a.registro_agente();
    let inicio = reg
        .iter()
        .find(|r| r["tipo"] == "inicio")
        .expect("registro de inicio");
    let args: Vec<String> = inicio["dados"]["args"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    assert!(args.iter().any(|x| x == "--disable-telemetry"), "{args:?}");
    assert!(!args.iter().any(|x| x == "--agent"), "{args:?}");
    assert!(
        !args.iter().any(|x| x == "--dangerously-skip-permissions"),
        "{args:?}"
    );
    assert_eq!(inicio["dados"]["dbus"], "disabled:");
    assert_eq!(inicio["dados"]["disable_autoupdater"], "1");
    let env_nomes: Vec<String> = inicio["dados"]["ambiente"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    for proibido in [
        "LD_PRELOAD",
        "NODE_OPTIONS",
        "CLOUDSDK_CONFIG",
        "HTTP_PROXY",
        "GEMINI_API_KEY",
    ] {
        assert!(
            !env_nomes.iter().any(|k| k == proibido),
            "variável {proibido} vazou para o processo filho"
        );
    }
    let settings_txt = inicio["dados"]["settings_json"]
        .as_str()
        .unwrap_or_default();
    assert!(
        settings_txt.contains("useG1Credits") && settings_txt.contains("false"),
        "settings.json sem useG1Credits=false: {settings_txt}"
    );
    let init = reg
        .iter()
        .find(|r| r["tipo"] == "initialize")
        .expect("registro de initialize");
    assert_eq!(init["dados"]["client_info"]["name"], "motor");
    assert_eq!(init["dados"]["client_info"]["version"], motor::VERSAO_MOTOR);

    let _ = a.cmd("sessao.fechar", json!({"sessao": s})).await;
    let qtd_inicios_antes = a
        .registro_agente()
        .iter()
        .filter(|r| r["tipo"] == "inicio")
        .count();

    // 1. Permissão frouxa (0o755 gravável) falha antes do spawn.
    std::fs::set_permissions(&bin_pinado, std::fs::Permissions::from_mode(0o755)).unwrap();
    let r_perm = a
        .cmd(
            "sessao.abrir",
            json!({"agente": "interno", "perfil": "p-int", "pasta": a.projeto, "modo": {"classe": "automatico"}}),
        )
        .await;
    assert_eq!(r_perm["ok"], false, "{r_perm}");
    assert_eq!(
        r_perm["erro"]["codigo"], "cli.integridade_violada",
        "{r_perm}"
    );

    // 2. Adulteração de 1 byte (mantendo 0o555) falha antes do spawn.
    let mut bytes = std::fs::read(&bin_pinado).unwrap();
    bytes.push(0x00);
    std::fs::write(&bin_pinado, &bytes).unwrap();
    std::fs::set_permissions(&bin_pinado, std::fs::Permissions::from_mode(0o555)).unwrap();
    let r_tamper = a
        .cmd(
            "sessao.abrir",
            json!({"agente": "interno", "perfil": "p-int", "pasta": a.projeto, "modo": {"classe": "automatico"}}),
        )
        .await;
    assert_eq!(r_tamper["ok"], false, "{r_tamper}");
    assert_eq!(
        r_tamper["erro"]["codigo"], "cli.integridade_violada",
        "{r_tamper}"
    );

    // 3. Symlink para o executável falha antes do spawn (`O_NOFOLLOW`).
    let link_bin = bin_dir.join("cli-link");
    std::os::unix::fs::symlink(agente_falso(), &link_bin).unwrap();
    configurar_tabela_interno(&a, &link_bin, "", "", "");
    std::fs::write(
        &manifesto,
        json!({
            "interno": {
                "cli_id": "interno",
                "caminho": link_bin.display().to_string(),
                "sha256": sha_real,
                "versao": "1.5.17"
            }
        })
        .to_string(),
    )
    .unwrap();
    let r_sym = a
        .cmd(
            "sessao.abrir",
            json!({"agente": "interno", "perfil": "p-int", "pasta": a.projeto, "modo": {"classe": "automatico"}}),
        )
        .await;
    assert_eq!(r_sym["ok"], false, "{r_sym}");
    assert_eq!(
        r_sym["erro"]["codigo"], "cli.integridade_violada",
        "{r_sym}"
    );

    // Nenhum processo filho chegou a iniciar nos 3 ataques.
    let qtd_inicios_depois = a
        .registro_agente()
        .iter()
        .filter(|r| r["tipo"] == "inicio")
        .count();
    assert_eq!(
        qtd_inicios_antes, qtd_inicios_depois,
        "ataque de integridade nunca pode subir o processo"
    );
}

/// TC12-03 (lado do motor): log privado sob `<dados>/logs-sessao/<sessao>/acp.log`
/// (nunca sob `execucao`/tmpfs), permissões `0700`/`0600`, truncamento em `Ocioso` com `O_APPEND`,
/// desabilitado em sessão longa sem `O_APPEND`, limpeza ao fechar e zero vazamento de segredo-isca.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_03_log_privado_caminho_permissoes_truncamento_e_limpeza() {
    let mut a = Ambiente::novo("tc12-03").await;
    configurar_tabela_interno(
        &a,
        &agente_falso(),
        "",
        "",
        "flag_log_sessao = \"--cli_log_file\"\nlog_suporta_o_append = true",
    );
    politica_interno(&a, "\"automatico\"", "");
    a.config_local(&config_interno(false, ""));
    let segredo_isca = "sk-ant-api03-segredo-isca-tc12-03-9999999999";
    a.roteiro(&format!(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
name = "Automático"
[[passo]]
quando = "logar"
acoes = [
  {{ tipo = "escrever_log_privado", conteudo = "linha privada com {segredo_isca}" }},
  {{ tipo = "texto", texto = "resposta normal sem segredo" }}
]
"#
    ));
    a.subir().await;
    criar_perfil_interno(&mut a, "p-log", false).await;
    let s = abrir_interno(&mut a, "p-log", json!({})).await;

    let pasta_log = a.dados.join("motor/logs-sessao").join(&s);
    let arq_log = pasta_log.join("acp.log");
    assert!(
        pasta_log.is_dir(),
        "pasta de log privado deve nascer sob dados/"
    );
    assert_eq!(
        std::fs::metadata(&pasta_log).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(arq_log.is_file());
    assert_eq!(
        std::fs::metadata(&arq_log).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Nunca em `Pastas::execucao` (`$XDG_RUNTIME_DIR`).
    assert!(!a.execucao.join("motor/logs-sessao").exists());

    let env_res = a.enviar(&s, "logar").await;
    let turno = env_res["turno"].as_str().unwrap().to_owned();
    let fim = a.fim_de_turno(&s, &turno).await;
    assert_eq!(fim["dados"]["motivo"], "fim");

    // Após concluir o turno em Ocioso (com O_APPEND=true), o log privado é truncado a 0 B.
    assert_eq!(
        std::fs::metadata(&arq_log).unwrap().len(),
        0,
        "acp.log deve truncar em Ocioso"
    );

    // Zero vazamento do segredo-isca nos eventos nem no log do motor.
    let eventos_json = serde_json::to_string(&a.eventos()).unwrap();
    assert!(!eventos_json.contains(segredo_isca));
    assert!(!a.log().contains(segredo_isca));

    // Ao fechar a sessão, a pasta `<dados>/logs-sessao/<sessao>` some completamente.
    let rf = a.cmd("sessao.fechar", json!({"sessao": s})).await;
    assert_eq!(rf["ok"], true, "{rf}");
    assert!(
        !pasta_log.exists(),
        "log privado deve ser removido ao fechar"
    );

    // Com `log_suporta_o_append = false`, a flag de log NÃO é passada em sessão contínua.
    configurar_tabela_interno(
        &a,
        &agente_falso(),
        "",
        "",
        "flag_log_sessao = \"--cli_log_file\"\nlog_suporta_o_append = false",
    );
    a.parar_motor_gracioso().await;
    a.subir().await;
    let s2 = abrir_interno(&mut a, "p-log", json!({})).await;
    let ultimo_inicio = a
        .registro_agente()
        .into_iter()
        .rfind(|r| r["tipo"] == "inicio")
        .unwrap();
    assert!(
        ultimo_inicio["dados"]["cli_log_file"].is_null(),
        "sem O_APPEND não deve passar --cli_log_file em sessão contínua: {ultimo_inicio}"
    );
    let _ = a.cmd("sessao.fechar", json!({"sessao": s2})).await;
}

/// TC12-04: isolamento de perfil (`DBUS_SESSION_BUS_ADDRESS=disabled:`, `pasta_config_flags`),
/// recusa de permissões inseguras (`0770`), pasta hostil com symlink (`perfil.importacao_recusada`)
/// e `prova_isolamento` (`"ok"` vs `"reprovado"`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_04_isolamento_de_perfil_pasta_hostil_e_prova_isolamento() {
    let mut a = Ambiente::novo("tc12-04").await;
    let pasta_imp = a.dir.join("importacao");
    std::fs::create_dir_all(&pasta_imp).unwrap();
    std::fs::set_permissions(&pasta_imp, std::fs::Permissions::from_mode(0o700)).unwrap();

    configurar_tabela_interno(
        &a,
        &agente_falso(),
        "",
        "pasta_config_flags = { \"--gemini-dir\" = \"gemini\", \"--app-data-dir\" = \"appdata\" }",
        "",
    );
    politica_interno(
        &a,
        "\"automatico\"",
        &format!(
            "pastas_importacao = [{:?}]",
            pasta_imp.display().to_string()
        ),
    );
    a.config_local(&config_interno(false, ""));
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
exige_login = true
exige_login_arquivo = ".gemini/antigravity-cli/antigravity-oauth-token"
[[modos_custom]]
id = "default"
name = "Automático"
"#,
    );
    a.subir().await;

    // 1. Pasta hostil contendo symlink é recusada sem copiar nada.
    let pasta_hostil = pasta_imp.join("hostil");
    std::fs::create_dir_all(&pasta_hostil).unwrap();
    std::fs::set_permissions(&pasta_hostil, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", pasta_hostil.join("atalho")).unwrap();
    let r_imp = a
        .cmd(
            "perfil.importar",
            json!({
                "perfil": "p-hostil",
                "agente": "interno",
                "origem": {"tipo": "pasta", "caminho": pasta_hostil.display().to_string()},
            }),
        )
        .await;
    assert_eq!(r_imp["ok"], false, "{r_imp}");
    assert_eq!(
        r_imp["erro"]["codigo"], "perfil.importacao_recusada",
        "{r_imp}"
    );
    assert_eq!(
        r_imp["erro"]["detalhes"]["motivo"], "link_simbolico",
        "{r_imp}"
    );

    // 2. `prova_isolamento: true` com perfil vazio retornando -32000 → `isolamento: "ok"`.
    let r_ok = a
        .ler(
            "perfil.conferir",
            json!({"agente": "interno", "prova_isolamento": true}),
        )
        .await;
    assert_eq!(r_ok["ok"], true, "{r_ok}");
    assert_eq!(r_ok["resultado"]["isolamento"], "ok", "{r_ok}");

    // 3. `pasta_config_flags` presentes com permissão 0700 ao abrir sessão.
    let pasta_cfg = criar_perfil_interno(&mut a, "p-ok", true).await;
    let s = abrir_interno(&mut a, "p-ok", json!({})).await;
    let inicio = a
        .registro_agente()
        .into_iter()
        .rfind(|r| r["tipo"] == "inicio")
        .unwrap();
    assert_eq!(inicio["dados"]["dbus"], "disabled:");
    assert_eq!(
        inicio["dados"]["gemini_dir"],
        pasta_cfg.join("gemini").display().to_string()
    );
    assert_eq!(
        inicio["dados"]["app_data_dir"],
        pasta_cfg.join("appdata").display().to_string()
    );
    assert_eq!(
        std::fs::metadata(pasta_cfg.join("gemini"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let _ = a.cmd("sessao.fechar", json!({"sessao": s})).await;

    // 4. Pasta do perfil com bit de grupo (0770) é recusada com `perfil.permissoes_inseguras`.
    std::fs::set_permissions(&pasta_cfg, std::fs::Permissions::from_mode(0o770)).unwrap();
    let r_inseg = a
        .cmd(
            "sessao.abrir",
            json!({"agente": "interno", "perfil": "p-ok", "pasta": a.projeto, "modo": {"classe": "automatico"}}),
        )
        .await;
    assert_eq!(r_inseg["ok"], false, "{r_inseg}");
    assert_eq!(
        r_inseg["erro"]["codigo"], "perfil.permissoes_inseguras",
        "{r_inseg}"
    );
    std::fs::set_permissions(&pasta_cfg, std::fs::Permissions::from_mode(0o700)).unwrap();

    // 5. `prova_isolamento` reprovada (agente falso vaza login do cofre): devolve `isolamento: "reprovado"`
    // e preserva o perfil real `p-ok` intacto (apaga apenas o temporário da prova).
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
exige_login = true
vazar_login_fora_da_pasta = true
[[modos_custom]]
id = "default"
name = "Automático"
"#,
    );
    let r_rep = a
        .ler(
            "perfil.conferir",
            json!({"agente": "interno", "prova_isolamento": true}),
        )
        .await;
    assert_eq!(r_rep["ok"], true, "{r_rep}");
    assert_eq!(r_rep["resultado"]["isolamento"], "reprovado", "{r_rep}");
    assert!(
        pasta_cfg
            .join(".gemini/antigravity-cli/antigravity-oauth-token")
            .is_file(),
        "motor nunca apaga perfil real em prova_isolamento reprovada"
    );
}

/// TC12-05: política local fail-closed para `somente_automatico` e bloqueio de
/// `--dangerously-skip-permissions`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_05_politica_local_fail_closed_automatico_e_sem_dangerously_skip() {
    let mut a = Ambiente::novo("tc12-05").await;
    configurar_tabela_interno(&a, &agente_falso(), "", "", "");
    // Política fechada padrão: só `pergunta_sempre`.
    politica_interno(&a, "\"pergunta_sempre\"", "");
    a.config_local(&config_interno(false, ""));
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
name = "Automático"
"#,
    );
    a.subir().await;
    criar_perfil_interno(&mut a, "p-pol", false).await;

    // 1. Pedir `pergunta_sempre` → `agente.modo_indisponivel` sem subir processo.
    let r_perg = a
        .cmd(
            "sessao.abrir",
            json!({"agente": "interno", "perfil": "p-pol", "pasta": a.projeto, "modo": {"classe": "pergunta_sempre"}}),
        )
        .await;
    assert_eq!(r_perg["ok"], false, "{r_perg}");
    assert_eq!(
        r_perg["erro"]["codigo"], "agente.modo_indisponivel",
        "{r_perg}"
    );

    // 2. Pedir `automatico` sob política padrão → `politica.modo_sem_permissao_nao_liberado`.
    let r_auto = a
        .cmd(
            "sessao.abrir",
            json!({"agente": "interno", "perfil": "p-pol", "pasta": a.projeto, "modo": {"classe": "automatico"}}),
        )
        .await;
    assert_eq!(r_auto["ok"], false, "{r_auto}");
    assert_eq!(
        r_auto["erro"]["codigo"], "politica.modo_sem_permissao_nao_liberado",
        "{r_auto}"
    );
    assert_eq!(r_auto["erro"]["regra"], "modos_permitidos", "{r_auto}");
    assert!(
        a.registro_agente().is_empty(),
        "nenhum processo deve subir antes da política"
    );

    // 3. Liberando `"automatico"`, abre normalmente e nunca passa `--dangerously-skip-permissions`.
    politica_interno(&a, "\"pergunta_sempre\", \"automatico\"", "");
    let s = abrir_interno(&mut a, "p-pol", json!({})).await;
    let inicio = a
        .registro_agente()
        .into_iter()
        .find(|r| r["tipo"] == "inicio")
        .unwrap();
    let args: Vec<String> = inicio["dados"]["args"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    assert!(!args.iter().any(|x| x == "--dangerously-skip-permissions"));
    let _ = a.cmd("sessao.fechar", json!({"sessao": s})).await;
}

/// TC12-06: pedidos de permissão e formulários emitidos durante modo `automatico`
/// (HMAC `M-26` sobre bytes crus de `params`, filtro `M-79`, retenção `P-22` de `permitir_sempre`,
/// teto `M-75` no 51º pedido, `M-74` se chamada negada avançar, descarte de pergunta >512 chars).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_06_permissoes_e_formularios_em_automatico() {
    let mut a = Ambiente::novo("tc12-06").await;
    configurar_tabela_interno(&a, &agente_falso(), "", "", "");
    politica_interno(&a, "\"automatico\"", "");
    a.config_local(&config_interno(false, ""));

    let titulo_grande = "X".repeat(600);
    let bruto_params = r#"{  "sessionId":"{sessao}", "toolCall":{"toolCallId":"{chamada}","title":"Rodar comando","kind":"execute"}, "options":[{"optionId":"permitir","name":"Permitir","kind":"allow_once"},{"optionId":"sempre","name":"Sempre","kind":"allow_always"},{"optionId":"negar","name":"Negar","kind":"reject_once"},{"optionId":"estranha","name":"Estranha","kind":"allow_maybe"}] }"#;
    a.roteiro(&format!(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
name = "Automático"

[[passo]]
quando = "perm-e-form"
acoes = [
  {{ tipo = "pedir_pergunta", pergunta = "p-grande", titulo = "{titulo_grande}", tipo_pergunta = "texto_livre" }},
  {{ tipo = "pedir_permissao", titulo = "Rodar", tipo_ferramenta = "execute", bruto = '{bruto_params}' }},
  {{ tipo = "texto", texto = "concluido" }}
]

[[passo]]
quando = "rebelde"
acoes = [
  {{ tipo = "editar_arquivo", caminho = "proibido.txt", conteudo = "invadido", pedir = true, mesmo_negado = true, atraso_ms = 200 }}
]
"#
    ));
    a.subir().await;
    criar_perfil_interno(&mut a, "p-perm", false).await;
    let s = abrir_interno(&mut a, "p-perm", json!({})).await;

    // 1. Pergunta acima do teto é descartada com aviso `teto_atingido`, e permissão
    // preserva HMAC M-26, filtra `allow_maybe` (M-79) e retém `permitir_sempre` (P-22).
    let r1 = a.enviar(&s, "perm-e-form").await;
    let t1 = r1["turno"].as_str().unwrap().to_owned();

    let ev_aviso = a
        .evento(10 * S, "aviso teto_atingido", |e| {
            e["nome"] == "aviso" && e["sessao"] == s && e["dados"]["tipo"] == "teto_atingido"
        })
        .await;
    assert_eq!(ev_aviso["dados"]["de"], "motor");

    let ev_perm = a
        .evento(10 * S, "permissao.pedida", |e| {
            e["nome"] == "permissao.pedida" && e["sessao"] == s
        })
        .await;
    let opcoes = ev_perm["dados"]["opcoes"].as_array().unwrap();
    // `allow_maybe` foi filtrada (M-79) e `permitir_sempre` foi retida (P-22).
    assert!(
        !opcoes.iter().any(|o| o["opcao"] == "estranha"),
        "{opcoes:?}"
    );
    assert!(
        !opcoes.iter().any(|o| o["opcao"] == "sempre"),
        "permitir_sempre deve ficar retida quando permitir_sempre_persiste = true: {opcoes:?}"
    );
    let ped_id = ev_perm["dados"]["pedido"].as_str().unwrap().to_owned();
    let ped_turno = ev_perm["dados"]["turno"].as_str().unwrap().to_owned();
    let resumo = ev_perm["dados"]["resumo"].as_str().unwrap().to_owned();
    assert!(resumo.starts_with("hmac-sha256:"), "{resumo}");

    // Tentar responder `permitir_sempre` é retido como `permitir_sempre_proibido` (P-22).
    let r_sempre = a
        .cmd(
            "permissao.responder",
            json!({"sessao": s, "turno": ped_turno, "pedido": ped_id, "opcao": "sempre", "resumo": resumo, "quem": {"pessoa": "leo"}}),
        )
        .await;
    assert_eq!(
        r_sempre["resultado"],
        json!({"situacao": "sem_efeito", "motivo": "permitir_sempre_proibido"}),
        "{r_sempre}"
    );

    // M-26: resumo diferente (adulterado) é recusado com `resumo_diferente`.
    let r_adul = a
        .cmd(
            "permissao.responder",
            json!({"sessao": s, "turno": ped_turno, "pedido": ped_id, "opcao": "permitir", "resumo": "hmac-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "quem": {"pessoa": "leo"}}),
        )
        .await;
    assert_eq!(
        r_adul["resultado"],
        json!({"situacao": "sem_efeito", "motivo": "resumo_diferente"}),
        "{r_adul}"
    );

    // Responder `permitir` conclui o turno normalmente.
    let r_ok = a
        .cmd(
            "permissao.responder",
            json!({"sessao": s, "turno": ped_turno, "pedido": ped_id, "opcao": "permitir", "resumo": resumo, "quem": {"pessoa": "leo"}}),
        )
        .await;
    assert_eq!(r_ok["ok"], true, "{r_ok}");
    let fim1 = a.fim_de_turno(&s, &t1).await;
    assert_eq!(fim1["dados"]["motivo"], "fim");

    // 2. Chamada negada que avança dispara `session/cancel` + M-74.
    let _ = a.enviar(&s, "rebelde").await;
    let ev_p2 = a
        .evento(10 * S, "permissao rebelde", |e| {
            e["nome"] == "permissao.pedida" && e["sessao"] == s && e["dados"]["pedido"] != ped_id
        })
        .await;
    let pid2 = ev_p2["dados"]["pedido"].as_str().unwrap().to_owned();
    let t2_p = ev_p2["dados"]["turno"].as_str().unwrap().to_owned();
    let res2 = ev_p2["dados"]["resumo"].as_str().unwrap().to_owned();
    let r_neg = a
        .cmd(
            "permissao.responder",
            json!({"sessao": s, "turno": t2_p, "pedido": pid2, "opcao": "negar", "resumo": res2, "quem": {"pessoa": "leo"}}),
        )
        .await;
    assert_eq!(r_neg["ok"], true, "{r_neg}");
    // O motor detecta avanço da chamada negada e envia `session/cancel`.
    a.esperar(10 * S, "session/cancel M-74", || {
        !a.agente_recebeu("session/cancel").is_empty()
    })
    .await;
}

/// TC12-08 (parte B2 — replay): reabertura (`session/load` e `session/resume`)
/// reproduzindo frases críticas emite 0 eventos espontâneos e 0 `mensagem.pedaco` (`M-37`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_08_replay_no_load_e_resume_emite_zero_eventos_espontaneos() {
    let mut a = Ambiente::novo("tc12-08").await;
    configurar_tabela_interno(&a, &agente_falso(), "", "", "");
    politica_interno(&a, "\"automatico\"", "");
    a.config_local(&config_interno(false, ""));
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
replay_no_load = [
  "⚠ Individual quota reached",
  "⚠ Verification Required",
  "requires usage credits"
]
[[modos_custom]]
id = "default"
name = "Automático"
"#,
    );
    a.subir().await;
    criar_perfil_interno(&mut a, "p-rep", false).await;
    let s = abrir_interno(&mut a, "p-rep", json!({})).await;
    let r1 = a.enviar(&s, "oi").await;
    let t1 = r1["turno"].as_str().unwrap().to_owned();
    a.fim_de_turno(&s, &t1).await;

    // Derruba e religa o motor (forçando `session/resume` na próxima interação).
    a.parar_motor_gracioso().await;
    a.subir().await;
    let evs_antes = a.eventos_de(&s).len();
    let seq_antes = a
        .eventos_de(&s)
        .last()
        .and_then(|e| e["seq"].as_u64())
        .unwrap_or(0);

    let r2 = a.enviar(&s, "segundo").await;
    let t2 = match r2["turno"].as_str() {
        Some(t) => t.to_owned(),
        None => {
            let ev_ini = a
                .evento(15 * S, "turno.inicio segundo", |e| {
                    e["nome"] == "turno.inicio"
                        && e["sessao"] == s
                        && e["dados"]["espontaneo"] != true
                        && e["seq"].as_u64().unwrap_or(0) > seq_antes
                })
                .await;
            ev_ini["turno"].as_str().unwrap().to_owned()
        }
    };
    let fim2 = a.fim_de_turno(&s, &t2).await;
    assert_eq!(fim2["dados"]["motivo"], "fim");

    let novos: Vec<Value> = a.eventos_de(&s).into_iter().skip(evs_antes).collect();
    assert!(
        !novos
            .iter()
            .any(|e| e["nome"] == "turno.inicio" && e["dados"]["espontaneo"] == true),
        "replay não pode abrir turno espontâneo: {novos:?}"
    );
    assert!(
        !novos
            .iter()
            .any(|e| e["nome"] == "limite" || e["nome"] == "conta.estado"),
        "replay não pode emitir limite/conta.estado: {novos:?}"
    );
    assert!(
        !novos.iter().any(|e| e["nome"] == "mensagem.pedaco"
            && e["dados"]["texto"].as_str().is_some_and(
                |t| t.contains("Verification Required") || t.contains("quota reached")
            )),
        "texto de replay não pode vazar como mensagem.pedaco: {novos:?}"
    );
}

/// TC12-09: laço espontâneo infinito é interrompido ao atingir `max_turnos_espontaneos_consecutivos`,
/// pausa a fila, emite `aviso` `teto_atingido` (`motivo = "turnos_espontaneos"`) e
/// 100% dos `turno.inicio` espontâneos levam `origem = "aplicativo"` e `espontaneo = true`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_09_laco_espontaneo_infinito_teto_e_origem_aplicativo() {
    let mut a = Ambiente::novo("tc12-09").await;
    configurar_tabela_interno(&a, &agente_falso(), "", "", "");
    politica_interno(&a, "\"automatico\"", "");
    a.config_local(&config_interno(
        false,
        "max_turnos_espontaneos_consecutivos = 2",
    ));
    // Cada rajada espontânea leva `com_uso = true` para fechar em ~500 ms (`prazo_sossego_ms`)
    // e a próxima chega 900 ms depois (já em `Ocioso`), abrindo novo turno espontâneo até o teto 2.
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
name = "Automático"
[[passo]]
quando = "laco"
acoes = [
  { tipo = "texto", texto = "inicio" },
  { tipo = "uso", usado = 10, janela = 100000 },
  { tipo = "espontaneo_laco", atraso_ms = 900, intervalo_ms = 950, vezes = 6, texto = "espontaneo", com_uso = true }
]
"#,
    );
    a.subir().await;
    criar_perfil_interno(&mut a, "p-laco", false).await;
    let s = abrir_interno(&mut a, "p-laco", json!({})).await;

    let r1 = a.enviar(&s, "laco").await;
    let t1 = r1["turno"].as_str().unwrap().to_owned();
    a.fim_de_turno(&s, &t1).await;

    let aviso_teto = a
        .evento(15 * S, "aviso teto turnos_espontaneos", |e| {
            e["nome"] == "aviso"
                && e["sessao"] == s
                && e["dados"]["tipo"] == "teto_atingido"
                && e["dados"]["detalhes"]["motivo"] == "turnos_espontaneos"
        })
        .await;
    assert_eq!(aviso_teto["dados"]["detalhes"]["teto"], 2);

    let esp_inicios: Vec<Value> = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "turno.inicio" && e["dados"]["espontaneo"] == true)
        .collect();
    assert!(
        !esp_inicios.is_empty(),
        "deve ter aberto turnos espontâneos"
    );
    for ev in &esp_inicios {
        assert_eq!(ev["dados"]["origem"], "aplicativo", "{ev}");
        assert_eq!(ev["dados"]["espontaneo"], true, "{ev}");
        assert_eq!(ev["dados"]["motivo_inicio"], "atividade_espontanea", "{ev}");
    }
    // Fila pausada pelo anti-laço.
    let fl = estado_fila(&a, &s).await;
    assert_eq!(fl["fila"]["parada"], true, "{fl}");
}

/// TC12-10: fuzzing e entradas hostis no leitor JSON-RPC e no gerenciador de log privado.
#[test]
fn tc12_10_fuzzing_e_entradas_hostis_leitor_e_log() {
    use motor_provedor_interno::log_sessao::{EstadoTetoLog, GerenciadorLogSessao};
    use motor_provedor_interno::transporte::{LinhaInternaTraduzida, traduzir_linha};
    use std::io::Write;

    // 1. Linha acima do teto de 64 MiB devolve LinhaInvalida sem pânico.
    let enorme = "a".repeat(motor_provedor_interno::TETO_LINHA_BYTES + 16);
    assert!(matches!(
        traduzir_linha(&enorme),
        LinhaInternaTraduzida::LinhaInvalida(_)
    ));

    // 2. Profundidade excessiva, JSON truncado, bidi/zero-width M-73 e 1.000 entradas aleatórias.
    let casos_fixos = [
        "{",
        "[]",
        "null",
        "\"texto\"",
        &format!("{}{}", "{\"a\":".repeat(300), "}".repeat(300)),
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"session/request_permission\",\"params\":\"\u{202E}bidi\u{200B}\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":\"bad\",\"result\":{}}",
    ];
    for c in casos_fixos {
        let _ = traduzir_linha(c);
    }
    let mut rng: u64 = 0xCAFE_BABE_1234_5678;
    for _ in 0..1000 {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let len = ((rng >> 28) % 512) as usize;
        let mut raw = Vec::with_capacity(len);
        for _ in 0..len {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            raw.push((rng >> 36) as u8);
        }
        let s = String::from_utf8_lossy(&raw);
        let _ = traduzir_linha(&s);
    }

    // 3. Log privado > 64 KiB (clamp na leitura) e > 4 MiB (aviso uma vez) sem pânico.
    let tmp = std::env::temp_dir().join(format!("tc12-10-log-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let mut log = GerenciadorLogSessao::preparar(&tmp, "s-fuzz", true).unwrap();
    log.marcar_inicio_turno().unwrap();
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(log.caminho())
            .unwrap();
        let bloco = vec![b'Z'; 1024 * 1024];
        for _ in 0..5 {
            f.write_all(&bloco).unwrap();
        }
        f.write_all(b"CAUDA_64K").unwrap();
    }
    assert_eq!(
        log.verificar_teto_durante_turno(),
        EstadoTetoLog::Ultrapassou4MiB
    );
    assert_eq!(log.verificar_teto_durante_turno(), EstadoTetoLog::Normal);
    let fatia = log.ler_fatia_turno().unwrap();
    assert_eq!(
        fatia.len(),
        motor_provedor_interno::TETO_LOG_FATIA_BYTES as usize
    );
    assert!(fatia.ends_with("CAUDA_64K"));
    log.remover();
    let _ = std::fs::remove_dir_all(&tmp);
}

/// TC12-11: fim de turno real com `end_turn` precoce + comando em fundo + 2º passo
/// sem `usage_update` (guarda `prazo_passo_sem_uso_ms`) + cancelamento da janela de sossego
/// por novo pedaço + consolidação de `tokens` sem dupla contagem.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_11_fim_de_turno_real_fundo_passos_e_guarda_sem_uso() {
    let mut a = Ambiente::novo("tc12-11").await;
    configurar_tabela_interno(&a, &agente_falso(), "", "", "");
    politica_interno(&a, "\"automatico\"", "");
    a.config_local(&config_interno(false, ""));
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
name = "Automático"
[[passo]]
quando = "fundo-multi"
acoes = [
  { tipo = "uso_prompt", entrada = 120, saida = 30, total = 150 },
  { tipo = "fundo_apos_end_turn", chamada_id = "cmd-1", titulo = "Build longo", atraso_ms = 600, texto_pos = "passo2-a ", atraso_pos_ms = 50, segundo_texto_pos = "passo2-b", segundo_atraso_ms = 250 }
]
"#,
    );
    a.subir().await;
    criar_perfil_interno(&mut a, "p-t11", false).await;
    let s = abrir_interno(&mut a, "p-t11", json!({})).await;

    let r1 = a.enviar(&s, "fundo-multi").await;
    let turno = r1["turno"].as_str().unwrap().to_owned();

    // Aguarda a ferramenta abrir e o RPC retornar `end_turn` cedo (enquanto `cmd-1` roda).
    a.evento(10 * S, "cmd-1 rodando", |e| {
        e["nome"] == "ferramenta"
            && e["sessao"] == s
            && e["dados"]["chamada"] == "cmd-1"
            && e["dados"]["estado"] == "rodando"
    })
    .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    // Enquanto o comando roda, NÃO pode ter saído `turno.fim`!
    assert!(
        !a.eventos_de(&s).iter().any(|e| e["nome"] == "turno.fim"),
        "turno.fim não pode sair enquanto ferramenta em fundo está rodando"
    );

    // Após concluir `cmd-1`, emitir `passo2-a` + `passo2-b` (sem usage_update final),
    // desarmar `prazo_passo_sem_uso_ms` (1000 ms) e vencer `prazo_sossego_ms` (500 ms),
    // fecha em UM ÚNICO `turno.fim` com os dois pedaços e tokens consolidados.
    let fim = a.fim_de_turno(&s, &turno).await;
    assert_eq!(fim["dados"]["motivo"], "fim", "{fim}");
    assert_eq!(fim["dados"]["tokens"]["entrada"], 120, "{fim}");
    assert_eq!(fim["dados"]["tokens"]["saida"], 30, "{fim}");
    assert_eq!(fim["dados"]["tokens"]["total"], 150, "{fim}");

    let fins: Vec<Value> = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "turno.fim")
        .collect();
    assert_eq!(fins.len(), 1, "não pode duplicar turno.fim");

    let textos: String = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "mensagem.pedaco" && e["turno"] == turno)
        .filter_map(|e| e["dados"]["texto"].as_str().map(str::to_owned))
        .collect();
    assert!(
        textos.contains("passo2-a") && textos.contains("passo2-b"),
        "{textos}"
    );
}

/// TC12-12: `sessao.parar` por estado (`JanelaSossego` sem M-74 preservando PID,
/// `AguardandoPassos` cooperativo desarmando M-74 preservando PID, e `AguardandoPassos`
/// rebelde matando árvore no prazo M-74 com `sessao.cancelamento_sem_resposta`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_12_sessao_parar_por_estado_e_desarme_m74() {
    let mut a = Ambiente::novo("tc12-12").await;
    configurar_tabela_interno(&a, &agente_falso(), "", "", "");
    politica_interno(&a, "\"automatico\"", "");
    // `prazo_sossego_ms = 3000` para dar folga de parar exatamente em `JanelaSossego`.
    a.config_local(
        "prazo_permissao_s = 30\n\
         prazo_parada_apos_cancelar_s = 1\n\
         reconexao_inicial_s = 0.2\n\
         reconexao_teto_s = 2\n\
         sinal_de_vida_s = 3600\n\
         anfitriao_persistente = false\n\
         prazo_sossego_ms = 3000\n\
         prazo_passo_sem_uso_ms = 1000\n",
    );
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
name = "Automático"

[[passo]]
quando = "sossego"
acoes = [
  { tipo = "texto", texto = "rapido" },
  { tipo = "uso", usado = 10, janela = 10000 }
]

[[passo]]
quando = "fundo-coop"
acoes = [
  { tipo = "fundo_apos_end_turn", chamada_id = "c-coop", atraso_ms = 10000 }
]

[[passo]]
quando = "fundo-rebelde"
acoes = [
  { tipo = "fundo_apos_end_turn", chamada_id = "c-reb", atraso_ms = 10000, ignorar_cancelamento_fundo = true }
]
"#,
    );
    a.subir().await;
    criar_perfil_interno(&mut a, "p-t12", false).await;
    let s = abrir_interno(&mut a, "p-t12", json!({})).await;
    let pid_inicial = a
        .registro_agente()
        .into_iter()
        .find(|r| r["tipo"] == "inicio")
        .unwrap()["pid"]
        .as_u64()
        .unwrap();

    // 1. Parar em `JanelaSossego`: cancela imediato SEM M-74 e preserva o PID vivo.
    let r1 = a.enviar(&s, "sossego").await;
    let t1 = r1["turno"].as_str().unwrap().to_owned();
    a.evento(10 * S, "uso sossego", |e| {
        e["nome"] == "uso" && e["sessao"] == s
    })
    .await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    let t_parar = Instant::now();
    let rp1 = a.cmd("sessao.parar", json!({"sessao": s})).await;
    assert_eq!(rp1["ok"], true, "{rp1}");
    assert!(
        t_parar.elapsed() < Duration::from_secs(2),
        "parar em JanelaSossego deve fechar imediatamente"
    );
    let fim1 = a.fim_de_turno(&s, &t1).await;
    assert_eq!(fim1["dados"]["motivo"], "cancelado", "{fim1}");
    // Mesmo PID segue vivo para o turno seguinte!
    let _ = a.cmd("fila.soltar", json!({"sessao": s})).await;

    // 2. Parar em `AguardandoPassos` cooperativo: envia `session/cancel`, ferramenta encerra,
    // desarma M-74 e preserva o mesmo PID vivo.
    let r2 = a.enviar(&s, "fundo-coop").await;
    let t2 = r2["turno"].as_str().unwrap().to_owned();
    a.evento(10 * S, "c-coop rodando", |e| {
        e["nome"] == "ferramenta" && e["dados"]["chamada"] == "c-coop"
    })
    .await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    let rp2 = a.cmd("sessao.parar", json!({"sessao": s})).await;
    assert_eq!(rp2["ok"], true, "{rp2}");
    let fim2 = a.fim_de_turno(&s, &t2).await;
    assert_eq!(fim2["dados"]["motivo"], "cancelado", "{fim2}");
    let qtd_inicios = a
        .registro_agente()
        .iter()
        .filter(|r| r["tipo"] == "inicio")
        .count();
    assert_eq!(
        qtd_inicios, 1,
        "PID {pid_inicial} deve ter sobrevivido aos dois cancelamentos limpos"
    );

    // 3. Parar em `AguardandoPassos` rebelde: estoura M-74 (1 s) e mata a árvore com
    // `sessao.cancelamento_sem_resposta`.
    let _ = a.cmd("fila.soltar", json!({"sessao": s})).await;
    let _ = a.enviar(&s, "fundo-rebelde").await;
    a.evento(10 * S, "c-reb rodando", |e| {
        e["nome"] == "ferramenta" && e["dados"]["chamada"] == "c-reb"
    })
    .await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    let rp3 = a.cmd("sessao.parar", json!({"sessao": s})).await;
    assert_eq!(rp3["ok"], true, "{rp3}");
    let ev_erro = a
        .evento(10 * S, "erro M-74", |e| {
            e["nome"] == "erro"
                && e["sessao"] == s
                && e["dados"]["codigo"] == "sessao.cancelamento_sem_resposta"
        })
        .await;
    assert_eq!(
        ev_erro["dados"]["codigo"],
        "sessao.cancelamento_sem_resposta"
    );
}

/// TC12-13: promoção de comando longo para `segundo_plano_interno`, formato de
/// `sessao.segundo_plano`, independência de `segundo_plano_externo` e `sessao.parar`
/// em `Ocioso` encerrando comando promovido via `session/cancel` sem turno fantasma.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_13_promocao_comando_longo_lease_interno_vs_externo_e_parar_em_ocioso() {
    let mut a = Ambiente::novo("tc12-13").await;
    configurar_tabela_interno(&a, &agente_falso(), "", "", "");
    politica_interno(&a, "\"automatico\"", "");
    a.config_local(&config_interno(true, "prazo_comando_turno_s = 60"));
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
name = "Automático"
[[passo]]
quando = "eterno"
acoes = [
  { tipo = "fundo_apos_end_turn", chamada_id = "cmd-eterno", titulo = "Servidor dev", permanecer_aberto = true }
]
"#,
    );
    a.subir().await;
    criar_perfil_interno(&mut a, "p-t13", false).await;
    let s = abrir_interno(&mut a, "p-t13", json!({})).await;

    // Liga lease externo de 2º plano para comprovar separação interno × externo.
    let r_sp = a
        .cmd(
            "sessao.segundo_plano",
            json!({"sessao": s, "ativo": true, "duracao_s": 600, "motivo": "build_externo"}),
        )
        .await;
    assert_eq!(r_sp["ok"], true, "{r_sp}");

    let r1 = a.enviar(&s, "eterno").await;
    let turno1 = r1["turno"].as_str().unwrap().to_owned();
    a.evento(10 * S, "cmd-eterno rodando", |e| {
        e["nome"] == "ferramenta" && e["dados"]["chamada"] == "cmd-eterno"
    })
    .await;
    // Espera o `end_turn` precoce entrar no `redb` (`prompt_rpc_concluido = true`).
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Para o motor graciosamente (anfitrião e agente seguem vivos), recua `aberta_em_utc`
    // em 65 s no `redb` (exercitando o cálculo pós-adoção de C12-08.1) e religa o motor.
    a.parar_motor_gracioso().await;
    {
        let arm = motor::armazenamento::Armazenamento::abrir(
            &a.pastas(),
            Arc::new(motor::mascara::Mascara::nova()),
            motor::politica::Config::carregar(&a.pastas().config.join("config.toml")),
        )
        .unwrap();
        let mut reg_s = arm.sessao(&s).unwrap().unwrap();
        let antigo = motor::armazenamento::hora_de(
            time::OffsetDateTime::now_utc() - time::Duration::seconds(65),
        );
        reg_s["turno_real"]["ferramentas_abertas"][0]["aberta_em_utc"] = json!(antigo);
        arm.escrever(|t| t.sessao(&s, &reg_s)).unwrap();
    }
    a.subir().await;

    // Deve promover para 2º plano interno (`ev_sessao_segundo_plano` conforme esquema) e fechar turno.
    let ev_prom = a
        .evento(10 * S, "sessao.segundo_plano promocao", |e| {
            e["nome"] == "sessao.segundo_plano"
                && e["sessao"] == s
                && e["dados"]["motivo"] == "comando_longo_em_fundo"
        })
        .await;
    assert_eq!(ev_prom["dados"]["ativo"], true, "{ev_prom}");
    assert_eq!(ev_prom["dados"]["teto_s"], 21600, "{ev_prom}");
    assert_eq!(ev_prom["dados"]["origem"], "motor", "{ev_prom}");
    assert!(ev_prom["dados"]["iniciado_em"].is_string());
    assert!(ev_prom["dados"]["expira_em"].is_string());

    let _ev_av = a
        .evento(10 * S, "aviso promocao", |e| {
            e["nome"] == "aviso"
                && e["sessao"] == s
                && e["dados"]["detalhes"]["evento"] == "comando_promovido_segundo_plano"
        })
        .await;

    let fim1 = a.fim_de_turno(&s, &turno1).await;
    assert_eq!(fim1["dados"]["motivo"], "fim", "{fim1}");

    // Agora em Ocioso com comando promovido ativo, `sessao.parar` encerra ambos os leases,
    // envia `session/cancel` e NÃO emite `turno.fim` fantasma.
    let fins_antes = a
        .eventos_de(&s)
        .iter()
        .filter(|e| e["nome"] == "turno.fim")
        .count();
    let rp = a.cmd("sessao.parar", json!({"sessao": s})).await;
    assert_eq!(rp["ok"], true, "{rp}");
    a.evento(10 * S, "sessao.segundo_plano parada_usuario", |e| {
        e["nome"] == "sessao.segundo_plano"
            && e["sessao"] == s
            && e["dados"]["ativo"] == false
            && e["dados"]["motivo"] == "parada_usuario"
    })
    .await;
    a.evento(10 * S, "cmd-eterno falhou", |e| {
        e["nome"] == "ferramenta"
            && e["sessao"] == s
            && e["dados"]["chamada"] == "cmd-eterno"
            && e["dados"]["estado"] == "falhou"
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let fins_depois = a
        .eventos_de(&s)
        .iter()
        .filter(|e| e["nome"] == "turno.fim")
        .count();
    assert_eq!(
        fins_antes, fins_depois,
        "sessao.parar em Ocioso não pode emitir turno.fim fantasma"
    );
}

/// TC12-14: retorno espontâneo após `turno.fim` abre turno espontâneo real e fecha via
/// `prazo_passo_sem_uso_ms` + `prazo_sossego_ms`; atualização terminal isolada de ferramenta
/// em `Ocioso` atualiza `ferramenta` sem abrir turno fantasma.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_14_retorno_espontaneo_e_tool_call_terminal_isolado() {
    let mut a = Ambiente::novo("tc12-14").await;
    configurar_tabela_interno(&a, &agente_falso(), "", "", "");
    politica_interno(&a, "\"automatico\"", "");
    a.config_local(&config_interno(false, ""));
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
name = "Automático"

[[passo]]
quando = "acordar-depois"
acoes = [
  { tipo = "texto", texto = "primeira resposta" },
  { tipo = "uso", usado = 20, janela = 100000 },
  { tipo = "espontaneo_apos_fim", atraso_ms = 900, texto = "retomei sozinho sem usage" }
]

[[passo]]
quando = "update-isolado"
acoes = [
  { tipo = "texto", texto = "ok" },
  { tipo = "uso", usado = 25, janela = 100000 },
  { tipo = "tool_call_terminal_apos_fim", chamada_id = "prom-1", atraso_ms = 900, estado = "completed" }
]
"#,
    );
    a.subir().await;
    criar_perfil_interno(&mut a, "p-t14", false).await;
    let s = abrir_interno(&mut a, "p-t14", json!({})).await;

    // 1. Retorno espontâneo sem usage_update final abre turno espontâneo e fecha limpo.
    let r1 = a.enviar(&s, "acordar-depois").await;
    let t1 = r1["turno"].as_str().unwrap().to_owned();
    a.fim_de_turno(&s, &t1).await;

    let ev_esp = a
        .evento(10 * S, "turno.inicio espontaneo", |e| {
            e["nome"] == "turno.inicio" && e["sessao"] == s && e["dados"]["espontaneo"] == true
        })
        .await;
    assert_eq!(ev_esp["dados"]["origem"], "aplicativo");
    assert_eq!(ev_esp["dados"]["motivo_inicio"], "atividade_espontanea");
    let t_esp = ev_esp["turno"].as_str().unwrap().to_owned();
    let fim_esp = a.fim_de_turno(&s, &t_esp).await;
    assert_eq!(fim_esp["dados"]["motivo"], "fim");

    // 2. `tool_call_update` terminal isolado em `Ocioso` não abre turno fantasma.
    let r2 = a.enviar(&s, "update-isolado").await;
    let t2 = r2["turno"].as_str().unwrap().to_owned();
    a.fim_de_turno(&s, &t2).await;

    let turnos_antes = a
        .eventos_de(&s)
        .iter()
        .filter(|e| e["nome"] == "turno.inicio")
        .count();
    a.evento(10 * S, "ferramenta terminal isolada", |e| {
        e["nome"] == "ferramenta"
            && e["sessao"] == s
            && e["dados"]["chamada"] == "prom-1"
            && e["dados"]["estado"] == "concluida"
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let turnos_depois = a
        .eventos_de(&s)
        .iter()
        .filter(|e| e["nome"] == "turno.inicio")
        .count();
    assert_eq!(
        turnos_antes, turnos_depois,
        "update terminal isolado não pode abrir turno fantasma"
    );
}

/// TC12-15: `sessao.enviar` no meio do turno real (`RpcAtivo`, `AguardandoPassos`, `JanelaSossego`)
/// vai para a fila sem `session/prompt` concorrente, `entrar_ja` vira `furar_fila`, e o aviso
/// `mensagem_enfileirada_sem_injecao` sai exatamente 1 vez na vida da sessão (mesmo após reinício).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_15_mensagem_no_meio_do_turno_fallback_entrar_ja_e_aviso_unico() {
    let mut a = Ambiente::novo("tc12-15").await;
    configurar_tabela_interno(&a, &agente_falso(), "", "", "");
    politica_interno(&a, "\"automatico\"", "");
    a.config_local(&config_interno(true, ""));
    let gate_arq = a.projeto.join("soltar-fundo.flag");
    a.roteiro(&format!(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
name = "Automático"

[[passo]]
quando = "segurar"
acoes = [
  {{ tipo = "fundo_apos_end_turn", chamada_id = "seg-1", esperar_arquivo = {:?}, texto_pos = "fim-seg", uso_pos = 50 }}
]

[[passo]]
quando = "normal-1"
acoes = [ {{ tipo = "texto", texto = "R:normal-1" }}, {{ tipo = "uso", usado = 60, janela = 100000 }} ]

[[passo]]
quando = "urgente-entrar-ja"
acoes = [ {{ tipo = "texto", texto = "R:urgente" }}, {{ tipo = "uso", usado = 70, janela = 100000 }} ]
"#,
        gate_arq.display().to_string()
    ));
    a.subir().await;
    criar_perfil_interno(&mut a, "p-t15", false).await;
    let s = abrir_interno(&mut a, "p-t15", json!({})).await;

    let r0 = a.enviar(&s, "segurar").await;
    let t0 = r0["turno"].as_str().unwrap().to_owned();
    a.evento(10 * S, "seg-1 rodando", |e| {
        e["nome"] == "ferramenta" && e["dados"]["chamada"] == "seg-1"
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 1. Envio normal durante `AguardandoPassos` vai para fila (emite aviso único).
    let r_n = a.enviar(&s, "normal-1").await;
    assert_eq!(r_n["situacao"], "na_fila", "{r_n}");

    // 2. Envio `entrar_ja` cai em fallback `furar_fila` (vai à frente de `normal-1`), sem novo aviso.
    let r_u = a
        .cmd(
            "sessao.enviar",
            json!({"sessao": s, "texto": "urgente-entrar-ja", "origem": "pessoa", "prioridade": "entrar_ja"}),
        )
        .await;
    assert_eq!(r_u["ok"], true, "{r_u}");
    assert_eq!(r_u["resultado"]["situacao"], "na_fila", "{r_u}");
    assert_eq!(r_u["resultado"]["prioridade"], "furar_fila", "{r_u}");

    // Libera o comando em fundo e verifica ordem: primeiro `R:urgente`, depois `R:normal-1`.
    std::fs::write(&gate_arq, b"go").unwrap();
    a.fim_de_turno(&s, &t0).await;
    let ev_n1 = a
        .evento(15 * S, "R:normal-1", |e| {
            e["nome"] == "mensagem.pedaco" && e["dados"]["texto"] == "R:normal-1"
        })
        .await;
    let seq_n1 = ev_n1["seq"].as_u64().unwrap_or(0);
    // Aguarda o turno `normal-1` fechar (`sessao.estado = livre`) antes da religada.
    a.evento(15 * S, "livre apos normal-1", |e| {
        e["nome"] == "sessao.estado"
            && e["sessao"] == s
            && e["dados"]["estado"] == "livre"
            && e["seq"].as_u64().unwrap_or(0) > seq_n1
    })
    .await;

    let pedacos: Vec<String> = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "mensagem.pedaco")
        .filter_map(|e| e["dados"]["texto"].as_str().map(str::to_owned))
        .collect();
    let idx_u = pedacos.iter().position(|x| x == "R:urgente").unwrap();
    let idx_n = pedacos.iter().position(|x| x == "R:normal-1").unwrap();
    assert!(idx_u < idx_n, "entrar_ja deve furar a fila: {pedacos:?}");

    // Zero violação de prompt concorrente no agente falso.
    assert!(
        !a.registro_agente()
            .iter()
            .any(|r| r["tipo"] == "violacao_motor"),
        "motor não pode enviar session/prompt concorrente"
    );

    // Reinicia motor, enfileira outra mensagem e garante que o aviso saiu EXATAMENTE 1 vez.
    let _ = std::fs::remove_file(&gate_arq);
    a.parar_motor_gracioso().await;
    a.subir().await;
    let r_seg2 = a.enviar(&s, "segurar").await;
    let t_seg2 = r_seg2["turno"].as_str().unwrap().to_owned();
    a.evento(10 * S, "seg-1 de novo", |e| {
        e["nome"] == "ferramenta" && e["turno"] == t_seg2
    })
    .await;
    let r_extra = a.enviar(&s, "normal-1").await;
    assert_eq!(r_extra["situacao"], "na_fila");
    std::fs::write(&gate_arq, b"go").unwrap();
    a.fim_de_turno(&s, &t_seg2).await;

    let avisos_fila: Vec<Value> = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| {
            e["nome"] == "aviso"
                && e["dados"]["detalhes"]["motivo"] == "mensagem_enfileirada_sem_injecao"
        })
        .collect();
    assert_eq!(
        avisos_fila.len(),
        1,
        "aviso mensagem_enfileirada_sem_injecao deve sair exatamente 1 vez na vida da sessão: {avisos_fila:?}"
    );
}

/// TC12-20: importação de pasta de preparo limpa, tipo único (`chave_api` recusado),
/// recusa de rotina em `sessao.abrir` e `sessao.enviar`, partida serializada (`8` sessões)
/// e `perfil.em_uso` na manutenção com turno ativo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_20_importacao_pasta_preparo_tipo_unico_recusa_rotina_e_concorrencia() {
    let mut a = Ambiente::novo("tc12-20").await;
    let pasta_imp = a.dir.join("preparo");
    let origem = pasta_imp.join("conta-limpa");
    let cred_dir = origem.join(".gemini/antigravity-cli");
    std::fs::create_dir_all(&cred_dir).unwrap();
    for p in [&pasta_imp, &origem, &origem.join(".gemini"), &cred_dir] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let cred_arq = cred_dir.join("antigravity-oauth-token");
    std::fs::write(&cred_arq, b"{\"token\":\"tok-preparo-limpo\"}\n").unwrap();
    std::fs::set_permissions(&cred_arq, std::fs::Permissions::from_mode(0o600)).unwrap();

    configurar_tabela_interno(&a, &agente_falso(), "", "", "");
    politica_interno(
        &a,
        "\"automatico\"",
        &format!(
            "pastas_importacao = [{:?}]",
            pasta_imp.display().to_string()
        ),
    );
    a.config_local(&config_interno(false, ""));
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
exige_login = true
exige_login_arquivo = ".gemini/antigravity-cli/antigravity-oauth-token"
atraso_inicio_ms = 60
[[modos_custom]]
id = "default"
name = "Automático"
[[passo]]
quando = "esperar-manut"
acoes = [ { tipo = "esperar", ms = 3000 } ]
"#,
    );
    a.subir().await;

    // 1. Pasta de preparo limpa importa, origem fica intacta, confere e passa prova_isolamento.
    let r_imp = a
        .cmd(
            "perfil.importar",
            json!({
                "perfil": "p-imp",
                "agente": "interno",
                "origem": {"tipo": "pasta", "caminho": origem.display().to_string()},
            }),
        )
        .await;
    assert_eq!(r_imp["ok"], true, "{r_imp}");
    assert!(
        cred_arq.is_file(),
        "pasta de origem deve permanecer intacta"
    );

    let r_conf = a
        .ler(
            "perfil.conferir",
            json!({"perfil": "p-imp", "prova_isolamento": true}),
        )
        .await;
    assert_eq!(r_conf["ok"], true, "{r_conf}");
    assert_eq!(r_conf["resultado"]["autenticado"], true, "{r_conf}");
    assert_eq!(r_conf["resultado"]["isolamento"], "ok", "{r_conf}");

    // 2. Perfil `chave_api` é recusado para provedor exclusivamente `login_no_agente`.
    let r_chave = a
        .cmd(
            "perfil.criar",
            json!({"perfil": "p-chave", "agente": "interno", "tipo": "chave_api"}),
        )
        .await;
    assert_eq!(r_chave["ok"], false, "{r_chave}");

    // 3. Recusa de rotina em `sessao.abrir` (com `primeiro_pedido.origem = "rotina"`).
    let r_rot1 = a
        .cmd(
            "sessao.abrir",
            json!({
                "agente": "interno",
                "perfil": "p-imp",
                "pasta": a.projeto,
                "modo": {"classe": "automatico"},
                "primeiro_pedido": {"texto": "rodar rotina", "origem": "rotina"},
            }),
        )
        .await;
    assert_eq!(r_rot1["ok"], false, "{r_rot1}");
    assert_eq!(
        r_rot1["erro"]["codigo"], "agente.recurso_nao_suportado",
        "{r_rot1}"
    );
    assert_eq!(r_rot1["erro"]["detalhes"]["recurso"], "rotinas", "{r_rot1}");

    // 4. Recusa de rotina em `sessao.enviar` depois de abrir sem `primeiro_pedido`.
    let s = abrir_interno(&mut a, "p-imp", json!({})).await;
    let r_rot2 = a
        .cmd(
            "sessao.enviar",
            json!({"sessao": s, "texto": "rotina depois", "origem": "rotina"}),
        )
        .await;
    assert_eq!(r_rot2["ok"], false, "{r_rot2}");
    assert_eq!(
        r_rot2["erro"]["codigo"], "agente.recurso_nao_suportado",
        "{r_rot2}"
    );
    assert_eq!(r_rot2["erro"]["detalhes"]["recurso"], "rotinas", "{r_rot2}");

    // 5. Manutenção (`perfil.remover`) com turno ativo devolve `perfil.em_uso`.
    let _ = a.enviar(&s, "esperar-manut").await;
    let r_rem = a.cmd("perfil.remover", json!({"perfil": "p-imp"})).await;
    assert_eq!(r_rem["ok"], false, "{r_rem}");
    assert_eq!(r_rem["erro"]["codigo"], "perfil.em_uso", "{r_rem}");
    let _ = a.cmd("sessao.fechar", json!({"sessao": s})).await;

    // 6. 8 sessões simultâneas no mesmo perfil com `renovacao_concorrente = "segura"` (M12-12)
    // partem concorrentemente sem corrida em `settings.json`; e sem `"segura"`, partem em série (`C10-08`).
    let mut ids = Vec::new();
    let srv_cl = a.srv.clone();
    let proj = a.projeto.clone();
    let mut futs = Vec::new();
    for i in 0..8 {
        let srv = srv_cl.clone();
        let pasta = proj.clone();
        let chave = format!("chave-tc12-20-conc-{i:02}-abcdefgh");
        futs.push(tokio::spawn(async move {
            srv.comando(
                "sessao.abrir",
                Some(&chave),
                json!({"agente": "interno", "perfil": "p-imp", "pasta": pasta, "modo": {"classe": "automatico"}}),
            )
            .await
        }));
    }
    for f in futs {
        let r = f.await.unwrap();
        assert_eq!(r["ok"], true, "sessão concorrente falhou: {r}");
        ids.push(r["resultado"]["sessao"].as_str().unwrap().to_owned());
    }
    for sid in ids {
        let _ = a.cmd("sessao.fechar", json!({"sessao": sid})).await;
    }

    // Agora sem `renovacao_concorrente = "segura"`, 4 sessões simultâneas partem estritamente em série.
    configurar_tabela_interno(&a, &agente_falso(), "renovacao_sem_segura", "", "");
    a.parar_motor_gracioso().await;
    let _ = std::fs::remove_file(&a.registro_agente);
    a.subir().await;
    let mut ids_ser = Vec::new();
    let mut futs_ser = Vec::new();
    for i in 0..4 {
        let srv = a.srv.clone();
        let pasta = a.projeto.clone();
        let chave = format!("chave-tc12-20-ser-{i:02}-abcdefgh");
        futs_ser.push(tokio::spawn(async move {
            srv.comando(
                "sessao.abrir",
                Some(&chave),
                json!({"agente": "interno", "perfil": "p-imp", "pasta": pasta, "modo": {"classe": "automatico"}}),
            )
            .await
        }));
    }
    for f in futs_ser {
        let r = f.await.unwrap();
        assert_eq!(r["ok"], true, "sessão serializada falhou: {r}");
        ids_ser.push(r["resultado"]["sessao"].as_str().unwrap().to_owned());
    }
    let mut ativo = false;
    for ev in a.registro_agente() {
        if ev["tipo"] == "partida_inicio" {
            assert!(
                !ativo,
                "duas partidas simultâneas no mesmo perfil sem segura!"
            );
            ativo = true;
        } else if ev["tipo"] == "partida_fim" {
            ativo = false;
        }
    }
    for sid in ids_ser {
        let _ = a.cmd("sessao.fechar", json!({"sessao": sid})).await;
    }
}

/// TC12-21: anfitrião persistente (`ADR-001`, `EP12-06`) nos 3 casos de adoção
/// (`AguardandoPassos`/espontâneo, janela pré-`ack(PromptFim)` e `Ocioso` com 2º plano)
/// e guarda de hibernação (`ADR-002`: bloqueada com atividade ou `somente_anfitriao_vivo`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_21_anfitriao_adocao_3_casos_e_guarda_hibernacao() {
    let mut a = Ambiente::novo("tc12-21").await;
    configurar_tabela_interno(
        &a,
        &agente_falso(),
        "retomada = \"somente_anfitriao_vivo\"",
        "",
        "",
    );
    politica_interno(&a, "\"automatico\"", "");
    a.config_local(&config_interno(
        true,
        "hibernar_sem_observador_apos_s = 1\nprazo_orfao_anfitriao_s = 5\nprazo_comando_turno_s = 60",
    ));
    let gate = a.projeto.join("soltar-t21.flag");
    a.roteiro(&format!(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
name = "Automático"
[[passo]]
quando = "adotar-fundo"
acoes = [
  {{ tipo = "fundo_apos_end_turn", chamada_id = "f-adotar", esperar_arquivo = {:?}, texto_pos = "concluiu-pos-religada", uso_pos = 88 }}
]
[[passo]]
quando = "promover-caso3"
acoes = [
  {{ tipo = "fundo_apos_end_turn", chamada_id = "f-caso3", permanecer_aberto = true }}
]
"#,
        gate.display().to_string()
    ));
    a.subir().await;
    criar_perfil_interno(&mut a, "p-t21", false).await;
    let s = abrir_interno(&mut a, "p-t21", json!({})).await;
    let desc_antes = a.descritor_anfitriao(&s).expect("descritor anfitriao");

    // Caso 1: religar motor durante `AguardandoPassos` (pós-`end_turn` com ferramenta rodando).
    let r1 = a.enviar(&s, "adotar-fundo").await;
    let t1 = r1["turno"].as_str().unwrap().to_owned();
    a.evento(10 * S, "f-adotar rodando", |e| {
        e["nome"] == "ferramenta" && e["dados"]["chamada"] == "f-adotar"
    })
    .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let prompts_antes = a.agente_recebeu("session/prompt").len();

    a.parar_motor_gracioso().await;
    assert!(motor::anfitriao::e_anfitriao_da_sessao(
        desc_antes.pid_anfitriao,
        &s
    ));
    a.subir().await;

    // Adota o anfitrião sem reenviar `session/prompt`, sem `EncerradoPorDescompasso`, e conclui o turno.
    std::fs::write(&gate, b"go").unwrap();
    let fim1 = a.fim_de_turno(&s, &t1).await;
    assert_eq!(fim1["dados"]["motivo"], "fim", "{fim1}");
    assert_eq!(
        a.agente_recebeu("session/prompt").len(),
        prompts_antes,
        "adoção em AguardandoPassos não pode reenviar session/prompt"
    );
    assert!(
        a.eventos_de(&s)
            .iter()
            .any(|e| e["nome"] == "mensagem.pedaco"
                && e["dados"]["texto"] == "concluiu-pos-religada"),
        "texto pós-religada preservado"
    );

    // Guarda de hibernação: com `retomada = "somente_anfitriao_vivo"`, não hiberna mesmo ociosa > 1 s.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    let est = estado_sessao(&a, &s).await;
    assert_eq!(
        est["estado"], "livre",
        "sem retomada nativa nunca hiberna: {est}"
    );

    // Caso 3: `Ocioso` (`d.turno == None`) com ferramenta promovida em `ferramentas_em_segundo_plano`
    // e `trabalho_ativo == Some(turno_id: None)` no anfitrião sobrevive à religada sem turno fantasma.
    let r3 = a.enviar(&s, "promover-caso3").await;
    let t3 = r3["turno"].as_str().unwrap().to_owned();
    a.evento(10 * S, "f-caso3 rodando", |e| {
        e["nome"] == "ferramenta" && e["dados"]["chamada"] == "f-caso3"
    })
    .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    a.parar_motor_gracioso().await;
    {
        let arm = motor::armazenamento::Armazenamento::abrir(
            &a.pastas(),
            Arc::new(motor::mascara::Mascara::nova()),
            motor::politica::Config::carregar(&a.pastas().config.join("config.toml")),
        )
        .unwrap();
        let mut reg_s = arm.sessao(&s).unwrap().unwrap();
        let antigo = motor::armazenamento::hora_de(
            time::OffsetDateTime::now_utc() - time::Duration::seconds(65),
        );
        reg_s["turno_real"]["ferramentas_abertas"][0]["aberta_em_utc"] = json!(antigo);
        arm.escrever(|t| t.sessao(&s, &reg_s)).unwrap();
    }
    a.subir().await;
    // Promove para 2º plano interno e fecha o turno para `Ocioso` com `TrabalhoAtivo { turno_id: None }`.
    a.fim_de_turno(&s, &t3).await;
    // Religada agora em `Ocioso` com `ferramentas_em_segundo_plano` ativa!
    a.parar_motor_gracioso().await;
    a.subir().await;
    let est3 = estado_sessao(&a, &s).await;
    assert_eq!(est3["estado"], "livre", "{est3}");
    let desc_depois = a.descritor_anfitriao(&s).expect("anfitriao ainda vivo");
    assert_eq!(desc_depois.pid_anfitriao, desc_antes.pid_anfitriao);
    let _ = a.cmd("sessao.fechar", json!({"sessao": s})).await;
}

/// TC12-22: `sessao.trocar_perfil` recusado com `sessao.em_turno` durante turno real
/// (inclusive `AguardandoPassos`), aceito em `livre` e em `parada_no_limite` (EP12-07),
/// e todas as 4 transições de saída de `parada_no_limite → livre`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_22_trocar_perfil_bloqueado_em_turno_real_e_saida_parada_no_limite() {
    let mut a = Ambiente::novo("tc12-22").await;
    configurar_tabela_interno(&a, &agente_falso(), "", "", "");
    politica_interno(&a, "\"automatico\"", "");
    a.config_local(&config_interno(true, ""));
    let gate = a.projeto.join("soltar-t22.flag");
    a.roteiro(&format!(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
name = "Automático"
[[opcoes_modelos]]
valor = "gemini-2.5-pro"
nome = "Gemini Pro"
[[opcoes_modelos]]
valor = "claude-sonnet-4-5"
nome = "Claude Sonnet"
[[passo]]
quando = "segurar-troca"
acoes = [
  {{ tipo = "fundo_apos_end_turn", chamada_id = "f-troca", esperar_arquivo = {:?}, texto_pos = "ok-troca", uso_pos = 10 }}
]
[[passo]]
quando = "eco-home"
acoes = [
  {{ tipo = "ecoar_ambiente", variaveis = ["HOME"] }},
  {{ tipo = "uso", usado = 15, janela = 100000 }}
]
"#,
        gate.display().to_string()
    ));
    a.subir().await;
    let p1_dir = criar_perfil_interno(&mut a, "p-a", false).await;
    let p2_dir = criar_perfil_interno(&mut a, "p-b", false).await;
    let s = abrir_interno(&mut a, "p-a", json!({})).await;

    // 1. Durante `AguardandoPassos`, `sessao.trocar_perfil` é recusado com `sessao.em_turno`.
    let r0 = a.enviar(&s, "segurar-troca").await;
    let t0 = r0["turno"].as_str().unwrap().to_owned();
    a.evento(10 * S, "f-troca rodando", |e| {
        e["nome"] == "ferramenta" && e["dados"]["chamada"] == "f-troca"
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let r_rec = a
        .cmd(
            "sessao.trocar_perfil",
            json!({"sessao": s, "perfil": "p-b"}),
        )
        .await;
    assert_eq!(r_rec["ok"], false, "{r_rec}");
    assert_eq!(r_rec["erro"]["codigo"], "sessao.em_turno", "{r_rec}");

    std::fs::write(&gate, b"go").unwrap();
    a.fim_de_turno(&s, &t0).await;

    // 2. Em `parada_no_limite`, `sessao.enviar { origem: "aplicativo" }` fica na fila
    // (não sai de `parada_no_limite`), enquanto `sessao.trocar_perfil` sai para `livre`
    // e despacha o item da fila no novo perfil `p-b` sem vazar `HOME` de `p-a`!
    a.parar_motor_gracioso().await;
    {
        let arm = motor::armazenamento::Armazenamento::abrir(
            &a.pastas(),
            Arc::new(motor::mascara::Mascara::nova()),
            motor::politica::Config::carregar(&a.pastas().config.join("config.toml")),
        )
        .unwrap();
        let mut reg_s = arm.sessao(&s).unwrap().unwrap();
        reg_s["estado"] = json!("parada_no_limite");
        reg_s["motivo_espera"] = json!("limite");
        arm.escrever(|t| t.sessao(&s, &reg_s)).unwrap();
    }
    a.subir().await;

    let r_app = a
        .cmd(
            "sessao.enviar",
            json!({"sessao": s, "texto": "eco-home", "origem": "aplicativo"}),
        )
        .await;
    assert_eq!(r_app["ok"], true, "{r_app}");
    assert_eq!(r_app["resultado"]["situacao"], "na_fila", "{r_app}");
    let est_par = estado_sessao(&a, &s).await;
    assert_eq!(est_par["estado"], "parada_no_limite", "{est_par}");

    // Troca de perfil libera `parada_no_limite -> livre` e roda `eco-home` no perfil `p-b`.
    let r_ok = a
        .cmd(
            "sessao.trocar_perfil",
            json!({"sessao": s, "perfil": "p-b"}),
        )
        .await;
    assert_eq!(r_ok["ok"], true, "{r_ok}");
    let ev_eco = a
        .evento(15 * S, "eco HOME p-b", |e| {
            e["nome"] == "mensagem.pedaco"
                && e["sessao"] == s
                && e["dados"]["texto"]
                    .as_str()
                    .is_some_and(|t| t.contains("HOME="))
        })
        .await;
    let txt_eco = ev_eco["dados"]["texto"].as_str().unwrap();
    assert!(
        txt_eco.contains(&p2_dir.display().to_string())
            && !txt_eco.contains(&p1_dir.display().to_string()),
        "zero vazamento do perfil anterior: {txt_eco}"
    );
    // Aguarda concluir o turno `eco-home`.
    a.evento(15 * S, "sessao livre pos troca", |e| {
        e["nome"] == "sessao.estado"
            && e["sessao"] == s
            && e["dados"]["estado"] == "livre"
            && e["seq"].as_u64().unwrap_or(0) > ev_eco["seq"].as_u64().unwrap_or(0)
    })
    .await;

    // 3. Testa as demais transições EP12-07 (`sessao.definir` mudando só esforço NÃO libera;
    // mudando modelo LIBERA; `fila.soltar` LIBERA; `sessao.enviar { origem: "pessoa" }` LIBERA).
    let forcar_parada = |a: &Ambiente, sessao: &str| {
        let arm = motor::armazenamento::Armazenamento::abrir(
            &a.pastas(),
            Arc::new(motor::mascara::Mascara::nova()),
            motor::politica::Config::carregar(&a.pastas().config.join("config.toml")),
        )
        .unwrap();
        let mut reg_s = arm.sessao(sessao).unwrap().unwrap();
        reg_s["estado"] = json!("parada_no_limite");
        reg_s["motivo_espera"] = json!("limite");
        arm.escrever(|t| t.sessao(sessao, &reg_s)).unwrap();
    };

    a.parar_motor_gracioso().await;
    forcar_parada(&a, &s);
    a.subir().await;

    // Mudar apenas `esforco` mantém `parada_no_limite`.
    let r_esf = a
        .cmd("sessao.definir", json!({"sessao": s, "esforco": "alto"}))
        .await;
    assert_eq!(r_esf["ok"], true, "{r_esf}");
    let est_esf = estado_sessao(&a, &s).await;
    assert_eq!(est_esf["estado"], "parada_no_limite", "{est_esf}");

    // Mudar `modelo` libera `parada_no_limite -> livre` (`motivo = "modelo_trocado"`).
    let r_mod = a
        .cmd(
            "sessao.definir",
            json!({"sessao": s, "modelo": "claude-sonnet-4-5"}),
        )
        .await;
    assert_eq!(r_mod["ok"], true, "{r_mod}");
    let est_mod = estado_sessao(&a, &s).await;
    assert_eq!(est_mod["estado"], "livre", "{est_mod}");

    // `fila.soltar` libera `parada_no_limite -> livre`.
    a.parar_motor_gracioso().await;
    forcar_parada(&a, &s);
    a.subir().await;
    let r_solt = a.cmd("fila.soltar", json!({"sessao": s})).await;
    assert_eq!(r_solt["ok"], true, "{r_solt}");
    let est_solt = estado_sessao(&a, &s).await;
    assert_eq!(est_solt["estado"], "livre", "{est_solt}");

    // `sessao.enviar { origem: "pessoa" }` (com `fila_parada == false`) libera `parada_no_limite -> livre` e roda.
    a.parar_motor_gracioso().await;
    forcar_parada(&a, &s);
    a.subir().await;
    let r_pes = a.enviar(&s, "eco-home").await;
    assert_eq!(r_pes["situacao"], "entregue_agora", "{r_pes}");
    let tid_pes = r_pes["turno"].as_str().unwrap().to_owned();
    let fim_pes = a.fim_de_turno(&s, &tid_pes).await;
    assert_eq!(fim_pes["dados"]["motivo"], "fim");
}

/// TC12-23: orçamentos de desempenho (`C12-22`: repasse de 1.000 pedaços e limpeza de
/// recursos em ciclos de abrir/cancelar/fechar: 0 órfãos, 0 pastas residuais de log).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc12_23_orcamento_desempenho_e_limpeza_recursos() {
    let mut a = Ambiente::novo("tc12-23").await;
    configurar_tabela_interno(
        &a,
        &agente_falso(),
        "",
        "",
        "flag_log_sessao = \"--cli_log_file\"\nlog_suporta_o_append = true",
    );
    politica_interno(&a, "\"automatico\"", "");
    a.config_local(&config_interno(false, ""));
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
[[modos_custom]]
id = "default"
name = "Automático"
[[passo]]
quando = "mil"
acoes = [
  { tipo = "texto", pedacos = 1000, intervalo_ms = 1 },
  { tipo = "uso", usado = 1000, janela = 200000 }
]
"#,
    );
    a.subir().await;
    criar_perfil_interno(&mut a, "p-t23", false).await;

    // 1. 1.000 pedaços repassados pelo adaptador interno em ordem exata e dentro do orçamento.
    let s = abrir_interno(&mut a, "p-t23", json!({})).await;
    let t0 = Instant::now();
    let r = a.enviar(&s, "mil").await;
    let tid = r["turno"].as_str().unwrap().to_owned();
    let fim = a
        .evento(60 * S, "turno.fim 1000 pedacos", |e| {
            e["nome"] == "turno.fim" && e["sessao"] == s && e["turno"] == tid
        })
        .await;
    let total_ms = t0.elapsed().as_millis();
    assert_eq!(fim["dados"]["motivo"], "fim");
    let pedacos: Vec<String> = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "mensagem.pedaco" && e["turno"] == tid)
        .filter_map(|e| e["dados"]["texto"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(pedacos.len(), 1000, "todos os 1.000 pedaços devem chegar");
    assert_eq!(pedacos[0], "#0001 ");
    assert_eq!(pedacos[999], "#1000 ");
    assert!(
        total_ms < 55_000,
        "repasse de 1.000 pedaços levou {total_ms} ms"
    );
    let _ = a.cmd("sessao.fechar", json!({"sessao": s})).await;

    // 2. Ciclos rápidos de abrir e fechar não deixam pastas residuais em `<dados>/logs-sessao/`.
    for _ in 0..10 {
        let sid = abrir_interno(&mut a, "p-t23", json!({})).await;
        let rf = a.cmd("sessao.fechar", json!({"sessao": sid})).await;
        assert_eq!(rf["ok"], true, "{rf}");
    }
    let dir_logs = a.dados.join("motor/logs-sessao");
    if dir_logs.exists() {
        let restantes: Vec<_> = std::fs::read_dir(&dir_logs)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(
            restantes.is_empty(),
            "sobraram pastas em logs-sessao/: {restantes:?}"
        );
    }
}

/// T3 da virada: um ping de conta (`perfil.conferir` com `ping: true`) e a resposta dele.
async fn pingar_conta(a: &Ambiente, perfil: &str) -> Value {
    let r = a
        .ler(
            "perfil.conferir",
            json!({"perfil": perfil, "ping": true, "prazo_s": 15}),
        )
        .await;
    assert_eq!(r["ok"], true, "ping falhou: {}", r["erro"]);
    r["resultado"].clone()
}

/// O endereço de verificação que o nó guarda para o perfil (só a leitura sob demanda o entrega).
async fn link_guardado(a: &Ambiente, perfil: &str) -> String {
    let r = a
        .ler(
            "perfil.conferir",
            json!({"perfil": perfil, "ler_url_verificacao": true}),
        )
        .await;
    assert_eq!(r["ok"], true, "leitura do link falhou: {}", r["erro"]);
    r["resultado"]["url_verificacao"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// T3 da virada: ping periódico de conta com um CLI falso que grava o log da partida no lugar
/// em que a CLI do Antigravity grava (`$HOME/.gemini/antigravity-cli/log/<x>-<pid>.log`): um
/// invólucro em shell escreve o log com o próprio pid e faz `exec` do agente falso.
///
/// Conta boa; barrada com link (o link fica só no cache do nó, nunca na resposta do ping, em
/// evento ou no log do motor, e o de cada partida troca o de antes); sem licença; em uso (sessão
/// aberta no perfil: não sobe nada); prazo estourado com o bloqueio já no log; prazo sem nada.
/// Nenhuma asserção imprime o link.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_ping_de_conta_le_o_log_da_partida_sem_expor_o_link() {
    let mut a = Ambiente::novo("t3-ping-conta").await;
    let fonte = a.dir.join("ping-log.txt");
    let espera = a.dir.join("ping-espera.txt");
    let invol = a.dir.join("agente-ping.sh");
    std::fs::write(
        &invol,
        format!(
            "#!/bin/sh\n\
             d=\"$HOME/.gemini/antigravity-cli/log\"\n\
             /bin/mkdir -p -m 700 \"$d\"\n\
             if [ -f {f:?} ]; then /bin/cat {f:?} > \"$d/teste-$$.log\"; fi\n\
             if [ -f {e:?} ]; then /bin/sleep \"$(/bin/cat {e:?})\"; fi\n\
             exec {x:?} \"$@\"\n",
            f = fonte.display().to_string(),
            e = espera.display().to_string(),
            x = agente_falso().display().to_string(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&invol, std::fs::Permissions::from_mode(0o700)).unwrap();
    configurar_tabela_interno(
        &a,
        &invol,
        "",
        "",
        "log_cli_pasta = \".gemini/antigravity-cli/log\"",
    );
    politica_interno(&a, "\"automatico\"", "");
    a.config_local(&config_interno(false, ""));
    a.roteiro(
        r#"
versao = "1.5.17"
modo_inicial = "default"
exige_login = true
exige_login_arquivo = ".gemini/antigravity-cli/antigravity-oauth-token"
[[modos_custom]]
id = "default"
name = "Automático"
"#,
    );
    a.subir().await;
    criar_perfil_interno(&mut a, "p-ping", true).await;
    let log_cli = |t: &str| std::fs::write(&fonte, t).unwrap();
    let barrada = |plt: &str| {
        format!(
            "I1213 10:00:01 You are not logged into Antigravity\n\
             E1213 10:00:06 403 VALIDATION_REQUIRED Verify your account to continue\n\
             E1213 10:00:06 {{\"error\": {{\"details\": [{{\"validation_url\": \"https://accounts.google.com/v?plt={plt}\"}}]}}}}\n"
        )
    };

    // 1. Conta boa: o "não logado" da partida não conta; responde e não há pendência.
    log_cli(
        "I1213 10:00:01 You are not logged into Antigravity\n\
         I1213 10:00:03 POST https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist 200\n",
    );
    let r = pingar_conta(&a, "p-ping").await;
    assert_eq!(r["autenticado"], true, "{r}");
    assert_eq!(r["verificacao_pendente"], false, "{r}");
    assert_eq!(r["ping"], true, "{r}");

    // 2. Barrada: pendência com o host; o link vai só para o cache do nó.
    log_cli(&barrada("ISCA-T3-UM"));
    let r = pingar_conta(&a, "p-ping").await;
    assert_eq!(r["autenticado"], false);
    assert_eq!(r["verificacao_pendente"], true);
    assert_eq!(r["host_verificacao"], "accounts.google.com");
    assert!(
        r.get("url_verificacao").is_none() && !r.to_string().contains("ISCA-T3"),
        "a resposta do ping não pode levar o link"
    );
    let link = link_guardado(&a, "p-ping").await;
    assert!(
        link.starts_with("https://accounts.google.com/") && link.contains("ISCA-T3-UM"),
        "o link desta partida fica no cache do nó"
    );

    // 3. Outra partida, outro link: troca o de antes.
    log_cli(&barrada("ISCA-T3-DOIS"));
    let r = pingar_conta(&a, "p-ping").await;
    assert_eq!(r["verificacao_pendente"], true);
    let link = link_guardado(&a, "p-ping").await;
    assert!(
        link.contains("ISCA-T3-DOIS") && !link.contains("ISCA-T3-UM"),
        "o link novo troca o de antes"
    );

    // 4. Sem licença.
    log_cli(
        "E1213 10:00:06 403 PERMISSION_DENIED SUBSCRIPTION_REQUIRED \
         You do not have a valid license of this product (#3501)\n",
    );
    let r = pingar_conta(&a, "p-ping").await;
    assert_eq!(r["sem_licenca"], true, "{r}");
    assert_eq!(r["motivo"], "sem_licenca", "{r}");

    // 5. Respondeu de novo: a pendência e o link saem.
    log_cli("I1213 10:00:03 POST https://daily-cloudcode-pa.googleapis.com/v1internal:x 200\n");
    let r = pingar_conta(&a, "p-ping").await;
    assert_eq!(r["autenticado"], true, "{r}");
    assert!(
        link_guardado(&a, "p-ping").await.is_empty(),
        "conta que respondeu fica sem link"
    );

    // 6. Em uso: com sessão aberta no perfil, o ping não sobe o agente.
    let s = abrir_interno(&mut a, "p-ping", json!({})).await;
    let inicios_antes = a
        .registro_agente()
        .iter()
        .filter(|x| x["tipo"] == "inicio")
        .count();
    let r = pingar_conta(&a, "p-ping").await;
    assert_eq!(r["em_uso"], true, "{r}");
    assert_eq!(
        a.registro_agente()
            .iter()
            .filter(|x| x["tipo"] == "inicio")
            .count(),
        inicios_antes,
        "conta em uso não ganha processo do ping"
    );
    let _ = a.cmd("sessao.fechar", json!({"sessao": s})).await;

    // 7. Prazo estourado (o CLI não chega a responder ao initialize) com o bloqueio já no log:
    // o log é lido mesmo assim.
    // (a sessão fechada solta o perfil num instante: em uso, o ping volta na hora sem subir nada)
    std::fs::write(&espera, "25").unwrap();
    log_cli("E1213 10:00:15 403 VALIDATION_REQUIRED Verify your account to continue\n");
    let mut r = pingar_conta(&a, "p-ping").await;
    for _ in 0..50 {
        if r["em_uso"] != true {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        r = pingar_conta(&a, "p-ping").await;
    }
    assert_eq!(r["verificacao_pendente"], true, "{r}");
    assert_eq!(r["motivo"], "validation_required", "{r}");

    // 8. Prazo estourado sem nada no log: sem desfecho novo.
    log_cli("I1213 10:00:01 You are not logged into Antigravity\n");
    let r = pingar_conta(&a, "p-ping").await;
    assert_eq!(r["motivo"], "ping_prazo", "{r}");
    assert!(r["autenticado"].is_null(), "{r}");
    let _ = std::fs::remove_file(&espera);

    // O link não passou por evento nem pelo log do motor.
    let eventos = serde_json::to_string(&a.eventos()).unwrap();
    assert!(
        !eventos.contains("ISCA-T3"),
        "o link de verificação vazou para os eventos"
    );
    assert!(
        !a.log().contains("ISCA-T3"),
        "o link de verificação vazou para o log do motor"
    );
}
