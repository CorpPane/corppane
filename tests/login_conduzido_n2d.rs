//! Testes da fatia A3 (N2d): login conduzido nas 3 formas (`EP10-02`),
//! conferência com prova de isolamento (`EP10-03`, `C10-07.8`), `EP10-18`
//! (identidade sem e-mail cru em `conta.estado`), importação segura (`EP10-04`,
//! `C10-17.4`, `C10-17.6`), e credencial de agente por pedido (`EP10-05`,
//! `C10-28`).
//!
//! Cobre o lado do motor de: `TC10-01`, `TC10-03`, `TC10-04`, `TC10-08` (A3),
//! `TC10-09`, `TC10-15`, `TC10-16`, `TC10-17`, `TC10-28` e `TC10-35`.

mod banco;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use banco::*;
use serde_json::json;
use sha2::Digest;

fn gravar_cfg_login(a: &Ambiente, toml_txt: &str) -> PathBuf {
    let p = a.dir.join("login-falso.toml");
    std::fs::write(&p, toml_txt).unwrap();
    p
}

/// Monta entradas de teste na tabela local com todas as 3 formas de login +
/// uma entrada sem `login_imprime_credencial = false` para TC10-08.
fn tabela_com_formas_login(a: &Ambiente, cfg_login: &std::path::Path) {
    let arq = a.config.join("motor/agentes.toml");
    let exe = agente_falso();
    let exe_s = exe.display().to_string();
    let cfg_s = cfg_login.display().to_string();
    let reg_s = a.registro_agente.display().to_string();
    let rot_s = a.roteiro.display().to_string();

    let extra = format!(
        r#"
[[agente]]
id = "falso-link"
nome = "Agente Falso Link"
fornecedor = "falsos-link"
pacote = "motor-agente-falso"
executavel = {exe_s:?}
argumentos = []
versao_minima = "0.1.0"
versao_maxima_exclusiva = "1.0.0"
protocolo_acp = 1

[agente.credenciais]
tipos = ["chave_api", "login_no_agente"]
login_no_agente_permitido = true
chave_api_variavel = "CHAVE_FALSA"
pasta_config_variavel = "FALSO_CONFIG_DIR"
login = {{ executavel = {exe_s:?}, argumentos = ["login-link"] }}
login_forma = "link_codigo_colado"
login_imprime_credencial = false
login_dominios = [
  {{ dominio = "claude.ai", exato = false }},
  {{ dominio = "accounts.google.com", exato = true }},
]
login_retornos = [
  {{ dominio = "cb.exemplo.invalid", exato = true }},
]
estado = {{ executavel = {exe_s:?}, argumentos = ["status"], formato = "json" }}
logout = {{ executavel = {exe_s:?}, argumentos = ["logout"] }}
sessao_exige_login = true

[agente.ambiente]
remover = ["CHAVE_FALSA", "FALSO_CONFIG_DIR"]
fixar = {{ AGENTE_FALSO_LOGIN_CFG = {cfg_s:?}, AGENTE_FALSO_REGISTRO = {reg_s:?}, AGENTE_FALSO_ROTEIRO = {rot_s:?} }}

[agente.sessao]
opcoes_meta = ""
opcoes_sem_modo_sem_permissao = {{}}

[agente.modos]
ask = "pergunta_sempre"
edits = "aceita_edicoes"
yolo = "sem_permissao"

[[agente]]
id = "falso-disp"
nome = "Agente Falso Dispositivo"
fornecedor = "falsos-disp"
pacote = "motor-agente-falso"
executavel = {exe_s:?}
argumentos = []
versao_minima = "0.1.0"
versao_maxima_exclusiva = "1.0.0"
protocolo_acp = 1

[agente.credenciais]
tipos = ["chave_api", "login_no_agente"]
login_no_agente_permitido = true
chave_api_variavel = "CHAVE_FALSA"
pasta_config_variavel = "FALSO_CONFIG_DIR"
login = {{ executavel = {exe_s:?}, argumentos = ["login-device"] }}
login_forma = "codigo_dispositivo"
login_imprime_credencial = false
login_dominios = [
  {{ dominio = "chatgpt.com", exato = false }},
]
estado = {{ executavel = {exe_s:?}, argumentos = ["status"], formato = "json" }}
logout = {{ executavel = {exe_s:?}, argumentos = ["logout"] }}
sessao_exige_login = true

[agente.ambiente]
remover = ["CHAVE_FALSA", "FALSO_CONFIG_DIR"]
fixar = {{ AGENTE_FALSO_LOGIN_CFG = {cfg_s:?}, AGENTE_FALSO_REGISTRO = {reg_s:?}, AGENTE_FALSO_ROTEIRO = {rot_s:?} }}

[agente.sessao]
opcoes_meta = ""
opcoes_sem_modo_sem_permissao = {{}}

[agente.modos]
ask = "pergunta_sempre"
edits = "aceita_edicoes"
yolo = "sem_permissao"

[[agente]]
id = "falso-term"
nome = "Agente Falso Terminal"
fornecedor = "falsos-term"
pacote = "motor-agente-falso"
executavel = {exe_s:?}
argumentos = []
versao_minima = "0.1.0"
versao_maxima_exclusiva = "1.0.0"
protocolo_acp = 1

[agente.credenciais]
tipos = ["login_no_agente"]
login_no_agente_permitido = true
pasta_config_variavel = "FALSO_CONFIG_DIR"
login = {{ executavel = {exe_s:?}, argumentos = ["login"] }}
login_forma = "terminal_da_pessoa"
estado = {{ executavel = {exe_s:?}, argumentos = ["status"], formato = "json" }}
logout = {{ executavel = {exe_s:?}, argumentos = ["logout"] }}
sessao_exige_login = true

[agente.ambiente]
remover = ["CHAVE_FALSA", "FALSO_CONFIG_DIR"]
fixar = {{ AGENTE_FALSO_LOGIN_CFG = {cfg_s:?}, AGENTE_FALSO_REGISTRO = {reg_s:?}, AGENTE_FALSO_ROTEIRO = {rot_s:?} }}

[agente.sessao]
opcoes_meta = ""
opcoes_sem_modo_sem_permissao = {{}}

[agente.modos]
ask = "pergunta_sempre"
edits = "aceita_edicoes"
yolo = "sem_permissao"

[[agente]]
id = "falso-sem-flag"
nome = "Agente Sem Flag Imprime"
fornecedor = "falsos-sf"
pacote = "motor-agente-falso"
executavel = {exe_s:?}
argumentos = []
versao_minima = "0.1.0"
versao_maxima_exclusiva = "1.0.0"
protocolo_acp = 1

[agente.credenciais]
tipos = ["chave_api", "login_no_agente"]
login_no_agente_permitido = true
chave_api_variavel = "CHAVE_FALSA"
pasta_config_variavel = "FALSO_CONFIG_DIR"
login = {{ executavel = {exe_s:?}, argumentos = ["login-link"] }}
login_forma = "link_codigo_colado"
login_dominios = [
  {{ dominio = "claude.ai", exato = false }},
]
estado = {{ executavel = {exe_s:?}, argumentos = ["status"], formato = "json" }}

[agente.ambiente]
remover = ["CHAVE_FALSA", "FALSO_CONFIG_DIR"]
fixar = {{ AGENTE_FALSO_LOGIN_CFG = {cfg_s:?}, AGENTE_FALSO_REGISTRO = {reg_s:?}, AGENTE_FALSO_ROTEIRO = {rot_s:?} }}

[agente.sessao]
opcoes_meta = ""
opcoes_sem_modo_sem_permissao = {{}}

[agente.modos]
ask = "pergunta_sempre"
edits = "aceita_edicoes"
yolo = "sem_permissao"
"#
    );

    let atual = std::fs::read_to_string(&arq).unwrap();
    let _ = std::fs::remove_file(&arq);
    std::fs::write(&arq, format!("{atual}\n{extra}")).unwrap();
    std::fs::set_permissions(&arq, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn politica_n2d(a: &Ambiente, extra: &str) {
    a.politica(&format!(
        "pastas_permitidas = [{:?}]\nagentes_permitidos = [\"falso\", \"falso-link\", \"falso-disp\", \"falso-term\", \"falso-sem-flag\"]\nmodos_permitidos = [\"pergunta_sempre\", \"aceita_edicoes\"]\nabrir_sem_limites_impostos = true\nteto_sessoes_acordadas = 4\n{extra}\n",
        a.projeto.display().to_string(),
    ));
}

/// TC10-01 + TC10-16 + TC10-17: ponta a ponta nas 3 formas (`link_codigo_colado`
/// com código errado + certo, `codigo_dispositivo` e `terminal_da_pessoa`),
/// conferência com `EP10-18` (zero e-mail cru e zero canário vazando em redb,
/// logs, eventos ou comandos).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc10_01_16_17_tres_formas_login_e_zero_vazamento_canarios() {
    let mut a = Ambiente::novo("n2d-a3-fluxos").await;
    let url_canario = "https://claude.ai/oauth/authorize?state=CANARIO_URL_SECRETO_7721&redirect_uri=http%3A%2F%2F127.0.0.1%3A54321%2Fcb";
    let codigo_canario = "COD-CANARIO-UNICO-8832";
    let email_canario = "titular-canario-9943@exemplo.invalid";
    let plano_com_arroba = "plano-vazado@exemplo.invalid";
    let cfg_p = gravar_cfg_login(
        &a,
        &format!(
            "url = {url_canario:?}\ncodigo_esperado = {codigo_canario:?}\nemail = {email_canario:?}\nplano = {plano_com_arroba:?}\n"
        ),
    );
    tabela_com_formas_login(&a, &cfg_p);
    politica_n2d(
        &a,
        "permitir_login_no_agente = true\npermitir_perfis_geridos = true\npermitir_login_conduzido = true",
    );
    a.subir().await;

    // 1. Forma `link_codigo_colado`: tentativa 1 errada, tentativa 2 certa.
    let r = a
        .cmd(
            "perfil.criar",
            json!({"perfil": "c10-link", "agente": "falso-link", "tipo": "login_no_agente"}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");

    let r = a
        .cmd(
            "perfil.login_iniciar",
            json!({"perfil": "c10-link", "login": "lg_link_1", "prazo_s": 180}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["forma"], "link_codigo_colado");

    let ev_ag = a
        .evento(Duration::from_secs(10), "aguardando_pessoa link", |e| {
            e["nome"] == "perfil.login"
                && e["dados"]["login"] == "lg_link_1"
                && e["dados"]["estado"] == "aguardando_pessoa"
        })
        .await;
    assert_eq!(ev_ag["dados"]["host"], "claude.ai");
    assert_eq!(ev_ag["dados"]["pede_codigo"], true);
    assert!(
        !ev_ag.to_string().contains("CANARIO_URL_SECRETO_7721"),
        "endereço completo vazou no evento: {ev_ag}"
    );

    // `perfil.login_ver` devolve o endereço validado (somente em memória).
    let ver = a
        .ler("perfil.login_ver", json!({"login": "lg_link_1"}))
        .await;
    assert_eq!(ver["ok"], true, "{ver}");
    assert_eq!(ver["resultado"]["endereco"], url_canario);
    assert_eq!(ver["resultado"]["pede_codigo"], true);

    // Código com quebra de linha é recusado sem chegar à CLI (TC10-08).
    a.srv
        .estado()
        .codigos_login
        .insert(("lg_link_1".into(), 1), "abc\nrm -rf /".into());
    let r_bad = a
        .cmd(
            "perfil.login_entrada",
            json!({"login": "lg_link_1", "tentativa": 1}),
        )
        .await;
    assert_eq!(r_bad["ok"], false, "{r_bad}");
    assert_eq!(r_bad["erro"]["codigo"], "contrato.campo_invalido");

    // Tentativa 1: código errado -> volta a pedir código.
    a.srv
        .estado()
        .codigos_login
        .insert(("lg_link_1".into(), 1), "COD-ERRADO".into());
    let r1 = a
        .cmd(
            "perfil.login_entrada",
            json!({"login": "lg_link_1", "tentativa": 1}),
        )
        .await;
    assert_eq!(r1["ok"], true, "{r1}");
    a.evento(Duration::from_secs(10), "pede codigo de novo", |e| {
        e["nome"] == "perfil.login"
            && e["dados"]["login"] == "lg_link_1"
            && e["dados"]["estado"] == "aguardando_pessoa"
            && e["dados"]["tentativas"] == 1
    })
    .await;

    // Tentativa 2: código certo -> conferindo -> terminou_ok!
    a.srv
        .estado()
        .codigos_login
        .insert(("lg_link_1".into(), 2), codigo_canario.into());
    let r2 = a
        .cmd(
            "perfil.login_entrada",
            json!({"login": "lg_link_1", "tentativa": 2}),
        )
        .await;
    assert_eq!(r2["ok"], true, "{r2}");

    a.evento(Duration::from_secs(15), "terminou_ok link", |e| {
        e["nome"] == "perfil.login"
            && e["dados"]["login"] == "lg_link_1"
            && e["dados"]["estado"] == "terminou_ok"
    })
    .await;

    // Conferência EP10-03 + EP10-18: resposta traz `rotulo` cru, mas `conta.estado`
    // só traz `impressao` (64 hex), `rotulo` curto (8 chars) e descarta `plano` com '@'.
    let conf = a
        .ler(
            "perfil.conferir",
            json!({"perfil": "c10-link", "prova_isolamento": true}),
        )
        .await;
    assert_eq!(conf["ok"], true, "{conf}");
    assert_eq!(conf["resultado"]["autenticado"], true);
    assert_eq!(conf["resultado"]["isolamento"], "ok");
    assert_eq!(conf["resultado"]["rotulo"], email_canario);
    let imp = conf["resultado"]["impressao"].as_str().unwrap();
    assert_eq!(imp.len(), 64);
    assert!(
        conf["resultado"].get("plano").is_none(),
        "plano com '@' não foi descartado: {conf}"
    );

    let ev_conta = a
        .evento(Duration::from_secs(5), "conta.estado ep10-18", |e| {
            e["nome"] == "conta.estado"
                && e["dados"]["perfil"] == "c10-link"
                && e["dados"]["autenticado"] == true
        })
        .await;
    assert_eq!(ev_conta["dados"]["impressao"], imp);
    assert_eq!(ev_conta["dados"]["rotulo"], &imp[..8]);
    assert!(ev_conta["dados"].get("plano").is_none());

    // 2. Forma `codigo_dispositivo`: mostra URL + código curto e conclui sozinho.
    let aprovar = a.dir.join("aprovar-device");
    gravar_cfg_login(
        &a,
        &format!(
            "url = \"https://chatgpt.com/device\"\ncodigo_dispositivo = \"WXYZ-4321\"\narquivo_aprovar = {:?}\nemail = \"disp@exemplo.invalid\"\nplano = \"plus\"\n",
            aprovar.display().to_string()
        ),
    );
    let r = a
        .cmd(
            "perfil.criar",
            json!({"perfil": "c10-disp", "agente": "falso-disp", "tipo": "login_no_agente"}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");

    let r = a
        .cmd(
            "perfil.login_iniciar",
            json!({"perfil": "c10-disp", "login": "lg_disp_1", "prazo_s": 180}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["forma"], "codigo_dispositivo");

    a.evento(Duration::from_secs(10), "aguardando_pessoa device", |e| {
        e["nome"] == "perfil.login"
            && e["dados"]["login"] == "lg_disp_1"
            && e["dados"]["estado"] == "aguardando_pessoa"
    })
    .await;

    let ver = a
        .ler("perfil.login_ver", json!({"login": "lg_disp_1"}))
        .await;
    assert_eq!(ver["ok"], true, "{ver}");
    assert_eq!(ver["resultado"]["endereco"], "https://chatgpt.com/device");
    assert_eq!(ver["resultado"]["codigo_dispositivo"], "WXYZ-4321");
    assert_eq!(ver["resultado"]["pede_codigo"], false);

    // Simula pessoa digitando o código no site do fornecedor.
    std::fs::write(&aprovar, b"ok").unwrap();
    a.evento(Duration::from_secs(15), "terminou_ok device", |e| {
        e["nome"] == "perfil.login"
            && e["dados"]["login"] == "lg_disp_1"
            && e["dados"]["estado"] == "terminou_ok"
    })
    .await;

    // 3. Forma `terminal_da_pessoa`: funciona mesmo com `permitir_login_conduzido = false`!
    politica_n2d(
        &a,
        "permitir_login_no_agente = true\npermitir_perfis_geridos = true\npermitir_login_conduzido = false",
    );
    let r = a
        .cmd(
            "perfil.criar",
            json!({"perfil": "c10-term", "agente": "falso-term", "tipo": "login_no_agente"}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");

    let r = a
        .cmd(
            "perfil.login_iniciar",
            json!({"perfil": "c10-term", "login": "lg_term_1", "prazo_s": 180}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["forma"], "terminal_da_pessoa");

    a.evento(Duration::from_secs(5), "aguardando_pessoa terminal", |e| {
        e["nome"] == "perfil.login"
            && e["dados"]["login"] == "lg_term_1"
            && e["dados"]["estado"] == "aguardando_pessoa"
    })
    .await;

    // Conferência antes de logar no terminal volta a `aguardando_pessoa`.
    let rc1 = a
        .cmd("perfil.login_conferir", json!({"login": "lg_term_1"}))
        .await;
    assert_eq!(rc1["ok"], true, "{rc1}");
    a.evento(Duration::from_secs(10), "terminal voltou a aguardar", |e| {
        e["nome"] == "perfil.login"
            && e["dados"]["login"] == "lg_term_1"
            && e["dados"]["estado"] == "conferindo"
    })
    .await;
    a.esperar(
        Duration::from_secs(10),
        "voltou a aguardando_pessoa",
        || {
            a.eventos()
                .iter()
                .filter(|e| {
                    e["nome"] == "perfil.login"
                        && e["dados"]["login"] == "lg_term_1"
                        && e["dados"]["estado"] == "aguardando_pessoa"
                })
                .count()
                >= 2
        },
    )
    .await;

    // Pessoa faz login no terminal local (`motor perfil login c10-term`).
    let cli = a.rodar(&["perfil", "login", "c10-term"], None);
    assert!(cli.status.success(), "perfil login local falhou");

    // Agora "Já entrei" (`perfil.login_conferir`) conclui com `terminou_ok`.
    let rc2 = a
        .cmd("perfil.login_conferir", json!({"login": "lg_term_1"}))
        .await;
    assert_eq!(rc2["ok"], true, "{rc2}");
    a.evento(Duration::from_secs(15), "terminou_ok terminal", |e| {
        e["nome"] == "perfil.login"
            && e["dados"]["login"] == "lg_term_1"
            && e["dados"]["estado"] == "terminou_ok"
    })
    .await;

    // TC10-01: varredura de canários em eventos, log do motor e armazenamento.redb.
    a.matar_motor().await;
    let redb_bytes = std::fs::read(a.dados.join("motor/armazenamento.redb")).unwrap();
    let log_txt = a.log();
    let eventos_txt = serde_json::to_string(&a.eventos()).unwrap();
    for canario in [
        "CANARIO_URL_SECRETO_7721",
        codigo_canario,
        email_canario,
        plano_com_arroba,
        "tok-assinatura-canario-nunca-vaza-9911",
    ] {
        assert!(
            !eventos_txt.contains(canario),
            "canário {canario} vazou nos eventos"
        );
        assert!(
            !log_txt.contains(canario),
            "canário {canario} vazou no log do motor"
        );
        assert!(
            !redb_bytes
                .windows(canario.len())
                .any(|w| w == canario.as_bytes()),
            "canário {canario} vazou no armazenamento.redb"
        );
    }
}

/// TC10-03 + TC10-04 + TC10-08 (A3): URL hostil bloqueada (`endereco_fora_da_lista`),
/// pergunta inesperada (`forma_desconhecida`), política e flag `login_imprime_credencial`,
/// simultaneidade (`perfil.login_em_andamento`) e cancelamento matando filho + neto.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc10_03_04_08_url_hostil_simultaneidade_e_arvore_de_processos() {
    let mut a = Ambiente::novo("n2d-a3-seg").await;
    let cfg_p = gravar_cfg_login(&a, "url = \"https://evil.invalid/phish\"\n");
    tabela_com_formas_login(&a, &cfg_p);
    politica_n2d(
        &a,
        "permitir_login_no_agente = true\npermitir_perfis_geridos = true\npermitir_login_conduzido = false",
    );
    a.subir().await;

    // Política com `permitir_login_conduzido = false` recusa `link_codigo_colado`.
    let r = a
        .cmd(
            "perfil.criar",
            json!({"perfil": "c10-s1", "agente": "falso-link", "tipo": "login_no_agente"}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    let r = a
        .cmd(
            "perfil.login_iniciar",
            json!({"perfil": "c10-s1", "login": "lg_pol", "prazo_s": 180}),
        )
        .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "politica.login_conduzido_nao_liberado");
    assert_eq!(r["erro"]["regra"], "permitir_login_conduzido");

    // Liga `permitir_login_conduzido = true`.
    politica_n2d(
        &a,
        "permitir_login_no_agente = true\npermitir_perfis_geridos = true\npermitir_login_conduzido = true",
    );

    // Entrada sem `login_imprime_credencial = false` recusa com `agente.recurso_nao_suportado` (TC10-08).
    let r = a
        .cmd(
            "perfil.criar",
            json!({"perfil": "c10-sf", "agente": "falso-sem-flag", "tipo": "login_no_agente"}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    let r = a
        .cmd(
            "perfil.login_iniciar",
            json!({"perfil": "c10-sf", "login": "lg_sf", "prazo_s": 180}),
        )
        .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "agente.recurso_nao_suportado");

    // TC10-03: CLI imprime URL fora da lista -> `terminou_erro` `endereco_fora_da_lista`.
    let r = a
        .cmd(
            "perfil.login_iniciar",
            json!({"perfil": "c10-s1", "login": "lg_hostil", "prazo_s": 180}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    let ev = a
        .evento(Duration::from_secs(10), "url hostil recusada", |e| {
            e["nome"] == "perfil.login"
                && e["dados"]["login"] == "lg_hostil"
                && e["dados"]["estado"] == "terminou_erro"
        })
        .await;
    assert_eq!(ev["dados"]["motivo"], "endereco_fora_da_lista");
    assert_eq!(ev["dados"]["host"], "evil.invalid");
    assert!(!ev.to_string().contains("/phish"));

    // TC10-08: pergunta inesperada encerra com `forma_desconhecida` sem resposta do motor.
    gravar_cfg_login(
        &a,
        "url = \"https://claude.ai/login\"\npergunta_inesperada = true\n",
    );
    let r = a
        .cmd(
            "perfil.login_iniciar",
            json!({"perfil": "c10-s1", "login": "lg_inesp", "prazo_s": 180}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    let ev = a
        .evento(Duration::from_secs(10), "pergunta inesperada", |e| {
            e["nome"] == "perfil.login"
                && e["dados"]["login"] == "lg_inesp"
                && e["dados"]["estado"] == "terminou_erro"
        })
        .await;
    assert_eq!(ev["dados"]["motivo"], "forma_desconhecida");

    // TC10-04: fluxo ativo com filho + neto; segundo fluxo simultâneo dá
    // `perfil.login_em_andamento`; cancelar encerra árvore inteira (0 sobreviventes).
    gravar_cfg_login(
        &a,
        "url = \"https://claude.ai/login\"\ncriar_netos_sleep_s = 60\n",
    );
    let chave_idemp = "chave-idemp-login-0001-abcdefgh";
    let r1 = a
        .srv
        .comando(
            "perfil.login_iniciar",
            Some(chave_idemp),
            json!({"perfil": "c10-s1", "login": "lg_arvore", "prazo_s": 180}),
        )
        .await;
    assert_eq!(r1["ok"], true, "{r1}");
    // Mesma chave de idempotência devolve resposta repetida sem subir segunda CLI.
    let r1_rep = a
        .srv
        .comando(
            "perfil.login_iniciar",
            Some(chave_idemp),
            json!({"perfil": "c10-s1", "login": "lg_arvore", "prazo_s": 180}),
        )
        .await;
    assert_eq!(r1_rep["ok"], true, "{r1_rep}");
    assert_eq!(r1_rep["repetida"], true);

    a.evento(Duration::from_secs(10), "aguardando arvore", |e| {
        e["nome"] == "perfil.login"
            && e["dados"]["login"] == "lg_arvore"
            && e["dados"]["estado"] == "aguardando_pessoa"
    })
    .await;

    // Segundo login simultâneo no mesmo nó -> `perfil.login_em_andamento`.
    let r = a
        .cmd(
            "perfil.criar",
            json!({"perfil": "c10-s2", "agente": "falso-link", "tipo": "login_no_agente"}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    let r2 = a
        .cmd(
            "perfil.login_iniciar",
            json!({"perfil": "c10-s2", "login": "lg_concorrente", "prazo_s": 180}),
        )
        .await;
    assert_eq!(r2["ok"], false, "{r2}");
    assert_eq!(r2["erro"]["codigo"], "perfil.login_em_andamento");

    // Captura PID do filho criado pela CLI falsa.
    let pid_filho = a
        .registro_agente()
        .into_iter()
        .find(|r| r["tipo"] == "login_filho_spawn")
        .and_then(|r| r["dados"]["pid_filho"].as_u64())
        .expect("CLI falsa deveria ter criado processo filho");

    // Cancela o fluxo: deve matar a árvore inteira e liberar manutenção.
    let rc = a
        .cmd("perfil.login_cancelar", json!({"login": "lg_arvore"}))
        .await;
    assert_eq!(rc["ok"], true, "{rc}");
    assert_eq!(rc["resultado"]["situacao"], "cancelado");

    // Confirma que o filho morreu e não ficou como zumbi ou vivo.
    a.esperar(Duration::from_secs(5), "filho da CLI morreu", || {
        !std::path::Path::new(&format!("/proc/{pid_filho}")).exists()
    })
    .await;

    // Cancelar de novo devolve `ja_terminado`.
    let rc2 = a
        .cmd("perfil.login_cancelar", json!({"login": "lg_arvore"}))
        .await;
    assert_eq!(rc2["ok"], true, "{rc2}");
    assert_eq!(rc2["resultado"]["situacao"], "ja_terminado");
}

/// TC10-35 (lado do motor): CLI que grava credencial fora da pasta (cofre do SO
/// simulado) é pega pela prova de isolamento -> `isolamento_reprovado`, logout
/// rodado e perfil removido; `perfil.conferir` standalone só aprova depois que o
/// cofre é limpo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc10_35_prova_de_isolamento_pega_credencial_no_cofre() {
    let mut a = Ambiente::novo("n2d-a3-iso").await;
    let cofre = a.dir.join("cofre-so-simulado/cred.json");
    let cfg_p = gravar_cfg_login(
        &a,
        &format!(
            "url = \"https://claude.ai/login\"\ncodigo_esperado = \"COD-ISO-1\"\nvazar_para_cofre = {:?}\n",
            cofre.display().to_string()
        ),
    );
    tabela_com_formas_login(&a, &cfg_p);
    politica_n2d(
        &a,
        "permitir_login_no_agente = true\npermitir_perfis_geridos = true\npermitir_login_conduzido = true",
    );
    a.subir().await;

    let r = a
        .cmd(
            "perfil.criar",
            json!({"perfil": "c10-vaza", "agente": "falso-link", "tipo": "login_no_agente"}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");

    let r = a
        .cmd(
            "perfil.login_iniciar",
            json!({"perfil": "c10-vaza", "login": "lg_vaza", "prazo_s": 180}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    a.evento(Duration::from_secs(10), "aguardando vaza", |e| {
        e["nome"] == "perfil.login"
            && e["dados"]["login"] == "lg_vaza"
            && e["dados"]["estado"] == "aguardando_pessoa"
    })
    .await;

    a.srv
        .estado()
        .codigos_login
        .insert(("lg_vaza".into(), 1), "COD-ISO-1".into());
    let re = a
        .cmd(
            "perfil.login_entrada",
            json!({"login": "lg_vaza", "tentativa": 1}),
        )
        .await;
    assert_eq!(re["ok"], true, "{re}");

    let ev = a
        .evento(Duration::from_secs(15), "isolamento reprovado", |e| {
            e["nome"] == "perfil.login"
                && e["dados"]["login"] == "lg_vaza"
                && e["dados"]["estado"] == "terminou_erro"
        })
        .await;
    assert_eq!(ev["dados"]["motivo"], "isolamento_reprovado");
    assert!(
        !a.dados.join("motor/perfis/c10-vaza").exists(),
        "perfil reprovado na prova de isolamento deveria ter sido removido"
    );
    assert!(
        a.registro_agente()
            .iter()
            .any(|r| r["tipo"] == "logout_executado"),
        "logout da tabela não rodou após reprovação de isolamento"
    );

    // Prova standalone (`perfil.conferir` só com `agente` e `prova_isolamento: true`):
    // enquanto a credencial segue no cofre simulado, reprova.
    let p1 = a
        .ler(
            "perfil.conferir",
            json!({"agente": "falso-link", "prova_isolamento": true}),
        )
        .await;
    assert_eq!(p1["ok"], true, "{p1}");
    assert_eq!(p1["resultado"]["isolamento"], "reprovado");

    // Pessoa limpa o cofre simulado: nova prova aprova (`"ok"`).
    std::fs::remove_file(&cofre).unwrap();
    let p2 = a
        .ler(
            "perfil.conferir",
            json!({"agente": "falso-link", "prova_isolamento": true}),
        )
        .await;
    assert_eq!(p2["ok"], true, "{p2}");
    assert_eq!(p2["resultado"]["autenticado"], false);
    assert_eq!(p2["resultado"]["isolamento"], "ok");
}

/// TC10-09 + TC10-28: importação segura via `perfil.importar` e via CLI local
/// `motor perfil importar`, recusando symlink, arquivo especial (FIFO), hardlink
/// externo, pasta fora de `pastas_importacao`, pasta dentro de dados do motor e
/// estouro de tetos — sempre sem sobrar perfil parcial e sem vazar nome de arquivo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc10_09_28_importacao_segura_e_recusas_hostis() {
    let mut a = Ambiente::novo("n2d-a3-imp").await;
    let cfg_p = gravar_cfg_login(&a, "");
    tabela_com_formas_login(&a, &cfg_p);
    let base_imp = a.dir.join("origens-importacao");
    std::fs::create_dir_all(&base_imp).unwrap();
    let fora_imp = a.dir.join("fora-importacao");
    std::fs::create_dir_all(&fora_imp).unwrap();

    // Teto baixo para testar `teto_bytes` e `teto_arquivos` rápido.
    a.config_local(&format!(
        "{CONFIG_PADRAO}\nteto_importacao_bytes = 1024\nteto_importacao_arquivos = 3\n"
    ));

    // Política sem `permitir_importar_perfil`: recusa.
    politica_n2d(
        &a,
        "permitir_perfis_geridos = true\npermitir_login_no_agente = true",
    );
    a.subir().await;

    let ok_src = base_imp.join("perfil-bom");
    std::fs::create_dir_all(ok_src.join("sub")).unwrap();
    std::fs::write(ok_src.join("segredo-nome-canario.txt"), b"conteudo-ok").unwrap();
    std::fs::write(ok_src.join("sub/outro.bin"), b"12345").unwrap();

    let r = a
        .cmd(
            "perfil.importar",
            json!({
                "perfil": "c10-imp1",
                "agente": "falso-link",
                "origem": {"tipo": "pasta", "caminho": ok_src.display().to_string()}
            }),
        )
        .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "politica.importar_perfil_nao_liberado");
    assert_eq!(r["erro"]["regra"], "permitir_importar_perfil");

    // Liga `permitir_importar_perfil = true` + `pastas_importacao`.
    politica_n2d(
        &a,
        &format!(
            "permitir_perfis_geridos = true\npermitir_login_no_agente = true\npermitir_importar_perfil = true\npastas_importacao = [{:?}]",
            base_imp.display().to_string()
        ),
    );

    // 1. Fora de `pastas_importacao`.
    let r = a
        .cmd(
            "perfil.importar",
            json!({
                "perfil": "c10-bad-fora",
                "agente": "falso-link",
                "origem": {"tipo": "pasta", "caminho": fora_imp.display().to_string()}
            }),
        )
        .await;
    assert_eq!(r["erro"]["codigo"], "perfil.importacao_recusada", "{r}");
    assert_eq!(
        r["erro"]["detalhes"]["motivo"],
        "fora_das_pastas_permitidas"
    );

    // 2. Dentro da pasta de dados do próprio motor.
    let dados_perf = a.dados.join("motor/perfis/teste");
    let r = a
        .cmd(
            "perfil.importar",
            json!({
                "perfil": "c10-bad-motor",
                "agente": "falso-link",
                "origem": {"tipo": "pasta", "caminho": dados_perf.display().to_string()}
            }),
        )
        .await;
    assert_eq!(r["erro"]["codigo"], "perfil.importacao_recusada", "{r}");
    assert_eq!(r["erro"]["detalhes"]["motivo"], "origem_e_perfil_do_motor");

    // 3. Origem inexistente.
    let r = a
        .cmd(
            "perfil.importar",
            json!({
                "perfil": "c10-bad-inex",
                "agente": "falso-link",
                "origem": {"tipo": "pasta", "caminho": base_imp.join("nao-existe").display().to_string()}
            }),
        )
        .await;
    assert_eq!(r["erro"]["codigo"], "perfil.importacao_recusada", "{r}");
    assert_eq!(r["erro"]["detalhes"]["motivo"], "origem_inexistente");

    // 4. Link simbólico dentro da origem.
    let sym_src = base_imp.join("com-symlink");
    std::fs::create_dir_all(&sym_src).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", sym_src.join("atalho")).unwrap();
    let r = a
        .cmd(
            "perfil.importar",
            json!({
                "perfil": "c10-bad-sym",
                "agente": "falso-link",
                "origem": {"tipo": "pasta", "caminho": sym_src.display().to_string()}
            }),
        )
        .await;
    assert_eq!(r["erro"]["codigo"], "perfil.importacao_recusada", "{r}");
    assert_eq!(r["erro"]["detalhes"]["motivo"], "link_simbolico");
    assert!(!a.dados.join("motor/perfis/c10-bad-sym").exists());

    // 5. Hardlink externo (nlink > contagem interna).
    let hl_externo = fora_imp.join("externo.txt");
    std::fs::write(&hl_externo, b"fora").unwrap();
    let hl_src = base_imp.join("com-hardlink");
    std::fs::create_dir_all(&hl_src).unwrap();
    std::fs::hard_link(&hl_externo, hl_src.join("ligado.txt")).unwrap();
    let r = a
        .cmd(
            "perfil.importar",
            json!({
                "perfil": "c10-bad-hl",
                "agente": "falso-link",
                "origem": {"tipo": "pasta", "caminho": hl_src.display().to_string()}
            }),
        )
        .await;
    assert_eq!(r["erro"]["codigo"], "perfil.importacao_recusada", "{r}");
    assert_eq!(r["erro"]["detalhes"]["motivo"], "arquivo_especial");

    // 6. Arquivo especial (FIFO).
    let fifo_src = base_imp.join("com-fifo");
    std::fs::create_dir_all(&fifo_src).unwrap();
    let mkfifo_ok = std::process::Command::new("mkfifo")
        .arg(fifo_src.join("cano"))
        .status()
        .is_ok_and(|s| s.success());
    if mkfifo_ok {
        let r = a
            .cmd(
                "perfil.importar",
                json!({
                    "perfil": "c10-bad-fifo",
                    "agente": "falso-link",
                    "origem": {"tipo": "pasta", "caminho": fifo_src.display().to_string()}
                }),
            )
            .await;
        assert_eq!(r["erro"]["codigo"], "perfil.importacao_recusada", "{r}");
        assert_eq!(r["erro"]["detalhes"]["motivo"], "arquivo_especial");
    }

    // 7. Estouro de `teto_bytes` (> 1024) e `teto_arquivos` (> 3).
    let big_src = base_imp.join("muitos-bytes");
    std::fs::create_dir_all(&big_src).unwrap();
    std::fs::write(big_src.join("g.bin"), vec![b'x'; 2048]).unwrap();
    let r = a
        .cmd(
            "perfil.importar",
            json!({
                "perfil": "c10-bad-bytes",
                "agente": "falso-link",
                "origem": {"tipo": "pasta", "caminho": big_src.display().to_string()}
            }),
        )
        .await;
    assert_eq!(r["erro"]["codigo"], "perfil.importacao_recusada", "{r}");
    assert_eq!(r["erro"]["detalhes"]["motivo"], "teto_bytes");

    let many_src = base_imp.join("muitos-arqs");
    std::fs::create_dir_all(&many_src).unwrap();
    for i in 0..4 {
        std::fs::write(many_src.join(format!("a{i}")), b"1").unwrap();
    }
    let r = a
        .cmd(
            "perfil.importar",
            json!({
                "perfil": "c10-bad-arqs",
                "agente": "falso-link",
                "origem": {"tipo": "pasta", "caminho": many_src.display().to_string()}
            }),
        )
        .await;
    assert_eq!(r["erro"]["codigo"], "perfil.importacao_recusada", "{r}");
    assert_eq!(r["erro"]["detalhes"]["motivo"], "teto_arquivos");

    // 8. Caminho feliz via `perfil.importar`: copia `0700`/`0600`, não altera origem e não vaza nome de arquivo.
    let r = a
        .cmd(
            "perfil.importar",
            json!({
                "perfil": "c10-imp-ok",
                "agente": "falso-link",
                "origem": {"tipo": "pasta", "caminho": ok_src.display().to_string()}
            }),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["perfil"], "c10-imp-ok");
    assert_eq!(r["resultado"]["arquivos"], 2);
    assert_eq!(r["resultado"]["bytes"], 16);
    assert!(
        !r.to_string().contains("segredo-nome-canario.txt"),
        "nome de arquivo vazou na resposta: {r}"
    );
    let dst_arq = a
        .dados
        .join("motor/perfis/c10-imp-ok/config/segredo-nome-canario.txt");
    assert_eq!(
        std::fs::metadata(&dst_arq).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(ok_src.join("segredo-nome-canario.txt").is_file());

    // 9. Caminho local sem servidor: `motor perfil importar <perfil> --agente <id> --de <pasta>` (C10-17.6).
    let cli = a.rodar(
        &[
            "perfil",
            "importar",
            "local-imp",
            "--agente",
            "falso-link",
            "--de",
            &ok_src.display().to_string(),
        ],
        None,
    );
    assert!(
        cli.status.success(),
        "motor perfil importar falhou: {}",
        String::from_utf8_lossy(&cli.stderr)
    );
    assert!(
        a.dados
            .join("motor/perfis/local-imp/config/segredo-nome-canario.txt")
            .is_file()
    );
}

/// TC10-15 / C10-28: `credencial_agente.obter` entrega a chave de API do cofre
/// só em memória (mascarada na saída, nunca em disco/redb/log); sem conexão ou
/// recusada pelo servidor devolve `perfil.credencial_indisponivel`, mantendo
/// sessão adormecida em `dormindo`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc10_15_credencial_agente_por_pedido_e_falha_fechada() {
    let mut a = Ambiente::novo("n2d-a3-cred").await;
    let chave_cofre = "sk-cofre-canario-nunca-em-disco-5512";
    a.config_local(&CONFIG_PADRAO.replace("prazo_permissao_s = 30", "prazo_permissao_s = 1"));
    a.roteiro("[[passo]]\nquando = \"eco\"\nacoes = [ { tipo = \"ecoar_credencial\" } ]\n");
    politica_n2d(&a, "permitir_perfis_geridos = true");
    a.subir().await;

    // Cria perfil gerido `chave_api` sem arquivo de chave local.
    let r = a
        .cmd(
            "perfil.criar",
            json!({"perfil": "c10-api", "agente": "falso", "tipo": "chave_api"}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");

    // Sem chave no servidor: `sessao.abrir` falha com `perfil.credencial_indisponivel`.
    let r_fail = a
        .cmd(
            "sessao.abrir",
            json!({
                "agente": "falso",
                "perfil": "c10-api",
                "pasta": a.projeto,
                "modo": {"classe": "pergunta_sempre"}
            }),
        )
        .await;
    assert_eq!(r_fail["ok"], false, "{r_fail}");
    assert_eq!(
        r_fail["erro"]["codigo"], "perfil.credencial_indisponivel",
        "{r_fail}"
    );
    assert_eq!(r_fail["erro"]["pode_repetir"], true);

    // Servidor passa a responder `credencial_agente.obter` com `chave_cofre`.
    a.srv
        .estado()
        .chaves_agente
        .insert("c10-api".into(), chave_cofre.into());

    let s = a.abrir(json!({"perfil": "c10-api"})).await;
    let sha_esperado: String = sha2::Sha256::digest(chave_cofre.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let ini = a
        .registro_agente()
        .into_iter()
        .find(|r| r["tipo"] == "inicio")
        .expect("agente deveria ter iniciado");
    assert_eq!(
        ini["dados"]["sha256_credencial"], sha_esperado,
        "chave do cofre não chegou ao processo do agente"
    );

    // O pedido `credencial_agente.obter` foi enviado com `perfil` e `finalidade = "sessao"`.
    assert!(
        a.srv.estado().pedidos.iter().any(|p| {
            p["nome"] == "credencial_agente.obter"
                && p["dados"]["perfil"] == "c10-api"
                && p["dados"]["finalidade"] == "sessao"
        }),
        "pedido credencial_agente.obter não registrado"
    );

    // Agente ecoa a credencial -> motor mascara na saída!
    let t = a.enviar(&s, "eco").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    a.fim_de_turno(&s, &t).await;

    // Hiberna a sessão via `sessao.presenca` (hibernar_agora) e recusa credencial ao acordar:
    // sessão deve continuar `dormindo` (nunca `erro`), com evento `perfil.credencial_indisponivel`.
    let rp = a
        .cmd(
            "sessao.presenca",
            json!({"sessao": s, "observando": false, "hibernar_se_ociosa": true}),
        )
        .await;
    assert_eq!(rp["ok"], true, "{rp}");
    a.evento(Duration::from_secs(5), "sessao dormiu", |e| {
        e["nome"] == "sessao.estado" && e["sessao"] == s && e["dados"]["estado"] == "dormindo"
    })
    .await;

    a.srv.estado().recusar_credencial_agente = true;
    let _ = a.enviar(&s, "eco").await;
    let ev_err = a
        .evento(Duration::from_secs(10), "credencial indisponivel", |e| {
            e["nome"] == "erro"
                && e["sessao"] == s
                && e["dados"]["codigo"] == "perfil.credencial_indisponivel"
        })
        .await;
    assert_eq!(ev_err["dados"]["pode_repetir"], true);
    let ls = a.ler("sessao.listar", json!({})).await;
    let st = ls["resultado"]["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["sessao"] == s)
        .unwrap();
    assert_eq!(
        st["estado"], "dormindo",
        "sessão sem credencial ao acordar deveria continuar dormindo: {st}"
    );

    // Zero arquivo de chave gravado em disco e zero vazamento em redb/log/eventos.
    assert!(!a.dados.join("motor/segredos/perfil-c10-api.chave").exists());
    a.matar_motor().await;
    let redb_bytes = std::fs::read(a.dados.join("motor/armazenamento.redb")).unwrap();
    assert!(
        !redb_bytes
            .windows(chave_cofre.len())
            .any(|w| w == chave_cofre.as_bytes()),
        "chave do cofre vazou em armazenamento.redb"
    );
    assert!(
        !a.log().contains(chave_cofre),
        "chave do cofre vazou no log"
    );
    assert!(
        !serde_json::to_string(&a.eventos())
            .unwrap()
            .contains(chave_cofre),
        "chave do cofre vazou em eventos"
    );
}

/// #105752: `perfil.conferir` de conta `chave_api` respeita `prazo_s` (sem cortar em 20 s fixos),
/// devolve `motivo: "initialize_prazo_esgotado"` quando o agente estoura o prazo de `initialize`,
/// e confirma `autenticado: true` + `opcoes` quando o agente lento termina dentro do prazo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corppane_105752_perfil_conferir_prazo_s_e_motivo_initialize_prazo_esgotado() {
    let mut a = Ambiente::novo("n2d-105752-prazo").await;
    a.roteiro("atraso_inicio_ms = 2000\n");
    politica_n2d(&a, "permitir_perfis_geridos = true");
    a.subir().await;

    let r = a
        .cmd(
            "perfil.criar",
            json!({"perfil": "c10-lento", "agente": "falso", "tipo": "chave_api"}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    a.srv
        .estado()
        .chaves_agente
        .insert("c10-lento".into(), "sk-chave-teste-105752-valida".into());

    // 1. Com `prazo_s: 1` (init <= 800 ms < 2000 ms): devolve `autenticado: null` e `motivo` tipado.
    let r_timeout = a
        .ler(
            "perfil.conferir",
            json!({"perfil": "c10-lento", "prazo_s": 1}),
        )
        .await;
    assert_eq!(r_timeout["ok"], true, "{r_timeout}");
    assert_eq!(
        r_timeout["resultado"]["autenticado"],
        serde_json::Value::Null
    );
    assert_eq!(
        r_timeout["resultado"]["motivo"], "initialize_prazo_esgotado",
        "estouro de prazo no initialize deve devolver motivo específico: {r_timeout}"
    );

    // 2. Com `prazo_s: 10` (init <= 8000 ms > 2000 ms): agente lento conclui e confirma `autenticado: true`.
    let r_ok = a
        .ler(
            "perfil.conferir",
            json!({"perfil": "c10-lento", "prazo_s": 10}),
        )
        .await;
    assert_eq!(r_ok["ok"], true, "{r_ok}");
    assert_eq!(r_ok["resultado"]["autenticado"], true, "{r_ok}");
    assert!(
        r_ok["resultado"].get("motivo").is_none(),
        "conferência bem-sucedida não deve trazer motivo de falha: {r_ok}"
    );
    assert!(
        r_ok["resultado"]["opcoes"].is_object(),
        "conferência bem-sucedida deve devolver opções do session/new: {r_ok}"
    );
}
