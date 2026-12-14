//! Testes da fatia A2 (N2d): perfis geridos (`EP10-01`), chaves novas da
//! política local (`EP10-07`), permissões da pasta e `umask 077` (`C10-07.3`,
//! `TC10-05`), partida serializada e manutenção exclusiva por perfil (`C10-08`,
//! `TC10-27`), e `sessao.em_turno` em `sessao.trocar_perfil` (`EP10-17`,
//! `TC10-36`).

mod banco;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use banco::*;
use serde_json::{Value, json};

fn politica_com(a: &Ambiente, extra: &str) {
    let base = if extra.contains("teto_sessoes_acordadas") {
        POLITICA_PADRAO.replace("teto_sessoes_acordadas = 4\n", "")
    } else {
        POLITICA_PADRAO.to_owned()
    };
    a.politica(&format!(
        "pastas_permitidas = [{:?}]\n{base}\n{extra}\n",
        a.projeto.display().to_string(),
    ));
}

fn tabela_com_sem_credencial(a: &Ambiente) {
    let arq = a.config.join("motor/agentes.toml");
    let t = std::fs::read_to_string(&arq).unwrap();
    let novo = t.replace(
        "tipos = [\"chave_api\"]",
        "tipos = [\"chave_api\", \"sem_credencial\"]",
    );
    assert!(novo.contains("sem_credencial"));
    let _ = std::fs::remove_file(&arq);
    std::fs::write(&arq, novo).unwrap();
    std::fs::set_permissions(&arq, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn pasta_perfil(a: &Ambiente, nome: &str) -> PathBuf {
    a.dados.join("motor/perfis").join(nome)
}

/// TC10-08 / EP10-01 / EP10-07: política fechada por padrão, ciclo de perfis
/// geridos, recusa de injeção e recusa de argumentos proibidos na tabela.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc10_08_politica_padrao_fechada_injecao_e_argumento_proibido() {
    // C10-06.5: a carga da tabela recusa argumentos proibidos no comando de login.
    for proibido in [
        "--console",
        "--oauth",
        "--with-api-key",
        "--with-access-token",
        "setup-token",
    ] {
        let ruim = motor::agentes::TABELA_EMBUTIDA.replace(
            "login = { executavel = \"claude\", argumentos = [\"auth\", \"login\"] }",
            &format!(
                "login = {{ executavel = \"claude\", argumentos = [\"auth\", \"login\", \"{proibido}\"] }}"
            ),
        );
        assert!(
            motor::agentes::Tabela::ler(&ruim).is_err(),
            "tabela aceitou argumento proibido {proibido}"
        );
    }

    let mut a = Ambiente::novo("n2d-a2-pol").await;
    tabela_com_sem_credencial(&a);
    // Sem as três chaves novas na política: todas nascem `false` e o servidor não cria/remove perfil.
    politica_com(&a, "");
    a.subir().await;

    let est = a.ler("no.estado", json!({})).await;
    assert_eq!(est["ok"], true, "{est}");
    assert_eq!(
        est["resultado"]["politica"]["permitir_perfis_geridos"],
        false
    );
    assert_eq!(
        est["resultado"]["politica"]["permitir_login_conduzido"],
        false
    );
    assert_eq!(
        est["resultado"]["politica"]["permitir_importar_perfil"],
        false
    );
    assert!(
        est["resultado"]["politica"]
            .get("pastas_importacao")
            .is_none(),
        "pastas_importacao não pode vazar em no.estado: {est}"
    );

    let r = a
        .cmd(
            "perfil.criar",
            json!({"perfil": "c10-p1", "agente": "falso", "tipo": "sem_credencial"}),
        )
        .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "politica.perfis_geridos_nao_liberado");
    assert_eq!(r["erro"]["regra"], "permitir_perfis_geridos");

    let r = a.cmd("perfil.gerir", json!({"perfil": "p"})).await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "politica.perfis_geridos_nao_liberado");

    let r = a.cmd("perfil.remover", json!({"perfil": "p"})).await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "politica.perfis_geridos_nao_liberado");

    // Liga `permitir_perfis_geridos = true`.
    politica_com(
        &a,
        "permitir_perfis_geridos = true\npastas_importacao = [\"/tmp\"]",
    );
    let est = a.ler("no.estado", json!({})).await;
    assert_eq!(
        est["resultado"]["politica"]["permitir_perfis_geridos"],
        true
    );
    assert!(
        est["resultado"]["politica"]
            .get("pastas_importacao")
            .is_none(),
        "pastas_importacao nunca aparece em no.estado"
    );

    // Nomes com injeção ou travessia são recusados com contrato.campo_invalido.
    for ruim in ["../fora", "a;id", "$(id)", "a\nb", ".oculto", ""] {
        let r = a
            .cmd(
                "perfil.criar",
                json!({"perfil": ruim, "agente": "falso", "tipo": "sem_credencial"}),
            )
            .await;
        assert_eq!(r["ok"], false, "aceitou perfil {ruim:?}: {r}");
        assert_eq!(
            r["erro"]["codigo"], "contrato.campo_invalido",
            "{ruim:?}: {r}"
        );
    }

    // Cria perfil gerido e verifica duplicado, agente desconhecido e tipo não aceito.
    let r = a
        .cmd(
            "perfil.criar",
            json!({"perfil": "c10-conta-1", "agente": "falso", "tipo": "sem_credencial"}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["perfil"], "c10-conta-1");
    assert_eq!(r["resultado"]["estado"], "pronto");

    let dup = a
        .cmd(
            "perfil.criar",
            json!({"perfil": "c10-conta-1", "agente": "falso", "tipo": "sem_credencial"}),
        )
        .await;
    assert_eq!(dup["ok"], false, "{dup}");
    assert_eq!(dup["erro"]["codigo"], "perfil.ja_existe");

    let ag_desc = a
        .cmd(
            "perfil.criar",
            json!({"perfil": "c10-conta-2", "agente": "nao-existe", "tipo": "chave_api"}),
        )
        .await;
    assert_eq!(ag_desc["ok"], false, "{ag_desc}");
    assert_eq!(ag_desc["erro"]["codigo"], "agente.desconhecido");

    let tipo_nao = a
        .cmd(
            "perfil.criar",
            json!({"perfil": "c10-conta-2", "agente": "falso", "tipo": "login_no_agente"}),
        )
        .await;
    assert_eq!(tipo_nao["ok"], false, "{tipo_nao}");
    assert_eq!(tipo_nao["erro"]["codigo"], "perfil.tipo_nao_aceito");

    // Perfil local ("teste") nasce não gerido: `perfil.remover` recusa até `perfil.gerir`.
    let rem_nao_gerido = a.cmd("perfil.remover", json!({"perfil": "teste"})).await;
    assert_eq!(rem_nao_gerido["ok"], false, "{rem_nao_gerido}");
    assert_eq!(rem_nao_gerido["erro"]["codigo"], "perfil.tipo_nao_aceito");

    let gerir = a.cmd("perfil.gerir", json!({"perfil": "teste"})).await;
    assert_eq!(gerir["ok"], true, "{gerir}");
    assert_eq!(gerir["resultado"]["gerido"], true);

    let est = a.ler("no.estado", json!({})).await;
    let perfis = est["resultado"]["perfis"].as_array().unwrap();
    let p_info = perfis.iter().find(|x| x["nome"] == "teste").unwrap();
    assert_eq!(p_info["gerido"], true);
    assert_eq!(p_info["em_manutencao"], false);
    assert_eq!(p_info["sessoes_acordadas"], 0);

    let rem_ok = a
        .cmd("perfil.remover", json!({"perfil": "c10-conta-1"}))
        .await;
    assert_eq!(rem_ok["ok"], true, "{rem_ok}");
    assert_eq!(rem_ok["resultado"]["situacao"], "removido");
    assert!(!pasta_perfil(&a, "c10-conta-1").exists());

    // Remover de novo devolve `inexistente` (idempotente).
    let rem_inex = a
        .cmd("perfil.remover", json!({"perfil": "c10-conta-1"}))
        .await;
    assert_eq!(rem_inex["ok"], true, "{rem_inex}");
    assert_eq!(rem_inex["resultado"]["situacao"], "inexistente");

    // EP10-07: campo desconhecido na política a invalida (fail-closed).
    politica_com(&a, "campo_inexistente_do_futuro = true");
    let est = a.ler("no.estado", json!({})).await;
    assert_eq!(est["resultado"]["politica"]["valida"], false);
}

/// TC10-05 / C10-07.3: permissões da raiz do perfil (`0700`), recusa de bits
/// de grupo/outros e link simbólico (`perfil.permissoes_inseguras` + evento
/// `erro`), `umask 077` nos arquivos criados pelo agente, e isolamento entre
/// dois perfis.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc10_05_permissoes_pasta_umask_077_e_isolamento() {
    let mut a = Ambiente::novo("n2d-a2-perm").await;
    tabela_com_sem_credencial(&a);
    a.roteiro("criar_arquivo_config = \"criado-pelo-agente.txt\"\n");
    politica_com(
        &a,
        "permitir_perfis_geridos = true\nteto_sessoes_acordadas = 4",
    );
    a.subir().await;

    for nome in ["c10-a", "c10-b"] {
        let r = a
            .cmd(
                "perfil.criar",
                json!({"perfil": nome, "agente": "falso", "tipo": "sem_credencial"}),
            )
            .await;
        assert_eq!(r["ok"], true, "{r}");
        let raiz = pasta_perfil(&a, nome);
        assert_eq!(
            std::fs::metadata(&raiz).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(raiz.join("config"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    // Abre sessões em dois perfis distintos: cada agente vê só a própria pasta e cria arquivo com umask 077.
    let s_a = a.abrir(json!({"perfil": "c10-a"})).await;
    let s_b = a.abrir(json!({"perfil": "c10-b"})).await;
    assert_ne!(s_a, s_b);

    let arq_a = pasta_perfil(&a, "c10-a")
        .join("config")
        .join("criado-pelo-agente.txt");
    let arq_b = pasta_perfil(&a, "c10-b")
        .join("config")
        .join("criado-pelo-agente.txt");
    assert!(arq_a.is_file(), "agente não criou arquivo no perfil A");
    assert!(arq_b.is_file(), "agente não criou arquivo no perfil B");
    assert_eq!(
        std::fs::metadata(&arq_a).unwrap().permissions().mode() & 0o077,
        0,
        "arquivo criado pelo agente tem bits de grupo/outros (umask 077 falhou)"
    );
    assert_eq!(
        std::fs::metadata(&arq_b).unwrap().permissions().mode() & 0o077,
        0,
        "arquivo criado pelo agente tem bits de grupo/outros (umask 077 falhou)"
    );

    let inicios: Vec<Value> = a
        .registro_agente()
        .into_iter()
        .filter(|r| r["tipo"] == "inicio")
        .collect();
    assert_eq!(inicios.len(), 2);
    assert_ne!(
        inicios[0]["dados"]["pasta_config"],
        inicios[1]["dados"]["pasta_config"]
    );

    // Perfil com bit de grupo em `config/`: recusa com `perfil.permissoes_inseguras` sem subir processo.
    let r = a
        .cmd(
            "perfil.criar",
            json!({"perfil": "c10-inseguro", "agente": "falso", "tipo": "sem_credencial"}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    std::fs::set_permissions(
        pasta_perfil(&a, "c10-inseguro").join("config"),
        std::fs::Permissions::from_mode(0o750),
    )
    .unwrap();

    let antes_inicios = a
        .registro_agente()
        .into_iter()
        .filter(|r| r["tipo"] == "inicio")
        .count();
    let r = a
        .cmd(
            "sessao.abrir",
            json!({
                "agente": "falso",
                "perfil": "c10-inseguro",
                "pasta": a.projeto,
                "modo": {"classe": "pergunta_sempre"}
            }),
        )
        .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "perfil.permissoes_inseguras");
    let depois_inicios = a
        .registro_agente()
        .into_iter()
        .filter(|r| r["tipo"] == "inicio")
        .count();
    assert_eq!(
        antes_inicios, depois_inicios,
        "agente subiu com perfil de permissões inseguras"
    );
    let ev = a
        .evento(Duration::from_secs(5), "erro permissoes_inseguras", |e| {
            e["nome"] == "erro" && e["dados"]["codigo"] == "perfil.permissoes_inseguras"
        })
        .await;
    assert_eq!(ev["dados"]["perfil"], "c10-inseguro");

    // Link simbólico no lugar de `config/`: também recusa com `perfil.permissoes_inseguras`.
    let alvo_link = a.dir.join("alvo-externo");
    std::fs::create_dir_all(&alvo_link).unwrap();
    std::fs::set_permissions(&alvo_link, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_dir = pasta_perfil(&a, "c10-inseguro").join("config");
    std::fs::remove_dir_all(&cfg_dir).unwrap();
    std::os::unix::fs::symlink(&alvo_link, &cfg_dir).unwrap();

    let r = a
        .cmd(
            "sessao.abrir",
            json!({
                "agente": "falso",
                "perfil": "c10-inseguro",
                "pasta": a.projeto,
                "modo": {"classe": "pergunta_sempre"}
            }),
        )
        .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "perfil.permissoes_inseguras");
    assert_eq!(r["erro"]["detalhes"]["motivo"], "link_simbolico");
}

/// TC10-27 / C10-08: 8 sessões simultâneas no mesmo perfil partem em série e
/// convivem; manutenção exclusiva bloqueia em turno (`sessoes_em_turno`) e em
/// sessão acordada sem retomada (`sessoes_sem_retomada`), hiberna ociosas
/// elegíveis, e `perfil.partida_ocupada` dispara quando estoura o prazo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc10_27_partida_serializada_e_manutencao_exclusiva() {
    // Parte 1: 8 sessões simultâneas no mesmo perfil partem estritamente em série e convivem.
    {
        let mut a = Ambiente::novo("n2d-a2-serial").await;
        tabela_com_sem_credencial(&a);
        a.roteiro("atraso_inicio_ms = 80\n");
        politica_com(
            &a,
            "permitir_perfis_geridos = true\nteto_sessoes_acordadas = 10",
        );
        a.subir().await;

        let r = a
            .cmd(
                "perfil.criar",
                json!({"perfil": "c10-oito", "agente": "falso", "tipo": "sem_credencial"}),
            )
            .await;
        assert_eq!(r["ok"], true, "{r}");

        let futs: Vec<_> = (0..8)
            .map(|i| {
                let srv = a.srv.clone();
                let pasta = a.projeto.clone();
                let chave = format!("chave-abrir-oito-{i:02}-abcdefgh");
                async move {
                    srv.comando(
                        "sessao.abrir",
                        Some(&chave),
                        json!({
                            "agente": "falso",
                            "perfil": "c10-oito",
                            "pasta": pasta,
                            "modo": {"classe": "pergunta_sempre"},
                        }),
                    )
                    .await
                }
            })
            .collect();
        let respostas = futures_util::future::join_all(futs).await;
        for (i, r) in respostas.iter().enumerate() {
            assert_eq!(r["ok"], true, "sessão {i} falhou: {r}");
        }

        // Confirma que todas as 8 convivem acordadas no retrato do nó.
        let est = a.ler("no.estado", json!({})).await;
        let p_oito = est["resultado"]["perfis"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["nome"] == "c10-oito")
            .unwrap();
        assert_eq!(p_oito["sessoes_acordadas"], 8);

        // Confirma que os 8 intervalos [partida_inicio, partida_fim] NÃO se sobrepõem.
        let reg = a.registro_agente();
        let mut inicios: Vec<(u64, u128)> = Vec::new();
        let mut fins: Vec<(u64, u128)> = Vec::new();
        for ev in &reg {
            let pid = ev["pid"].as_u64().unwrap_or(0);
            let t = ev["t"].as_u64().map(u128::from).unwrap_or(0);
            match ev["tipo"].as_str() {
                Some("partida_inicio") => inicios.push((pid, t)),
                Some("partida_fim") => fins.push((pid, t)),
                _ => {}
            }
        }
        assert_eq!(inicios.len(), 8, "esperava 8 partida_inicio: {inicios:?}");
        assert_eq!(fins.len(), 8, "esperava 8 partida_fim: {fins:?}");
        let mut intervalos: Vec<(u128, u128)> = inicios
            .iter()
            .map(|(pid, ti)| {
                let tf = fins.iter().find(|(p, _)| p == pid).unwrap().1;
                (*ti, tf)
            })
            .collect();
        intervalos.sort_by_key(|x| x.0);
        for w in intervalos.windows(2) {
            assert!(
                w[0].1 <= w[1].0,
                "duas partidas se sobrepuseram no mesmo perfil: {:?} vs {:?}",
                w[0],
                w[1]
            );
        }
    }

    // Parte 2: manutenção exclusiva bloqueia em turno (`sessoes_em_turno`), hiberna ociosa e remove.
    {
        let mut a = Ambiente::novo("n2d-a2-manut").await;
        tabela_com_sem_credencial(&a);
        let solta = a.dir.join("solta-turno");
        a.roteiro(&format!(
            "[[passo]]\nquando = \"segura\"\nacoes = [\n  {{ tipo = \"esperar_arquivo\", caminho = {:?}, ate_ms = 30000 }},\n  {{ tipo = \"texto\", texto = \"pronto\" }}\n]\n",
            solta.display().to_string()
        ));
        politica_com(&a, "permitir_perfis_geridos = true");
        a.subir().await;

        let r = a
            .cmd(
                "perfil.criar",
                json!({"perfil": "c10-m", "agente": "falso", "tipo": "sem_credencial"}),
            )
            .await;
        assert_eq!(r["ok"], true, "{r}");

        let s = a.abrir(json!({"perfil": "c10-m"})).await;
        let env = a.enviar(&s, "segura").await;
        let turno = env["turno"].as_str().unwrap().to_owned();

        // Com turno em andamento: `perfil.remover` recusa com `perfil.em_uso` e lista a sessão.
        let r = a.cmd("perfil.remover", json!({"perfil": "c10-m"})).await;
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(r["erro"]["codigo"], "perfil.em_uso");
        assert_eq!(r["erro"]["pode_repetir"], true);
        let em_turno = r["erro"]["detalhes"]["sessoes_em_turno"]
            .as_array()
            .unwrap();
        assert!(em_turno.iter().any(|x| x == &s), "{r}");

        // Solta o turno: sessão volta a `livre` (ociosa e elegível a hibernação).
        std::fs::write(&solta, b"go").unwrap();
        a.fim_de_turno(&s, &turno).await;

        // Agora `perfil.remover` hiberna a sessão ociosa pelo ADR-002 e apaga o perfil.
        let r = a.cmd("perfil.remover", json!({"perfil": "c10-m"})).await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["resultado"]["situacao"], "removido");
        assert!(!pasta_perfil(&a, "c10-m").exists());

        let ev_dormiu = a
            .evento(
                Duration::from_secs(5),
                "sessao hibernou na manutencao",
                |e| {
                    e["nome"] == "sessao.estado"
                        && e["sessao"] == s
                        && e["dados"]["estado"] == "dormindo"
                        && e["dados"]["motivo"] == "manutencao"
                },
            )
            .await;
        assert_eq!(ev_dormiu["dados"]["estado"], "dormindo");
    }

    // Parte 3: sessão acordada sem retomada nativa bloqueia manutenção (`sessoes_sem_retomada`).
    {
        let mut a = Ambiente::novo("n2d-a2-semret").await;
        tabela_com_sem_credencial(&a);
        a.roteiro("sem_resume = true\nsem_load = true\n");
        politica_com(&a, "permitir_perfis_geridos = true");
        a.subir().await;

        let r = a
            .cmd(
                "perfil.criar",
                json!({"perfil": "c10-sr", "agente": "falso", "tipo": "sem_credencial"}),
            )
            .await;
        assert_eq!(r["ok"], true, "{r}");

        let s = a.abrir(json!({"perfil": "c10-sr"})).await;
        let r = a.cmd("perfil.remover", json!({"perfil": "c10-sr"})).await;
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(r["erro"]["codigo"], "perfil.em_uso");
        let sr = r["erro"]["detalhes"]["sessoes_sem_retomada"]
            .as_array()
            .unwrap();
        assert!(sr.iter().any(|x| x == &s), "{r}");
    }

    // Parte 4: prazo curto de partida serializada devolve `perfil.partida_ocupada`.
    {
        let mut a = Ambiente::novo("n2d-a2-ocup").await;
        tabela_com_sem_credencial(&a);
        a.roteiro("atraso_inicio_ms = 900\n");
        a.config_local("prazo_partida_perfil_s = 0.2\n");
        politica_com(
            &a,
            "permitir_perfis_geridos = true\nteto_sessoes_acordadas = 4",
        );
        a.subir().await;

        let r = a
            .cmd(
                "perfil.criar",
                json!({"perfil": "c10-oc", "agente": "falso", "tipo": "sem_credencial"}),
            )
            .await;
        assert_eq!(r["ok"], true, "{r}");

        let srv1 = a.srv.clone();
        let srv2 = a.srv.clone();
        let pasta1 = a.projeto.clone();
        let pasta2 = a.projeto.clone();
        let (r1, r2) = tokio::join!(
            srv1.comando(
                "sessao.abrir",
                Some("chave-ocup-1-abcdefghijkl"),
                json!({
                    "agente": "falso",
                    "perfil": "c10-oc",
                    "pasta": pasta1,
                    "modo": {"classe": "pergunta_sempre"},
                }),
            ),
            srv2.comando(
                "sessao.abrir",
                Some("chave-ocup-2-abcdefghijkl"),
                json!({
                    "agente": "falso",
                    "perfil": "c10-oc",
                    "pasta": pasta2,
                    "modo": {"classe": "pergunta_sempre"},
                }),
            ),
        );
        let ok_count = [r1["ok"].as_bool(), r2["ok"].as_bool()]
            .into_iter()
            .filter(|&x| x == Some(true))
            .count();
        assert_eq!(ok_count, 1, "esperava 1 sucesso e 1 ocupada: {r1} | {r2}");
        let erro = if r1["ok"] == false { &r1 } else { &r2 };
        assert_eq!(erro["erro"]["codigo"], "perfil.partida_ocupada", "{erro}");
        assert_eq!(erro["erro"]["pode_repetir"], true, "{erro}");
    }
}

/// TC10-36 (lado do motor) / EP10-17: `sessao.trocar_perfil` em turno aberto
/// responde `sessao.em_turno` (`pode_repetir: true`, `detalhes.estado`) e
/// funciona normalmente em `livre`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc10_36_trocar_perfil_em_turno_devolve_sessao_em_turno() {
    let mut a = Ambiente::novo("n2d-a2-troca").await;
    tabela_com_sem_credencial(&a);
    let solta = a.dir.join("solta-troca");
    a.roteiro(&format!(
        "[[passo]]\nquando = \"trava\"\nacoes = [\n  {{ tipo = \"esperar_arquivo\", caminho = {:?}, ate_ms = 30000 }},\n  {{ tipo = \"texto\", texto = \"ok\" }}\n]\n",
        solta.display().to_string()
    ));
    politica_com(&a, "permitir_perfis_geridos = true");
    a.subir().await;

    for nome in ["c10-t1", "c10-t2"] {
        let r = a
            .cmd(
                "perfil.criar",
                json!({"perfil": nome, "agente": "falso", "tipo": "sem_credencial"}),
            )
            .await;
        assert_eq!(r["ok"], true, "{r}");
    }

    let s = a.abrir(json!({"perfil": "c10-t1"})).await;
    let env = a.enviar(&s, "trava").await;
    let turno = env["turno"].as_str().unwrap().to_owned();

    // Em turno aberto: `sessao.em_turno` (pode_repetir: true, detalhes.estado: "rodando").
    let r = a
        .cmd(
            "sessao.trocar_perfil",
            json!({"sessao": s, "perfil": "c10-t2"}),
        )
        .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "sessao.em_turno", "{r}");
    assert_eq!(r["erro"]["pode_repetir"], true, "{r}");
    assert_eq!(r["erro"]["detalhes"]["estado"], "rodando", "{r}");

    // Termina o turno e troca normalmente.
    std::fs::write(&solta, b"go").unwrap();
    a.fim_de_turno(&s, &turno).await;

    let r = a
        .cmd(
            "sessao.trocar_perfil",
            json!({"sessao": s, "perfil": "c10-t2"}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["perfil_novo"], "c10-t2");
}
