//! F1 da frente de plugins: domínio puro de `crates/subir/src/c4/plugins.rs`
//! (manifesto, pacote, concessões, CSP e rascunho).

use nucleo_subir::c4::plugins::{
    ArquivoPacotePlugin, CPU_PADRAO_N3_PCT, ConcessaoPedida, DADOS_TETO_N3_MB, EscopoConcedido,
    MAX_BYTES_RASCUNHO_PLUGIN, MEMORIA_PADRAO_N3_MB, MEMORIA_TETO_N3_MB, NOME_MANIFESTO_PLUGIN,
    PermissaoPlugin, RuntimeProcesso, TAREFAS_TETO_N3, conferir_concessoes,
    conferir_rascunho_plugin, csp_plugin, dentro_das_pastas, eh_unidade_plugin_n3, escopo_cabe,
    escopo_concedido, inspecionar_pacote_plugin, nome_casa_padroes, parsear_manifesto_plugin,
    pastas_do_escopo, resumo_pacote_plugin, tipo_arquivo_plugin, unidade_plugin_n3,
};
use serde_json::{Value, json};

type Res = Result<(), String>;
/// Mudança aplicada ao manifesto bom para virar um caso de recusa.
type Ajuste = Box<dyn Fn(&mut Value)>;

fn manifesto_ok() -> Value {
    json!({
        "formato": 2,
        "id": "kanban",
        "nome": "Kanban da área",
        "versao": "1.0.0",
        "vista": { "entrada": "index.html" },
        "permissoes": [
            { "permissao": "conversas.ler", "escopo": { "conversas": "escolhidas", "maximo": 2 } },
            { "permissao": "arquivos.ler",
              "escopo": { "pastas": ["docs/", "notas"], "padroes": ["*.MD", "lista.json"] } }
        ],
        "contribui": {
            "menu": [{ "rotulo": "Kanban" }],
            "atalhos": [{ "rotulo": "Site", "url": "https://exemplo.com/a" }],
            "tema": { "acento": "#3355FF" }
        }
    })
}

fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap_or_default()
}

fn arq(c: &str, b: &[u8]) -> ArquivoPacotePlugin {
    ArquivoPacotePlugin {
        caminho_rel: c.to_owned(),
        bytes: b.to_vec(),
    }
}

fn recusa(v: &Value) -> bool {
    parsear_manifesto_plugin(&bytes(v)).is_err()
}

#[test]
fn manifesto_normaliza_e_recusa_o_desconhecido() -> Res {
    let m = parsear_manifesto_plugin(&bytes(&manifesto_ok())).map_err(|e| e.mensagem)?;
    assert_eq!(
        m.nomes_permissoes(),
        vec![PermissaoPlugin::ConversasLer, PermissaoPlugin::ArquivosLer]
    );
    let arq = m
        .declarada(PermissaoPlugin::ArquivosLer)
        .ok_or("arquivos.ler declarada")?;
    assert_eq!(
        arq.escopo.pastas,
        vec!["docs".to_owned(), "notas".to_owned()]
    );
    assert_eq!(
        arq.escopo.padroes,
        vec!["*.md".to_owned(), "lista.json".to_owned()]
    );
    assert_eq!(
        m.contribui
            .tema
            .as_ref()
            .and_then(|t| t.get("acento"))
            .map(String::as_str),
        Some("#3355ff")
    );
    assert_eq!(
        m.vista.as_ref().map(|v| v.titulo.as_str()),
        Some("Kanban da área")
    );

    // Campo fora do contrato recusa (nada de pedir sudo, ferramenta ou rede pelo manifesto).
    for (campo, valor) in [
        ("sudo", json!(true)),
        ("ferramentas", json!(["x"])),
        ("rede", json!(["api.exemplo.com"])),
    ] {
        let mut v = manifesto_ok();
        v[campo] = valor;
        assert!(recusa(&v), "{campo}");
    }
    let casos: Vec<(&str, Ajuste)> = vec![
        (
            "permissão fora da lista",
            Box::new(|v| {
                v["permissoes"] = json!([{ "permissao": "cofre.ler", "escopo": { "conversas": "todas_da_area" } }])
            }),
        ),
        (
            "formato 1 (lista de nomes)",
            Box::new(|v| {
                v["formato"] = json!(1);
                v["permissoes"] = json!(["conversas.ler"]);
            }),
        ),
        (
            "permissão sem escopo",
            Box::new(|v| v["permissoes"] = json!([{ "permissao": "conversas.ler" }])),
        ),
        (
            "escopo vazio",
            Box::new(|v| v["permissoes"] = json!([{ "permissao": "conversas.ler", "escopo": {} }])),
        ),
        (
            "permissão repetida",
            Box::new(|v| {
                v["permissoes"] = json!([
                    { "permissao": "conversas.ler", "escopo": { "conversas": "todas_da_area" } },
                    { "permissao": "conversas.ler", "escopo": { "conversas": "escolhidas", "maximo": 1 } }
                ])
            }),
        ),
        (
            "escolhidas sem máximo",
            Box::new(|v| {
                v["permissoes"] = json!([{ "permissao": "conversas.ler", "escopo": { "conversas": "escolhidas" } }])
            }),
        ),
        (
            "escolhidas acima de 20",
            Box::new(|v| {
                v["permissoes"] = json!([{ "permissao": "conversas.ler",
                    "escopo": { "conversas": "escolhidas", "maximo": 21 } }])
            }),
        ),
        (
            "todas_da_area com máximo",
            Box::new(|v| {
                v["permissoes"] = json!([{ "permissao": "conversas.ler",
                    "escopo": { "conversas": "todas_da_area", "maximo": 3 } }])
            }),
        ),
        (
            "pastas em permissão de conversa",
            Box::new(|v| {
                v["permissoes"] = json!([{ "permissao": "conversas.ler",
                    "escopo": { "conversas": "todas_da_area", "pastas": ["docs"] } }])
            }),
        ),
        (
            "arquivos.ler sem padrões",
            Box::new(|v| {
                v["permissoes"] =
                    json!([{ "permissao": "arquivos.ler", "escopo": { "pastas": ["docs"] } }])
            }),
        ),
        (
            "padrão * sozinho",
            Box::new(|v| {
                v["permissoes"] = json!([{ "permissao": "arquivos.ler",
                    "escopo": { "pastas": ["docs"], "padroes": ["*"] } }])
            }),
        ),
        (
            "padrão com barra",
            Box::new(|v| {
                v["permissoes"] = json!([{ "permissao": "arquivos.ler",
                    "escopo": { "pastas": ["docs"], "padroes": ["sub/*.md"] } }])
            }),
        ),
        (
            "padrão com dois *",
            Box::new(|v| {
                v["permissoes"] = json!([{ "permissao": "arquivos.ler",
                    "escopo": { "pastas": ["docs"], "padroes": ["*a*.md"] } }])
            }),
        ),
        (
            "conversas em arquivos.ler",
            Box::new(|v| {
                v["permissoes"] = json!([{ "permissao": "arquivos.ler",
                    "escopo": { "pastas": ["docs"], "padroes": ["*.md"], "conversas": "todas_da_area" } }])
            }),
        ),
        (
            "tema com url",
            Box::new(|v| v["contribui"]["tema"] = json!({ "fundo": "url(x)" })),
        ),
        (
            "token de tema desconhecido",
            Box::new(|v| v["contribui"]["tema"] = json!({ "fonte": "#fff" })),
        ),
        (
            "atalho javascript:",
            Box::new(|v| {
                v["contribui"]["atalhos"] = json!([{ "rotulo": "x", "url": "javascript:alert(1)" }])
            }),
        ),
        (
            "atalho com usuário no host",
            Box::new(|v| {
                v["contribui"]["atalhos"] = json!([{ "rotulo": "x", "url": "https://a@b.com/" }])
            }),
        ),
        (
            "pasta com ..",
            Box::new(|v| v["permissoes"][1]["escopo"]["pastas"] = json!(["../fora"])),
        ),
        (
            "pasta oculta",
            Box::new(|v| v["permissoes"][1]["escopo"]["pastas"] = json!([".git"])),
        ),
        (
            "arquivos.ler sem pastas",
            Box::new(|v| v["permissoes"][1]["escopo"]["pastas"] = json!([])),
        ),
        (
            "nome com invisível",
            Box::new(|v| v["nome"] = json!("Kanban\u{202E}x")),
        ),
        ("id com maiúscula", Box::new(|v| v["id"] = json!("Kanban"))),
        ("formato 3", Box::new(|v| v["formato"] = json!(3))),
        (
            "permissões sem vista",
            Box::new(|v| {
                if let Some(o) = v.as_object_mut() {
                    o.remove("vista");
                }
            }),
        ),
        (
            "vista que não é html",
            Box::new(|v| v["vista"] = json!({ "entrada": "app.js" })),
        ),
    ];
    for (rotulo, mexer) in casos {
        let mut v = manifesto_ok();
        mexer(&mut v);
        assert!(recusa(&v), "{rotulo}");
    }
    Ok(())
}

#[test]
fn pacote_confere_caminho_tipo_vista_e_resumo() -> Res {
    let man = bytes(&manifesto_ok());
    let ok = vec![
        arq(NOME_MANIFESTO_PLUGIN, &man),
        arq(
            "index.html",
            b"<html><script src=\"app.js\"></script></html>",
        ),
        arq("app.js", b"fetch('https://x.com')"),
    ];
    let i = inspecionar_pacote_plugin(&ok).map_err(|e| e.mensagem)?;
    assert_eq!(i.arquivos_sha256.len(), 3);
    assert_eq!(i.resumo_sha256, resumo_pacote_plugin(&i.arquivos_sha256));
    assert_eq!(i.resumo_sha256.len(), 64);
    assert!(
        i.alertas.iter().any(|a| a.contains("internet")),
        "{:?}",
        i.alertas
    );

    let mut sem_vista = ok.clone();
    sem_vista.retain(|a| a.caminho_rel != "index.html");
    assert!(inspecionar_pacote_plugin(&sem_vista).is_err());
    for (c, b) in [
        (".env", &b"x=1"[..]),
        ("a/../b.js", &b""[..]),
        ("run.sh", &b"rm -rf /"[..]),
        ("x.js", &[0xff, 0xfe][..]),
        ("index.html", &b"de novo"[..]),
    ] {
        let mut ruim = ok.clone();
        ruim.push(arq(c, b));
        assert!(inspecionar_pacote_plugin(&ruim).is_err(), "{c}");
    }
    let mut inline = ok.clone();
    inline.push(arq("b.html", b"<script>alert(1)</script>"));
    let i2 = inspecionar_pacote_plugin(&inline).map_err(|e| e.mensagem)?;
    assert!(
        i2.alertas.iter().any(|a| a.contains("<script>")),
        "{:?}",
        i2.alertas
    );
    assert_ne!(i2.resumo_sha256, i.resumo_sha256);
    //  M1: saídas estreitas viram alerta na revisão.
    let mut saidas = ok.clone();
    saidas.push(arq(
        "s.js",
        b"new RTCPeerConnection({}); location.href = '/x'; window.open('/y');",
    ));
    let i3 = inspecionar_pacote_plugin(&saidas).map_err(|e| e.mensagem)?;
    for oque in ["RTCPeerConnection", "navegação (location)", "window.open"] {
        assert!(
            i3.alertas.iter().any(|a| a.contains(oque)),
            "{oque}: {:?}",
            i3.alertas
        );
    }
    // Sem manifesto na raiz.
    assert!(inspecionar_pacote_plugin(&ok[1..]).is_err());
    Ok(())
}

#[test]
fn concessoes_so_do_declarado_e_dentro_do_escopo() -> Res {
    let m = parsear_manifesto_plugin(&bytes(&manifesto_ok())).map_err(|e| e.mensagem)?;
    let pedir = |p: PermissaoPlugin, pastas: &[&str], conversas: &[&str]| ConcessaoPedida {
        permissao: p,
        pastas: pastas.iter().map(|s| (*s).to_owned()).collect(),
        conversas: conversas.iter().map(|s| (*s).to_owned()).collect(),
    };
    let c = conferir_concessoes(
        &m,
        &[
            pedir(PermissaoPlugin::ArquivosLer, &["docs/"], &[]),
            pedir(PermissaoPlugin::ConversasLer, &[], &["s1", "s2", "s1"]),
        ],
    )
    .map_err(|e| e.mensagem)?;
    assert_eq!(c[0].permissao, PermissaoPlugin::ConversasLer);
    assert_eq!(c[0].escopo, json!({ "conversas": ["s1", "s2"] }));
    assert_eq!(
        c[1].escopo,
        json!({ "pastas": ["docs"], "padroes": ["*.md", "lista.json"] })
    );
    // Fora do declarado, fora do escopo, campo da outra permissão, repetida, acima do máximo.
    for (rotulo, pedidas) in [
        (
            "não declarada",
            vec![pedir(PermissaoPlugin::MensagemRascunho, &[], &[])],
        ),
        (
            "pasta fora",
            vec![pedir(PermissaoPlugin::ArquivosLer, &["outra"], &[])],
        ),
        (
            "pastas em conversas",
            vec![pedir(PermissaoPlugin::ConversasLer, &["docs"], &["s1"])],
        ),
        (
            "conversas em arquivos",
            vec![pedir(PermissaoPlugin::ArquivosLer, &["docs"], &["s1"])],
        ),
        (
            "sem conversa escolhida",
            vec![pedir(PermissaoPlugin::ConversasLer, &[], &[])],
        ),
        (
            "acima do máximo",
            vec![pedir(PermissaoPlugin::ConversasLer, &[], &["a", "b", "c"])],
        ),
        (
            "id de conversa com controle",
            vec![pedir(PermissaoPlugin::ConversasLer, &[], &["a\nb"])],
        ),
        (
            "repetida",
            vec![
                pedir(PermissaoPlugin::ConversasLer, &[], &["s1"]),
                pedir(PermissaoPlugin::ConversasLer, &[], &["s1"]),
            ],
        ),
    ] {
        let r = conferir_concessoes(&m, &pedidas);
        assert!(
            r.as_ref()
                .is_err_and(|e| e.codigo == "plugin.concessao_invalida"),
            "{rotulo}: {r:?}"
        );
    }
    //  M6: lista vazia nega (falha fechada), em vez de conceder todas.
    let vazia = conferir_concessoes(&m, &[pedir(PermissaoPlugin::ArquivosLer, &[], &[])]);
    assert!(
        vazia
            .as_ref()
            .is_err_and(|e| e.codigo == "plugin.concessao_invalida"),
        "{vazia:?}"
    );
    assert!(
        !dentro_das_pastas("docs/a.md", &[]),
        "sem pasta, nada dentro"
    );
    assert_eq!(
        pastas_do_escopo("{\"pastas\":[\"docs\",\"../x\"]}"),
        vec!["docs".to_owned()]
    );
    assert!(pastas_do_escopo("lixo").is_empty());
    Ok(())
}

/// : o escopo gravado é o que a ponte confere (forma inválida = nada) e o que decide se
/// uma versão nova continua ligada.
#[test]
fn escopo_concedido_alcanca_so_o_declarado_e_cabe_so_se_nao_alarga() {
    let a = escopo_concedido(
        PermissaoPlugin::ArquivosLer,
        r#"{"pastas":["docs"],"padroes":["*.md","lista.json"]}"#,
    );
    assert!(a.alcanca_arquivo("docs/x/nota.MD"));
    assert!(a.alcanca_arquivo("docs/lista.json"));
    assert!(!a.alcanca_arquivo("docs/nota.txt"), "fora dos padrões");
    assert!(!a.alcanca_arquivo("outra/nota.md"), "fora das pastas");
    assert!(
        !a.alcanca_arquivo("docs/sublista.json"),
        "padrão sem * é o nome inteiro"
    );
    // R3: componente que começa com ponto nunca casa, nem com padrão que o cobriria.
    let e = escopo_concedido(
        PermissaoPlugin::ArquivosLer,
        r#"{"pastas":["docs"],"padroes":["*.md","*.env"]}"#,
    );
    assert!(!e.alcanca_arquivo("docs/.env"), ".env");
    assert!(!e.alcanca_arquivo("docs/.git/notas.md"), "pasta oculta");
    assert!(!e.alcanca_arquivo("docs/.oculto.md"), "arquivo oculto");
    assert!(e.alcanca_arquivo("docs/nota.md"));
    assert!(!a.alcanca_conversa("s1"));
    assert!(nome_casa_padroes(
        "a/diario-01.txt",
        &["diario-*.txt".to_owned()]
    ));
    assert!(!nome_casa_padroes(
        "a/diario.txt",
        &["diario-*.txt".to_owned()]
    ));

    // Forma antiga (sem padrões), lixo ou permissão trocada: nada.
    for (p, e) in [
        (PermissaoPlugin::ArquivosLer, r#"{"pastas":["docs"]}"#),
        (PermissaoPlugin::ArquivosLer, "lixo"),
        (PermissaoPlugin::ConversasLer, "{}"),
        (PermissaoPlugin::ConversasLer, r#"{"conversas":[]}"#),
        (PermissaoPlugin::ConversasLer, r#"{"todas_da_area":"sim"}"#),
    ] {
        assert_eq!(escopo_concedido(p, e), EscopoConcedido::Nenhum, "{e}");
    }
    let esc = escopo_concedido(PermissaoPlugin::ConversaAbrir, r#"{"conversas":["s1"]}"#);
    assert!(esc.alcanca_conversa("s1") && !esc.alcanca_conversa("s2"));
    let todas = escopo_concedido(PermissaoPlugin::ConversaAbrir, r#"{"todas_da_area":true}"#);
    assert!(todas.alcanca_conversa("qualquer"));
    assert!(!todas.alcanca_arquivo("docs/a.md"));

    // Cabe: subconjunto de pastas, padrões e conversas; escolhidas cabem em todas; o contrário não.
    let menor = escopo_concedido(
        PermissaoPlugin::ArquivosLer,
        r#"{"pastas":["docs"],"padroes":["*.md"]}"#,
    );
    assert!(escopo_cabe(&menor, &a));
    assert!(!escopo_cabe(&a, &menor));
    assert!(escopo_cabe(&esc, &todas));
    assert!(!escopo_cabe(&todas, &esc));
    assert!(!escopo_cabe(&esc, &EscopoConcedido::Nenhum));
}

#[test]
fn dentro_das_pastas_nao_confunde_prefixo() {
    let p = vec!["docs".to_owned()];
    assert!(dentro_das_pastas("docs/a.md", &p));
    assert!(dentro_das_pastas("docs/x/y.md", &p));
    assert!(!dentro_das_pastas("docs", &p));
    assert!(!dentro_das_pastas("docs2/a.md", &p));
    assert!(!dentro_das_pastas("outra/docs/a.md", &p));
}

#[test]
fn csp_sem_rede_e_sem_frame_ancestors() {
    let c = csp_plugin("https://plugins.apps.exemplo.com");
    assert!(c.starts_with("default-src 'self' https://plugins.apps.exemplo.com;"));
    assert!(c.contains("script-src 'self' https://plugins.apps.exemplo.com;"));
    assert!(c.contains("connect-src 'none'"));
    assert!(c.contains("form-action 'none'"));
    assert!(c.contains("worker-src 'none'"));
    // Origem opaca imposta pelo servidor, como última diretiva (N1: a casca opaca não
    // casaria com fonte nenhuma; quem limita é a casca): nada de allow-same-origin.
    assert!(c.ends_with("; sandbox allow-scripts"));
    assert_eq!(c.matches("sandbox").count(), 1);
    assert!(!c.contains("allow-same-origin"));
    assert!(!c.contains("frame-ancestors"));
    assert_eq!(
        tipo_arquivo_plugin("a/b.JS"),
        Some("text/javascript; charset=utf-8")
    );
    assert_eq!(tipo_arquivo_plugin("a.sh"), None);
    assert_eq!(tipo_arquivo_plugin(".js"), None);
}

#[test]
fn rascunho_tem_teto_e_aponta_invisivel() {
    assert!(conferir_rascunho_plugin("").is_err());
    assert!(conferir_rascunho_plugin(&"a".repeat(MAX_BYTES_RASCUNHO_PLUGIN + 1)).is_err());
    assert!(conferir_rascunho_plugin("a\0b").is_err());
    assert_eq!(
        conferir_rascunho_plugin("ok").map(|v| v.len()).ok(),
        Some(0)
    );
    assert!(
        conferir_rascunho_plugin("a\u{202E}b")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    );
}

#[test]
fn rotulo_plugins_e_slug_reservado_de_app() {
    // `plugins.<dominio_apps>` é a origem das vistas: nenhum app pode tomar esse host.
    assert!(nucleo_subir::c4::SLUGS_RESERVADOS.contains(&"plugins"));
}

///  M2: nome e rótulos que imitam item do portal são recusados (sem acento, sem caixa, sem
/// pontuação); B5: espaço que aparece vazio também.
#[test]
fn rotulos_reservados_e_invisiveis_sao_recusados() {
    use nucleo_subir::c4::plugins::{ROTULOS_RESERVADOS_PLUGIN, forma_comparacao_rotulo};
    assert_eq!(forma_comparacao_rotulo("Configurações!"), "configuracoes");
    assert_eq!(forma_comparacao_rotulo("S A I R"), "sair");
    assert!(ROTULOS_RESERVADOS_PLUGIN.contains(&"sistema"));
    for (campo, valor) in [
        ("nome", "Sistema"),
        ("nome", "NÚCLEO"),
        ("menu", "Sair"),
        ("menu", "configurações"),
        ("atalho", "Entrar"),
        ("nome", "\u{3164}"),
        ("menu", "a\u{2800}b"),
        ("menu", "x\u{E0041}"),
        ("nome", "a\u{00A0}b"),
    ] {
        let mut m = manifesto_ok();
        match campo {
            "nome" => m["nome"] = json!(valor),
            "menu" => m["contribui"]["menu"] = json!([{ "rotulo": valor }]),
            _ => {
                m["contribui"]["atalhos"] =
                    json!([{ "rotulo": valor, "url": "https://exemplo.com/" }])
            }
        }
        assert!(
            parsear_manifesto_plugin(&bytes(&m)).is_err(),
            "{campo} {valor:?} deveria ser recusado"
        );
    }
}

///  M1 e nit da CSP: WebRTC bloqueado, frames e mídia explícitos.
#[test]
fn csp_da_vista_fecha_webrtc_e_frames() {
    let c = nucleo_subir::c4::plugins::csp_plugin("https://plugins.ex");
    for d in [
        "connect-src 'none'",
        "frame-src 'none'",
        "child-src 'none'",
        "webrtc 'block'",
        "sandbox allow-scripts",
        "media-src 'self' https://plugins.ex",
    ] {
        assert!(c.contains(d), "{d} em {c}");
    }
    assert!(!c.contains("frame-ancestors"), "{c}");
    assert!(!c.contains("allow-same-origin"));
}

///  (telas): o tema pinta a casca, por bloco de estilo do molde fixo liberado por hash.
#[test]
fn tema_vai_para_a_casca_com_contraste_e_sem_injecao() -> Res {
    use nucleo_subir::c4::plugins::{
        contraste_cores, csp_casca_plugin, estilo_casca_plugin, html_casca_plugin,
    };
    use std::collections::BTreeMap;

    assert!(estilo_casca_plugin(None).is_none());
    assert!(estilo_casca_plugin(Some(&BTreeMap::new())).is_none());

    let mut t = BTreeMap::new();
    t.insert("acento".to_owned(), "#3355FF".to_owned());
    t.insert("fundo".to_owned(), "#ffffff".to_owned());
    t.insert("texto".to_owned(), "#111".to_owned());
    t.insert("texto_suave".to_owned(), "#666".to_owned());
    let e = estilo_casca_plugin(Some(&t)).ok_or("tema com cores válidas")?;
    assert!(e.starts_with(":root{"), "{e}");
    assert!(e.contains("--plugin-acento:#3355ff;"), "{e}");
    assert!(e.contains("--plugin-texto-suave:#666;"), "{e}");
    assert!(e.contains("--plugin-fundo:#ffffff;"), "{e}");
    assert!(e.ends_with("html,body{background:#ffffff}"), "{e}");

    // Par texto/fundo sem contraste: os dois saem; o resto fica.
    let c = contraste_cores("#777", "#888").ok_or("contraste")?;
    assert!(c < 4.5, "{c}");
    let max = contraste_cores("#000", "#fff").ok_or("contraste")?;
    assert!((max - 21.0).abs() < 0.01, "{max}");
    t.insert("texto".to_owned(), "#777".to_owned());
    t.insert("fundo".to_owned(), "#888".to_owned());
    let e = estilo_casca_plugin(Some(&t)).ok_or("sobra o acento")?;
    assert!(
        !e.contains("--plugin-texto:") && !e.contains("--plugin-fundo:"),
        "{e}"
    );
    assert!(!e.contains("background"), "{e}");
    assert!(e.contains("--plugin-acento:#3355ff;"), "{e}");

    // Cor fora do formato (o manifesto já recusa; aqui é a segunda trava) não entra.
    let mut ruim = BTreeMap::new();
    ruim.insert("acento".to_owned(), "red;}</style><script>".to_owned());
    assert!(estilo_casca_plugin(Some(&ruim)).is_none());

    // HTML: o bloco entra no <head>; texto fora do molde recusa a casca inteira.
    let url = "/p/0123456789abcdef0123456789abcdef/aa/index.html?b=ff";
    let h = html_casca_plugin(url, Some(&e)).ok_or("casca com tema")?;
    assert!(h.contains(&format!("<style>{e}</style></head>")), "{h}");
    let h = html_casca_plugin(url, None).ok_or("casca sem tema")?;
    assert!(h.contains("</title></head>"), "{h}");
    assert!(html_casca_plugin(url, Some("a{}</style><script>x</script>")).is_none());
    assert!(html_casca_plugin(url, Some("a{background:url(x)}")).is_none());

    // CSP: com tema, só aquele bloco por hash; sem tema, nenhum estilo.
    let com = csp_casca_plugin(
        "https://p",
        "https://x/p/u/r/",
        "sha256-S",
        Some("sha256-E"),
    );
    assert!(com.contains("style-src 'sha256-E';"), "{com}");
    assert!(!com.contains("unsafe-inline"));
    let sem = csp_casca_plugin("https://p", "https://x/p/u/r/", "sha256-S", None);
    assert!(sem.contains("style-src 'none';"), "{sem}");
    Ok(())
}

// ── F4: nível 3 (processo) ───────────────────────────────────────────────────────────────────

fn manifesto_n3() -> Value {
    let mut v = manifesto_ok();
    v["processo"] = json!({ "runtime": "node", "entrada": "srv/servidor.mjs" });
    v
}

#[test]
fn processo_normaliza_padroes_e_recusa_fora_do_contrato() -> Res {
    let m = parsear_manifesto_plugin(&bytes(&manifesto_n3())).map_err(|e| e.mensagem)?;
    assert_eq!(m.nivel(), 3);
    let p = m.processo.as_ref().ok_or("sem processo")?;
    assert_eq!(p.runtime, RuntimeProcesso::Node);
    assert!(p.runtime.precisa_jit());
    assert_eq!(p.entrada, "srv/servidor.mjs");
    assert_eq!(p.recursos.memoria_mb, MEMORIA_PADRAO_N3_MB);
    assert_eq!(p.recursos.cpu_pct, CPU_PADRAO_N3_PCT);
    // Níveis 1 e 2 não ganham `processo` no JSON gravado.
    let m2 = parsear_manifesto_plugin(&bytes(&manifesto_ok())).map_err(|e| e.mensagem)?;
    assert_eq!(m2.nivel(), 2);
    let j = serde_json::to_value(&m2).map_err(|e| e.to_string())?;
    assert!(j.get("processo").is_none(), "{j}");
    // No teto aceita.
    let mut no_teto = manifesto_n3();
    no_teto["processo"]["recursos"] = json!({
        "memoria_mb": MEMORIA_TETO_N3_MB, "cpu_pct": 100, "tarefas": TAREFAS_TETO_N3,
        "dados_mb": DADOS_TETO_N3_MB
    });
    assert!(!recusa(&no_teto));

    let casos: Vec<(&str, Ajuste)> = vec![
        (
            "runtime fora da lista",
            Box::new(|v| v["processo"]["runtime"] = json!("python")),
        ),
        (
            "entrada com argumento",
            Box::new(|v| v["processo"]["entrada"] = json!("srv/servidor.mjs --inspect")),
        ),
        (
            "entrada que sobe pasta",
            Box::new(|v| v["processo"]["entrada"] = json!("../fora.mjs")),
        ),
        (
            "entrada absoluta",
            Box::new(|v| v["processo"]["entrada"] = json!("/usr/bin/node")),
        ),
        (
            "entrada que não é js",
            Box::new(|v| v["processo"]["entrada"] = json!("srv/servidor.sh")),
        ),
        (
            "comando livre",
            Box::new(|v| v["processo"]["comando"] = json!(["sh", "-c", "id"])),
        ),
        (
            "rede pedida",
            Box::new(|v| v["processo"]["rede"] = json!(["api.exemplo.com"])),
        ),
        (
            "memória acima do teto",
            Box::new(|v| {
                v["processo"]["recursos"] = json!({ "memoria_mb": MEMORIA_TETO_N3_MB + 1 })
            }),
        ),
        (
            "cpu zero",
            Box::new(|v| v["processo"]["recursos"] = json!({ "cpu_pct": 0 })),
        ),
        (
            "tarefas acima do teto",
            Box::new(|v| v["processo"]["recursos"] = json!({ "tarefas": TAREFAS_TETO_N3 + 1 })),
        ),
        (
            "dados acima do teto",
            Box::new(|v| v["processo"]["recursos"] = json!({ "dados_mb": DADOS_TETO_N3_MB + 1 })),
        ),
        (
            "recurso desconhecido",
            Box::new(|v| v["processo"]["recursos"] = json!({ "disco_mb": 10 })),
        ),
        (
            "processo sem vista",
            Box::new(|v| {
                if let Some(o) = v.as_object_mut() {
                    o.remove("vista");
                    o.remove("permissoes");
                    o.remove("pastas_leitura");
                    o.insert("contribui".to_owned(), json!({}));
                }
            }),
        ),
    ];
    for (rotulo, mexer) in casos {
        let mut v = manifesto_n3();
        mexer(&mut v);
        assert!(recusa(&v), "{rotulo}");
    }
    Ok(())
}

#[test]
fn pacote_n3_exige_entrada_e_avisa_do_processo() -> Res {
    let man = bytes(&manifesto_n3());
    let ok = vec![
        arq(NOME_MANIFESTO_PLUGIN, &man),
        arq(
            "index.html",
            b"<html><script src=\"app.js\"></script></html>",
        ),
        arq("app.js", b"1"),
        arq("srv/servidor.mjs", b"export {}"),
    ];
    let i = inspecionar_pacote_plugin(&ok).map_err(|e| e.mensagem)?;
    assert_eq!(i.manifesto.nivel(), 3);
    assert!(
        i.alertas.iter().any(|a| a.contains("nível 3")),
        "{:?}",
        i.alertas
    );
    let sem_entrada: Vec<ArquivoPacotePlugin> = ok
        .iter()
        .filter(|a| a.caminho_rel != "srv/servidor.mjs")
        .cloned()
        .collect();
    let e = inspecionar_pacote_plugin(&sem_entrada)
        .err()
        .ok_or("aceitou sem entrada")?;
    assert!(e.mensagem.contains("processo.entrada"), "{}", e.mensagem);
    Ok(())
}

#[test]
fn unidade_do_plugin_e_reservada_para_apps_e_publicados() {
    let uid = "0123456789abcdef0123456789abcdef";
    let u = unidade_plugin_n3(uid).unwrap_or_default();
    assert_eq!(u, "pl0123456789abcdef0123456789abcd");
    assert_eq!(u.len(), 32);
    assert!(eh_unidade_plugin_n3(&u));
    for ruim in [
        "0123",
        "0123456789ABCDEF0123456789abcdef",
        "z123456789abcdef0123456789abcdef",
    ] {
        assert!(unidade_plugin_n3(ruim).is_none(), "{ruim}");
    }
    assert!(!eh_unidade_plugin_n3("planilha"));
    assert!(!eh_unidade_plugin_n3("plz123456789abcdef0123456789abcd"));
    // Nenhum publicado (nem app: mesma validação de slug) toma o nome de uma unidade de plugin.
    assert!(nucleo_subir::c4::publicados::validar_slug_publicado(&u, &[], &[]).is_err());
    assert!(nucleo_subir::c4::publicados::validar_slug_publicado("planilha", &[], &[]).is_ok());
}
