#![forbid(unsafe_code)]

//! Pastas `"privado"` do manifesto na publicação e na republicação (`C4-09.3`).
//!
//! O que estes testes fixam:
//! - o manifesto segue retrocompatível e recusa `privado` inválido;
//! - a publicação cria a pasta privada (e a subpasta da pessoa que falta) só do app e divide com a
//!   área só o que está fora de `privado`;
//! - a republicação **não entra** na pasta privada: modo, atalho, soquete e ACL por pessoa que o
//!   app guardou lá dentro ficam como estavam, sem um `chmod` sequer (o `ctime` não anda);
//! - atalho nunca é seguido, dentro ou fora de `privado`, e só é recusa o que é estrutural (raiz,
//!   pasta privada declarada ou segmento até ela que exista e não seja pasta);
//! - em app sem dados divididos com a área, a raiz guarda a travessia que a ACL por pessoa usa.

use std::collections::BTreeMap;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use nucleo_subir::c4::manifesto_e_acesso::{
    ManifestoApp, eh_pasta_privada_app_valida, parsear_e_validar_manifesto_app,
};
use nucleo_subir::c4::mcp_e_range::{
    EscopoPastaDadosApp, MODO_ARQ_COMPARTILHADO_AREA_OCTAL, MODO_ARQ_PRIVADO_PESSOA_OCTAL,
    MODO_DIR_COMPARTILHADO_AREA_OCTAL, MODO_DIR_PRIVADO_PESSOA_OCTAL,
    aplicar_isolamento_dados_app_publicacao, resolver_politica_pasta_dados_app,
};
use serde_json::json;

type Res = Result<(), Box<dyn std::error::Error>>;

fn json_manifesto_base(extra_privado: Option<serde_json::Value>) -> Vec<u8> {
    json_manifesto(extra_privado, true)
}

fn json_manifesto(extra_privado: Option<serde_json::Value>, dados_divididos: bool) -> Vec<u8> {
    let mut obj = json!({
        "versao_manifesto": 1,
        "nome": "app-financas",
        "titulo": "App Finanças",
        "acesso_padrao": "area",
        "papeis": ["administrador", "operador", "leitura"],
        "transporte": { "tipo": "tcp_loopback", "porta": 4123 },
        "comandos": { "iniciar": ["./app"] },
        "saude": { "caminho": "/saude" },
        "dados_compartilhados_area": dados_divididos
    });
    if let Some(priv_val) = extra_privado
        && let Some(m) = obj.as_object_mut()
    {
        m.insert("privado".to_owned(), priv_val);
    }
    obj.to_string().into_bytes()
}

/// Modo da entrada, sem seguir atalho.
fn modo_unix(p: &Path) -> Result<u32, std::io::Error> {
    Ok(std::fs::symlink_metadata(p)?.permissions().mode() & 0o777)
}

fn definir_modo(p: &Path, modo: u32) -> Result<(), std::io::Error> {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(modo))
}

/// Retrato de uma subárvore sem seguir atalho: tipo, modo, tamanho e `ctime` de cada entrada.
/// `chmod` anda o `ctime` mesmo quando o modo fica igual, então retrato igual prova que a
/// publicação nem tocou ali.
fn retrato(base: &Path) -> Result<BTreeMap<String, String>, std::io::Error> {
    let mut saida = BTreeMap::new();
    let mut fila = vec![base.to_path_buf()];
    while let Some(atual) = fila.pop() {
        let meta = std::fs::symlink_metadata(&atual)?;
        let tipo = meta.file_type();
        let especie = if tipo.is_symlink() {
            format!("atalho->{}", std::fs::read_link(&atual)?.display())
        } else if tipo.is_dir() {
            "pasta".to_owned()
        } else if tipo.is_file() {
            format!("arquivo({} bytes)", meta.len())
        } else if tipo.is_socket() {
            "soquete".to_owned()
        } else {
            "outro".to_owned()
        };
        saida.insert(
            atual.display().to_string(),
            format!(
                "{especie} modo={:o} ctime={}.{:09}",
                meta.mode() & 0o7777,
                meta.ctime(),
                meta.ctime_nsec()
            ),
        );
        if tipo.is_dir() {
            for ent in std::fs::read_dir(&atual)? {
                fila.push(ent?.path());
            }
        }
    }
    Ok(saida)
}

/// Dá tempo pro relógio do sistema de arquivos andar: um `chmod` depois disto muda o `ctime`.
fn esperar_o_relogio_do_disco() {
    std::thread::sleep(Duration::from_millis(40));
}

fn setfacl(args: &[&str], alvo: &Path) -> Res {
    let saida = Command::new("setfacl").args(args).arg(alvo).output()?;
    if saida.status.success() {
        Ok(())
    } else {
        Err(format!(
            "setfacl {args:?} em {} falhou: {}",
            alvo.display(),
            String::from_utf8_lossy(&saida.stderr)
        )
        .into())
    }
}

/// ACL de acesso e padrão da entrada, sem cabeçalho e com ids numéricos. Entrada limitada pela
/// máscara sai com `#effective:`.
fn acl(alvo: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let saida = Command::new("getfacl")
        .args(["-c", "-p", "-n"])
        .arg(alvo)
        .output()?;
    if saida.status.success() {
        Ok(String::from_utf8(saida.stdout)?)
    } else {
        Err(format!(
            "getfacl em {} falhou: {}",
            alvo.display(),
            String::from_utf8_lossy(&saida.stderr)
        )
        .into())
    }
}

/// Há `setfacl`/`getfacl` e o sistema de arquivos do teste guarda ACL?
fn tem_acl(sonda: &Path, uid: u32) -> bool {
    let entrada = format!("u:{uid}:--x");
    setfacl(&["-m", &entrada], sonda).is_ok()
        && acl(sonda).is_ok_and(|texto| texto.contains(&format!("user:{uid}:--x")))
}

#[test]
fn manifesto_retrocompativel_e_mantem_deny_unknown_fields() -> Res {
    // 1) Manifesto legado sem campo `privado` continua válido (default = []).
    let legado: ManifestoApp = parsear_e_validar_manifesto_app(&json_manifesto_base(None))?;
    assert!(legado.privado.is_empty());
    assert!(legado.dados_compartilhados_area_efetivo());

    // 2) Manifesto com campo `privado` válido é aceito.
    let com_privado = parsear_e_validar_manifesto_app(&json_manifesto_base(Some(json!([
        "cofre",
        "dados/sessoes-pessoais"
    ]))))?;
    assert_eq!(com_privado.privado, vec!["cofre", "dados/sessoes-pessoais"]);
    assert!(com_privado.caminho_e_privado("cofre"));
    assert!(com_privado.caminho_e_privado("cofre/leo/tokens.db"));
    assert!(com_privado.caminho_e_privado("dados/sessoes-pessoais/ana"));
    assert!(!com_privado.caminho_e_privado("cofre2"));
    assert!(!com_privado.caminho_e_privado("dados/publico"));

    // 3) `deny_unknown_fields` segue ativo.
    let com_campo_desconhecido = json!({
        "versao_manifesto": 1,
        "nome": "app-financas",
        "titulo": "App Finanças",
        "papeis": ["administrador", "leitura"],
        "transporte": { "tipo": "tcp_loopback", "porta": 4123 },
        "comandos": { "iniciar": ["./app"] },
        "saude": { "caminho": "/saude" },
        "privado": ["cofre"],
        "campo_intruso": true
    })
    .to_string();
    assert!(parsear_e_validar_manifesto_app(com_campo_desconhecido.as_bytes()).is_err());
    Ok(())
}

#[test]
fn manifesto_rejeita_caminhos_invalidos_em_privado() {
    let invalidos = [
        "",
        "/",
        "/etc/passwd",
        "/cofre",
        "cofre/",
        "../fora",
        "cofre/../segredo",
        "./cofre",
        ".",
        "..",
        "cofre//sub",
        "cofre\\sub",
        ".git",
        "dados/.git/config",
        "pasta com espaco",
        "cofre/*",
        "cofre;rm",
        "cofre\0nulo",
        "cofre\ninje",
    ];
    for c in invalidos {
        assert!(
            !eh_pasta_privada_app_valida(c),
            "caminho inválido deveria falhar em eh_pasta_privada_app_valida: {c:?}"
        );
        let bytes = json_manifesto_base(Some(json!([c])));
        assert!(
            parsear_e_validar_manifesto_app(&bytes).is_err(),
            "manifesto deveria recusar privado inválido: {c:?}"
        );
    }

    // Duplicata em `privado` é recusada.
    let dup = json_manifesto_base(Some(json!(["cofre", "cofre"])));
    assert!(parsear_e_validar_manifesto_app(&dup).is_err());

    // Mais de 20 pastas é recusado.
    let muitas: Vec<String> = (0..21).map(|i| format!("priv_{i}")).collect();
    let excesso = json_manifesto_base(Some(json!(muitas)));
    assert!(parsear_e_validar_manifesto_app(&excesso).is_err());
}

#[test]
fn publicacao_cria_privadas_so_do_app_e_divide_o_resto() -> Res {
    let tmp = tempfile::Builder::new().prefix("p1p-").tempdir()?;
    let raiz_dados = tmp.path().join("d");

    let manifesto = parsear_e_validar_manifesto_app(&json_manifesto_base(Some(json!([
        "cofre",
        "relatorios/pessoal"
    ]))))?;

    // Política por pasta: fora de `privado` abre para área; dentro de `privado` fica de fora.
    let pol_comp = resolver_politica_pasta_dados_app(&manifesto, "relatorios/time")?;
    assert_eq!(pol_comp.escopo, EscopoPastaDadosApp::CompartilhadaArea);
    assert_eq!(pol_comp.modo_dir_octal, MODO_DIR_COMPARTILHADO_AREA_OCTAL);
    assert_eq!(
        pol_comp.modo_arquivo_octal,
        MODO_ARQ_COMPARTILHADO_AREA_OCTAL
    );
    assert!(pol_comp.abrir_para_grupo_area);

    let pol_priv = resolver_politica_pasta_dados_app(&manifesto, "relatorios/pessoal/leo")?;
    assert_eq!(pol_priv.escopo, EscopoPastaDadosApp::PrivadaPorPessoa);
    assert_eq!(pol_priv.modo_dir_octal, MODO_DIR_PRIVADO_PESSOA_OCTAL);
    assert_eq!(pol_priv.modo_arquivo_octal, MODO_ARQ_PRIVADO_PESSOA_OCTAL);
    assert!(!pol_priv.abrir_para_grupo_area);

    // O app já tinha dados fora de `privado`, um deles fechado só pra ele.
    std::fs::create_dir_all(raiz_dados.join("relatorios/time"))?;
    std::fs::write(raiz_dados.join("relatorios/time/resumo.csv"), "a,b\n")?;
    let banco = raiz_dados.join("app.db");
    std::fs::write(&banco, "")?;
    definir_modo(&banco, 0o600)?;

    let rel1 =
        aplicar_isolamento_dados_app_publicacao(&raiz_dados, &manifesto, &["leo", "ana"], false)?;
    assert!(rel1.dados_compartilhados_area);
    assert!(!rel1.republicacao);
    assert_eq!(
        rel1.pastas_compartilhadas,
        ["relatorios", "relatorios/time"]
    );
    assert_eq!(
        rel1.pastas_privadas_isoladas,
        ["cofre", "relatorios/pessoal"]
    );
    assert_eq!(
        rel1.pastas_por_pessoa,
        [
            "cofre/ana",
            "cofre/leo",
            "relatorios/pessoal/ana",
            "relatorios/pessoal/leo"
        ]
    );
    assert!(rel1.pastas_privadas_com_bits_de_grupo.is_empty());

    // Fora de `privado`: dividido com a área.
    for p in ["", "relatorios", "relatorios/time"] {
        assert_eq!(
            modo_unix(&raiz_dados.join(p))?,
            MODO_DIR_COMPARTILHADO_AREA_OCTAL,
            "pasta dividida: {p:?}"
        );
    }
    for p in ["relatorios/time/resumo.csv", "app.db"] {
        assert_eq!(
            modo_unix(&raiz_dados.join(p))?,
            MODO_ARQ_COMPARTILHADO_AREA_OCTAL,
            "arquivo dividido: {p:?}"
        );
    }

    // Pastas de `privado` e a subpasta de cada pessoa nascem só do app, sem bit de grupo ou outros.
    for p in [
        "cofre",
        "cofre/leo",
        "cofre/ana",
        "relatorios/pessoal",
        "relatorios/pessoal/leo",
        "relatorios/pessoal/ana",
    ] {
        assert_eq!(
            modo_unix(&raiz_dados.join(p))?,
            MODO_DIR_PRIVADO_PESSOA_OCTAL,
            "esperado 0700 em {p}"
        );
    }
    Ok(())
}

#[test]
fn republicacao_nao_entra_na_privada_nem_para_em_atalho_ou_soquete() -> Res {
    let tmp = tempfile::Builder::new().prefix("p1p-").tempdir()?;
    let raiz_dados = tmp.path().join("d");
    let manifesto = parsear_e_validar_manifesto_app(&json_manifesto_base(Some(json!([
        "cofre",
        "relatorios/pessoal"
    ]))))?;
    std::fs::create_dir_all(raiz_dados.join("relatorios/time"))?;
    aplicar_isolamento_dados_app_publicacao(&raiz_dados, &manifesto, &["leo", "ana"], false)?;

    // Fora da pasta de dados: o que um atalho pode alcançar.
    let fora_arq = tmp.path().join("fora.txt");
    std::fs::write(&fora_arq, "externo")?;
    definir_modo(&fora_arq, 0o644)?;
    let fora_dir = tmp.path().join("fora-dir");
    std::fs::create_dir(&fora_dir)?;
    definir_modo(&fora_dir, 0o755)?;
    std::fs::write(fora_dir.join("dentro.txt"), "externo")?;
    definir_modo(&fora_dir.join("dentro.txt"), 0o644)?;

    // O app trabalhou: dentro das privadas ele deu a cada coisa a permissão que quis (as mesmas
    // que a versão anterior reescrevia pra 0700/0600 a cada publicação) e deixou atalho e soquete.
    let cofre = raiz_dados.join("cofre");
    let pessoal = raiz_dados.join("relatorios/pessoal");
    std::fs::write(cofre.join("leo/segredo.json"), "{\"tok\":\"abc\"}")?;
    definir_modo(&cofre.join("leo/segredo.json"), 0o644)?;
    definir_modo(&cofre.join("ana"), 0o750)?;
    std::fs::write(cofre.join("ana/agenda.db"), "sqlite")?;
    definir_modo(&cofre.join("ana/agenda.db"), 0o640)?;
    std::fs::create_dir(pessoal.join("carlos"))?;
    definir_modo(&pessoal.join("carlos"), 0o755)?;
    std::fs::write(pessoal.join("carlos/rascunho.md"), "privado")?;
    definir_modo(&pessoal.join("carlos/rascunho.md"), 0o660)?;
    symlink(&fora_arq, cofre.join("leo/escape"))?;
    symlink(&fora_dir, cofre.join("atalho-pasta"))?;
    drop(UnixListener::bind(cofre.join("leo/s.sock"))?);
    // A própria pasta privada com a classe do grupo que a ACL de travessia deixa (`--x`).
    definir_modo(&cofre, 0o710)?;

    // Fora de `privado` o app também criou coisa fechada, um atalho e um soquete.
    let time = raiz_dados.join("relatorios/time");
    std::fs::write(time.join("novo.csv"), "x")?;
    definir_modo(&time.join("novo.csv"), 0o600)?;
    std::fs::create_dir(time.join("sub"))?;
    definir_modo(&time.join("sub"), 0o700)?;
    symlink(&fora_arq, time.join("atalho"))?;
    symlink(&fora_dir, time.join("atalho-pasta"))?;
    drop(UnixListener::bind(time.join("s.sock"))?);
    let modo_soquete_dividido = modo_unix(&time.join("s.sock"))?;

    let antes_cofre = retrato(&cofre)?;
    let antes_pessoal = retrato(&pessoal)?;
    let antes_fora_arq = retrato(&fora_arq)?;
    let antes_fora_dir = retrato(&fora_dir)?;
    assert!(antes_cofre.len() >= 8, "retrato do cofre: {antes_cofre:?}");
    esperar_o_relogio_do_disco();

    // 1) Republicação: não entra nas privadas e não para em atalho nem soquete.
    let rel2 = aplicar_isolamento_dados_app_publicacao(&raiz_dados, &manifesto, &[], true)?;
    assert!(rel2.republicacao);
    assert_eq!(
        rel2.pastas_privadas_isoladas,
        ["cofre", "relatorios/pessoal"]
    );
    assert_eq!(rel2.pastas_privadas_com_bits_de_grupo, ["cofre"]);
    assert!(rel2.pastas_por_pessoa.is_empty());
    assert_eq!(
        rel2.pastas_compartilhadas,
        ["relatorios", "relatorios/time", "relatorios/time/sub"]
    );

    // Nada dentro das privadas (nem a própria pasta) recebeu `chmod`: modo e `ctime` iguais.
    assert_eq!(retrato(&cofre)?, antes_cofre);
    assert_eq!(retrato(&pessoal)?, antes_pessoal);
    // Os alvos dos atalhos, fora da pasta de dados, também não.
    assert_eq!(retrato(&fora_arq)?, antes_fora_arq);
    assert_eq!(retrato(&fora_dir)?, antes_fora_dir);

    // Fora de `privado` a área volta a alcançar o que o app fechou; atalho e soquete ficam.
    assert_eq!(
        modo_unix(&time.join("novo.csv"))?,
        MODO_ARQ_COMPARTILHADO_AREA_OCTAL
    );
    assert_eq!(
        modo_unix(&time.join("sub"))?,
        MODO_DIR_COMPARTILHADO_AREA_OCTAL
    );
    assert!(
        std::fs::symlink_metadata(time.join("atalho"))?
            .file_type()
            .is_symlink()
    );
    assert_eq!(modo_unix(&time.join("s.sock"))?, modo_soquete_dividido);

    // 2) Pedir a pasta de uma pessoa cria só a que falta; a que existe fica como está.
    let antes_leo = retrato(&cofre.join("leo"))?;
    let antes_carlos = retrato(&pessoal.join("carlos"))?;
    esperar_o_relogio_do_disco();
    let rel3 =
        aplicar_isolamento_dados_app_publicacao(&raiz_dados, &manifesto, &["leo", "novo"], true)?;
    assert_eq!(
        rel3.pastas_por_pessoa,
        [
            "cofre/leo",
            "cofre/novo",
            "relatorios/pessoal/leo",
            "relatorios/pessoal/novo"
        ]
    );
    assert_eq!(retrato(&cofre.join("leo"))?, antes_leo);
    assert_eq!(retrato(&pessoal.join("carlos"))?, antes_carlos);
    for p in ["cofre/novo", "relatorios/pessoal/novo"] {
        assert_eq!(
            modo_unix(&raiz_dados.join(p))?,
            MODO_DIR_PRIVADO_PESSOA_OCTAL
        );
    }
    assert_eq!(modo_unix(&cofre)?, 0o710);
    assert_eq!(modo_unix(&cofre.join("ana"))?, 0o750);

    // 3) Nome de pessoa ocupado por atalho ou arquivo dentro da privada: a publicação não segue,
    //    não cria nada do outro lado, não para e não conta como pasta da pessoa.
    symlink(&fora_dir, cofre.join("ze"))?;
    std::fs::write(cofre.join("arq"), "não é pasta")?;
    let rel4 = aplicar_isolamento_dados_app_publicacao(
        &raiz_dados,
        &manifesto,
        &["ze", "arq", "leo"],
        true,
    )?;
    assert_eq!(
        rel4.pastas_por_pessoa,
        [
            "cofre/leo",
            "relatorios/pessoal/arq",
            "relatorios/pessoal/leo",
            "relatorios/pessoal/ze"
        ]
    );
    assert!(
        std::fs::symlink_metadata(cofre.join("ze"))?
            .file_type()
            .is_symlink()
    );
    assert!(std::fs::symlink_metadata(cofre.join("arq"))?.is_file());
    assert_eq!(retrato(&fora_dir)?, antes_fora_dir);
    Ok(())
}

#[test]
fn pasta_privada_que_ja_existia_perde_so_os_bits_de_outros() -> Res {
    let tmp = tempfile::Builder::new().prefix("p1p-").tempdir()?;
    let raiz_dados = tmp.path().join("d");
    let manifesto = parsear_e_validar_manifesto_app(&json_manifesto_base(Some(json!([
        "aberta", "porta", "fechada"
    ]))))?;

    // Três pastas que já existiam quando o manifesto passou a declarar `privado`.
    for (nome, modo) in [("aberta", 0o755), ("porta", 0o715), ("fechada", 0o700)] {
        let pasta = raiz_dados.join(nome);
        std::fs::create_dir_all(&pasta)?;
        std::fs::write(pasta.join("x.txt"), "x")?;
        definir_modo(&pasta.join("x.txt"), 0o644)?;
        definir_modo(&pasta, modo)?;
    }
    let antes_fechada = retrato(&raiz_dados.join("fechada"))?;
    esperar_o_relogio_do_disco();

    let rel = aplicar_isolamento_dados_app_publicacao(&raiz_dados, &manifesto, &[], false)?;

    // "Outros" sai sempre; a classe do grupo fica (pode ser a máscara da ACL por pessoa) e é
    // devolvida pra quem publica conferir com ferramenta de ACL.
    assert_eq!(modo_unix(&raiz_dados.join("aberta"))?, 0o750);
    assert_eq!(modo_unix(&raiz_dados.join("porta"))?, 0o710);
    assert_eq!(modo_unix(&raiz_dados.join("fechada"))?, 0o700);
    assert_eq!(rel.pastas_privadas_com_bits_de_grupo, ["aberta", "porta"]);
    assert_eq!(rel.pastas_privadas_isoladas, ["aberta", "fechada", "porta"]);
    assert!(rel.pastas_compartilhadas.is_empty());
    // O que está dentro não muda em nenhuma delas.
    for nome in ["aberta", "porta", "fechada"] {
        assert_eq!(modo_unix(&raiz_dados.join(nome).join("x.txt"))?, 0o644);
    }
    assert_eq!(retrato(&raiz_dados.join("fechada"))?, antes_fechada);
    Ok(())
}

#[test]
fn estrutura_que_nao_e_pasta_e_recusada_sem_seguir_atalho() -> Res {
    let tmp = tempfile::Builder::new().prefix("p1p-").tempdir()?;
    let manifesto = parsear_e_validar_manifesto_app(&json_manifesto_base(Some(json!([
        "cofre",
        "relatorios/pessoal"
    ]))))?;
    let alvo = tmp.path().join("alvo");
    std::fs::create_dir(&alvo)?;
    definir_modo(&alvo, 0o755)?;
    let antes_alvo = retrato(&alvo)?;
    esperar_o_relogio_do_disco();

    // 1) A pasta privada declarada é um atalho pra fora: recusa, e nada nasce do outro lado.
    let d1 = tmp.path().join("d1");
    std::fs::create_dir(&d1)?;
    symlink(&alvo, d1.join("cofre"))?;
    let Err(e1) = aplicar_isolamento_dados_app_publicacao(&d1, &manifesto, &["leo"], false) else {
        return Err("pasta privada que é atalho precisa ser recusada".into());
    };
    assert_eq!(e1.status, 400);
    assert!(
        e1.mensagem.contains("\"privado\": cofre"),
        "{}",
        e1.mensagem
    );
    assert!(e1.mensagem.contains("não é pasta"), "{}", e1.mensagem);
    assert!(!alvo.join("leo").exists());
    assert_eq!(retrato(&alvo)?, antes_alvo);

    // 2) A pasta privada declarada é um arquivo: recusa, e o arquivo fica como estava.
    let d2 = tmp.path().join("d2");
    std::fs::create_dir(&d2)?;
    std::fs::write(d2.join("cofre"), "arquivo")?;
    definir_modo(&d2.join("cofre"), 0o644)?;
    let Err(e2) = aplicar_isolamento_dados_app_publicacao(&d2, &manifesto, &[], false) else {
        return Err("pasta privada que é arquivo precisa ser recusada".into());
    };
    assert_eq!(e2.status, 400);
    assert!(e2.mensagem.contains("não é pasta"), "{}", e2.mensagem);
    assert_eq!(modo_unix(&d2.join("cofre"))?, 0o644);

    // 3) Um segmento até a pasta privada é atalho: recusa, sem criar nada pelo atalho.
    let d3 = tmp.path().join("d3");
    std::fs::create_dir(&d3)?;
    symlink(&alvo, d3.join("relatorios"))?;
    let Err(e3) = aplicar_isolamento_dados_app_publicacao(&d3, &manifesto, &["leo"], false) else {
        return Err("segmento que é atalho precisa ser recusado".into());
    };
    assert_eq!(e3.status, 400);
    assert!(e3.mensagem.contains("Symlink recusado"), "{}", e3.mensagem);
    assert!(!alvo.join("pessoal").exists());
    assert_eq!(retrato(&alvo)?, antes_alvo);

    // 4) A raiz de dados é atalho, ou não é pasta: recusa, e o alvo não muda de permissão.
    let d4 = tmp.path().join("d4");
    symlink(&alvo, &d4)?;
    let Err(e4) = aplicar_isolamento_dados_app_publicacao(&d4, &manifesto, &[], false) else {
        return Err("raiz de dados que é atalho precisa ser recusada".into());
    };
    assert_eq!(e4.status, 400);
    assert!(e4.mensagem.contains("Symlink recusado"), "{}", e4.mensagem);
    assert_eq!(retrato(&alvo)?, antes_alvo);
    let d5 = tmp.path().join("d5");
    std::fs::write(&d5, "arquivo")?;
    let Err(e5) = aplicar_isolamento_dados_app_publicacao(&d5, &manifesto, &[], false) else {
        return Err("raiz de dados que é arquivo precisa ser recusada".into());
    };
    assert_eq!(e5.status, 400);
    assert!(e5.mensagem.contains("não é pasta"), "{}", e5.mensagem);

    // 5) Identificador de pessoa que não é um nome simples: recusa antes de tocar no disco.
    let d6 = tmp.path().join("d6");
    for pessoa in ["../fora", "a/b", "", ".", "..", "leo\0x", "a b"] {
        let Err(e) = aplicar_isolamento_dados_app_publicacao(&d6, &manifesto, &[pessoa], false)
        else {
            return Err(format!("pessoa inválida aceita: {pessoa:?}").into());
        };
        assert_eq!(e.status, 400, "{pessoa:?}");
        assert!(
            !d6.exists(),
            "nada pode nascer com pessoa inválida: {pessoa:?}"
        );
    }
    Ok(())
}

#[test]
fn arvore_funda_demais_fora_de_privado_e_recusada() -> Res {
    let tmp = tempfile::Builder::new().prefix("p1p-").tempdir()?;
    let raiz_dados = tmp.path().join("d");
    let manifesto = parsear_e_validar_manifesto_app(&json_manifesto_base(Some(json!(["cofre"]))))?;

    // 256 níveis de subpasta: é o teto, e passa.
    let mut fundo = raiz_dados.clone();
    for _ in 0..256 {
        fundo.push("n");
    }
    std::fs::create_dir_all(&fundo)?;
    let rel = aplicar_isolamento_dados_app_publicacao(&raiz_dados, &manifesto, &[], false)?;
    assert_eq!(rel.pastas_compartilhadas.len(), 256);
    assert_eq!(modo_unix(&fundo)?, MODO_DIR_COMPARTILHADO_AREA_OCTAL);

    // Um nível a mais: recusa dizendo o motivo, sem estourar descritor nem pilha.
    std::fs::create_dir(fundo.join("n"))?;
    let Err(e) = aplicar_isolamento_dados_app_publicacao(&raiz_dados, &manifesto, &[], true) else {
        return Err("árvore com 257 níveis precisa ser recusada".into());
    };
    assert_eq!(e.status, 400);
    assert!(e.mensagem.contains("256 níveis"), "{}", e.mensagem);

    // Dentro de `privado` a profundidade é assunto do app: a publicação nem olha.
    std::fs::remove_dir(fundo.join("n"))?;
    let mut fundo_privado = raiz_dados.join("cofre");
    for _ in 0..300 {
        fundo_privado.push("n");
    }
    std::fs::create_dir_all(&fundo_privado)?;
    aplicar_isolamento_dados_app_publicacao(&raiz_dados, &manifesto, &[], true)?;
    Ok(())
}

#[test]
fn app_sem_dados_divididos_fecha_o_resto_e_guarda_a_travessia_ate_a_privada() -> Res {
    let tmp = tempfile::Builder::new().prefix("p1p-").tempdir()?;
    let raiz_dados = tmp.path().join("d");
    let manifesto = parsear_e_validar_manifesto_app(&json_manifesto(
        Some(json!(["cofre", "dados/sessoes"])),
        false,
    ))?;
    assert!(!manifesto.dados_compartilhados_area_efetivo());

    // Estado de partida: tudo mais aberto do que um app "só do app" pode ficar.
    std::fs::create_dir_all(raiz_dados.join("publico/sub"))?;
    std::fs::create_dir_all(raiz_dados.join("dados/outra"))?;
    std::fs::write(raiz_dados.join("publico/a.txt"), "a")?;
    definir_modo(&raiz_dados.join("publico/a.txt"), 0o664)?;
    for (p, modo) in [
        ("publico/sub", 0o775),
        ("publico", 0o715),
        ("dados/outra", 0o750),
        ("dados", 0o750),
        ("", 0o750),
    ] {
        definir_modo(&raiz_dados.join(p), modo)?;
    }

    let rel = aplicar_isolamento_dados_app_publicacao(&raiz_dados, &manifesto, &[], false)?;
    assert!(!rel.dados_compartilhados_area);
    assert!(rel.pastas_compartilhadas.is_empty());
    assert_eq!(
        rel.pastas_privadas_isoladas,
        [
            "cofre",
            "dados",
            "dados/outra",
            "dados/sessoes",
            "publico",
            "publico/sub"
        ]
    );
    assert!(rel.pastas_privadas_com_bits_de_grupo.is_empty());

    // Fora do caminho até uma privada: só do app, exato.
    assert_eq!(modo_unix(&raiz_dados.join("publico"))?, 0o700);
    assert_eq!(modo_unix(&raiz_dados.join("publico/sub"))?, 0o700);
    assert_eq!(modo_unix(&raiz_dados.join("dados/outra"))?, 0o700);
    assert_eq!(modo_unix(&raiz_dados.join("publico/a.txt"))?, 0o600);
    // Raiz e ancestral de privada: fecham leitura e escrita do grupo e "outros", mas a travessia
    // que já existia continua (é a máscara da porta `u:<pessoa>:--x` quando o app usa ACL).
    assert_eq!(modo_unix(&raiz_dados)?, 0o710);
    assert_eq!(modo_unix(&raiz_dados.join("dados"))?, 0o710);
    // As privadas nascem fechadas.
    assert_eq!(modo_unix(&raiz_dados.join("cofre"))?, 0o700);
    assert_eq!(modo_unix(&raiz_dados.join("dados/sessoes"))?, 0o700);

    // A republicação não fecha a travessia que guardou...
    aplicar_isolamento_dados_app_publicacao(&raiz_dados, &manifesto, &[], true)?;
    assert_eq!(modo_unix(&raiz_dados)?, 0o710);
    assert_eq!(modo_unix(&raiz_dados.join("dados"))?, 0o710);
    // ...e não abre uma que não existe.
    definir_modo(&raiz_dados, 0o700)?;
    definir_modo(&raiz_dados.join("dados"), 0o700)?;
    aplicar_isolamento_dados_app_publicacao(&raiz_dados, &manifesto, &[], true)?;
    assert_eq!(modo_unix(&raiz_dados)?, 0o700);
    assert_eq!(modo_unix(&raiz_dados.join("dados"))?, 0o700);

    // Sem `privado` no manifesto não há porta a guardar: a raiz fica só do app, exata.
    let sem_privado = parsear_e_validar_manifesto_app(&json_manifesto(None, false))?;
    let outra_raiz = tmp.path().join("sem-privado");
    std::fs::create_dir(&outra_raiz)?;
    definir_modo(&outra_raiz, 0o750)?;
    aplicar_isolamento_dados_app_publicacao(&outra_raiz, &sem_privado, &[], false)?;
    assert_eq!(modo_unix(&outra_raiz)?, 0o700);
    Ok(())
}

#[test]
fn republicacao_preserva_acl_por_pessoa_na_raiz_e_dentro_da_privada() -> Res {
    let tmp = tempfile::Builder::new().prefix("p1p-").tempdir()?;
    let eu = std::fs::metadata(tmp.path())?.uid();
    let outra_pessoa: u32 = if eu == 65_534 { 65_533 } else { 65_534 };
    let sonda = tmp.path().join("sonda");
    std::fs::create_dir(&sonda)?;
    if !tem_acl(&sonda, outra_pessoa) {
        eprintln!(
            "p1_pastas_privado: sem setfacl/getfacl ou sem ACL em {}; conferência de ACL pulada",
            tmp.path().display()
        );
        return Ok(());
    }
    let travessia = format!("u:{outra_pessoa}:--x");
    let tudo = format!("u:{outra_pessoa}:rwx");
    let leitura_escrita = format!("u:{outra_pessoa}:rw-");

    for dados_divididos in [true, false] {
        let raiz_dados = tmp.path().join(if dados_divididos {
            "dividido"
        } else {
            "so-do-app"
        });
        let manifesto = parsear_e_validar_manifesto_app(&json_manifesto(
            Some(json!(["cofre"])),
            dados_divididos,
        ))?;
        aplicar_isolamento_dados_app_publicacao(&raiz_dados, &manifesto, &["ana"], false)?;

        // O app libera a subpasta pra dona dela, como o APPS.md manda: `rwx` na subpasta e `--x`
        // na raiz de dados e na pasta privada, pra ela atravessar sem listar.
        let cofre = raiz_dados.join("cofre");
        let ana = cofre.join("ana");
        let conexao = ana.join("conexao.json");
        std::fs::write(&conexao, "{}")?;
        definir_modo(&conexao, 0o600)?;
        setfacl(&["-m", &travessia], &raiz_dados)?;
        setfacl(&["-m", &travessia], &cofre)?;
        setfacl(&["-m", &tudo], &ana)?;
        setfacl(&["-d", "-m", &tudo], &ana)?;
        setfacl(&["-m", &leitura_escrita], &conexao)?;

        let alvos = [&raiz_dados, &cofre, &ana, &conexao];
        let mut antes = Vec::new();
        for alvo in alvos {
            let texto = acl(alvo)?;
            assert!(
                texto.contains(&format!("user:{outra_pessoa}:")),
                "a entrada da pessoa precisa estar em {}: {texto}",
                alvo.display()
            );
            assert!(
                !texto.contains("#effective"),
                "a entrada da pessoa já nasce limitada em {}: {texto}",
                alvo.display()
            );
            antes.push(texto);
        }
        let retrato_antes = retrato(&cofre)?;
        esperar_o_relogio_do_disco();

        let rodadas: [&[&str]; 3] = [&[], &["ana"], &["ana", "bia"]];
        for pessoas in rodadas {
            let rel =
                aplicar_isolamento_dados_app_publicacao(&raiz_dados, &manifesto, pessoas, true)?;
            assert_eq!(rel.pastas_privadas_com_bits_de_grupo, ["cofre"]);
            let mut depois = Vec::new();
            for alvo in alvos {
                depois.push(acl(alvo)?);
            }
            // Mesma ACL, entrada por entrada, e nenhuma virou `#effective:---` pela máscara.
            assert_eq!(
                depois, antes,
                "dados_divididos={dados_divididos} pessoas={pessoas:?}"
            );
            if pessoas.len() < 2 {
                // Nem um `chmod` dentro da privada (com "bia" a pasta ganha uma entrada nova).
                assert_eq!(retrato(&cofre)?, retrato_antes);
            }
        }
        assert_eq!(
            modo_unix(&cofre.join("bia"))?,
            MODO_DIR_PRIVADO_PESSOA_OCTAL
        );
    }
    eprintln!("p1_pastas_privado: ACL por pessoa conferida com setfacl/getfacl nos dois modos");
    Ok(())
}
