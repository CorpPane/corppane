//! O esquema legível por máquina (`docs/contrato.schema.json`), o texto
//! (`docs/contrato.md`) e o código (`motor::contrato`) dizem a mesma coisa.
//! Requisitos: M-7, M-16.

use std::collections::BTreeSet;

use motor::contrato;
use serde_json::Value;

fn esquema() -> Value {
    let texto = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/contrato.schema.json"
    ))
    .expect("docs/contrato.schema.json existe");
    serde_json::from_str(&texto).expect("esquema é JSON válido")
}

fn texto_do_contrato() -> String {
    std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/contrato.md"))
        .expect("docs/contrato.md existe")
}

fn chaves(v: &Value) -> BTreeSet<String> {
    v.as_object().expect("objeto").keys().cloned().collect()
}

#[test]
fn versao_do_esquema_e_do_codigo() {
    let e = esquema();
    assert_eq!(e["x-contrato"]["versao"], 1);
    assert!(contrato::VERSOES_CONTRATO.contains(&1));
    assert_eq!(e["x-contrato"]["revisao"], contrato::REVISAO_CONTRATO);
    let doc = texto_do_contrato();
    let primeira_cabeca = doc.lines().take(5).collect::<Vec<_>>().join("\n");
    assert!(
        primeira_cabeca.contains(&format!("revisão {}", contrato::REVISAO_CONTRATO)),
        "cabeçalho de docs/contrato.md desatualizado: {primeira_cabeca}"
    );
    assert!(
        e["title"]
            .as_str()
            .is_some_and(|t| t.contains(&format!("revisão {}", contrato::REVISAO_CONTRATO))),
        "title de docs/contrato.schema.json desatualizado: {}",
        e["title"]
    );
}

#[test]
fn comandos_iguais() {
    let e = esquema();
    let no_esquema = chaves(&e["x-comandos"]);
    let no_codigo: BTreeSet<String> = contrato::COMANDOS
        .iter()
        .map(|c| c.nome.to_owned())
        .collect();
    assert_eq!(no_esquema, no_codigo);
    for c in contrato::COMANDOS {
        assert_eq!(
            e["x-comandos"][c.nome]["muda_estado"], c.muda_estado,
            "{}",
            c.nome
        );
    }
}

#[test]
fn eventos_iguais() {
    let e = esquema();
    let no_esquema = chaves(&e["x-eventos"]);
    let no_codigo: BTreeSet<String> = contrato::EVENTOS
        .iter()
        .map(|c| c.nome.to_owned())
        .collect();
    assert_eq!(no_esquema, no_codigo);
    for ev in contrato::EVENTOS {
        assert_eq!(e["x-eventos"][ev.nome]["estado"], ev.estado, "{}", ev.nome);
    }
}

#[test]
fn pedidos_do_no_iguais() {
    let e = esquema();
    let no_codigo: BTreeSet<String> = contrato::PEDIDOS_DO_NO
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(chaves(&e["x-pedidos-do-no"]), no_codigo);
    let doc = texto_do_contrato();
    for p in contrato::PEDIDOS_DO_NO {
        assert!(
            doc.contains(&format!("`{p}`")),
            "pedido do nó {p} falta em contrato.md"
        );
    }
}

/// TC10-31 + EP11-06: confere revisão 7 no esquema, no código e no texto.
#[test]
fn tc10_31_revisao_7_esquema_e_seguranca() {
    let e = esquema();
    const { assert!(contrato::REVISAO_CONTRATO >= 7) };

    // EP10-01: tipo_credencial unificado com `sem_credencial` nos pontos do contrato.
    let tipos: Vec<&str> = e["$defs"]["tipo_credencial"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(tipos, contrato::TIPOS_CREDENCIAL);
    assert_eq!(
        e["$defs"]["res_agente_sondar"]["properties"]["tipos_credencial"]["items"]["$ref"],
        "#/$defs/tipo_credencial"
    );
    assert_eq!(
        e["$defs"]["ev_sessao_aberta"]["properties"]["perfil"]["properties"]["tipo"]["$ref"],
        "#/$defs/tipo_credencial"
    );
    assert_eq!(
        e["$defs"]["no_estado"]["properties"]["perfis"]["items"]["properties"]["tipo"]["$ref"],
        "#/$defs/tipo_credencial"
    );
    assert_eq!(
        e["$defs"]["cmd_perfil_criar"]["properties"]["tipo"]["$ref"],
        "#/$defs/tipo_credencial"
    );
    for campo in ["gerido", "em_manutencao", "sessoes_acordadas"] {
        assert!(
            e["$defs"]["no_estado"]["properties"]["perfis"]["items"]["properties"]
                .get(campo)
                .is_some(),
            "falta {campo} em no_estado.perfis"
        );
    }

    // EP10-02: formas de login, comandos de leitura sem registro M-17 e evento sem segredos.
    let formas: Vec<&str> = e["$defs"]["forma_login"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(formas, contrato::FORMAS_LOGIN);
    assert_eq!(e["x-comandos"]["perfil.login_ver"]["muda_estado"], false);
    assert_eq!(e["x-comandos"]["perfil.conferir"]["muda_estado"], false);
    let ev_login_props = e["$defs"]["ev_perfil_login"]["properties"]
        .as_object()
        .unwrap();
    for proibido in ["endereco", "codigo", "codigo_dispositivo", "segredo"] {
        assert!(
            !ev_login_props.contains_key(proibido),
            "ev_perfil_login não deve conter {proibido}"
        );
    }
    let cmd_entrada_props = e["$defs"]["cmd_perfil_login_entrada"]["properties"]
        .as_object()
        .unwrap();
    assert!(
        !cmd_entrada_props.contains_key("codigo"),
        "perfil.login_entrada não leva segredo no comando (M-17)"
    );

    // EP10-06 e EP10-18: conta.estado e limite.
    for campo in [
        "impressao",
        "verificacao_pendente",
        "host_verificacao",
        "motivo",
    ] {
        assert!(
            e["$defs"]["ev_conta_estado"]["properties"]
                .get(campo)
                .is_some(),
            "falta {campo} em ev_conta_estado"
        );
    }
    for campo in ["grupo_cota", "uso_pct"] {
        assert!(
            e["$defs"]["ev_limite"]["properties"].get(campo).is_some(),
            "falta {campo} em ev_limite"
        );
    }

    // EP10-07: três booleanos novos em no_estado.politica (sem pastas_importacao nem segredo).
    let pol_props = e["$defs"]["no_estado"]["properties"]["politica"]["properties"]
        .as_object()
        .unwrap();
    for chave in [
        "permitir_perfis_geridos",
        "permitir_login_conduzido",
        "permitir_importar_perfil",
    ] {
        assert_eq!(
            pol_props.get(chave).and_then(|v| v["type"].as_str()),
            Some("boolean"),
            "falta booleano {chave} em no_estado.politica"
        );
    }

    // EP11-06: campo opcional rede em no_estado.
    assert_eq!(
        e["$defs"]["no_estado"]["properties"]["rede"]["$ref"],
        "#/$defs/rede_no"
    );
    assert_eq!(
        e["$defs"]["rede_no"]["properties"]["interfaces"]["maxItems"],
        contrato::TETO_INTERFACES_REDE
    );
}

#[test]
fn codigos_de_erro_iguais_e_documentados() {
    let e = esquema();
    let no_esquema = chaves(&e["x-codigos-erro"]);
    let no_codigo: BTreeSet<String> = contrato::CODIGOS_ERRO
        .iter()
        .map(|c| c.codigo.to_owned())
        .collect();
    assert_eq!(no_esquema, no_codigo);
    let doc = texto_do_contrato();
    for c in contrato::CODIGOS_ERRO {
        assert_eq!(
            e["x-codigos-erro"][c.codigo]["pode_repetir"], c.pode_repetir,
            "{}",
            c.codigo
        );
        assert!(
            doc.contains(&format!("`{}`", c.codigo)),
            "{} falta em contrato.md",
            c.codigo
        );
    }
}

#[test]
fn motivos_e_estados_iguais() {
    let e = esquema();
    let motivos: Vec<&str> = e["x-motivos-sem-efeito"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(motivos, contrato::MOTIVOS_SEM_EFEITO);
    let estados: Vec<&str> = e["$defs"]["estado_sessao"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(estados, contrato::ESTADOS_SESSAO);
}

#[test]
fn comandos_e_eventos_documentados() {
    let doc = texto_do_contrato();
    for c in contrato::COMANDOS {
        assert!(
            doc.contains(&format!("`{}`", c.nome)),
            "comando {} falta em contrato.md",
            c.nome
        );
    }
    for ev in contrato::EVENTOS {
        assert!(
            doc.contains(&format!("`{}`", ev.nome)),
            "evento {} falta em contrato.md",
            ev.nome
        );
    }
}

fn refs(v: &Value, saida: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if (k == "$ref" || k == "dados" || k == "resultado" || k == "retorno")
                    && x.is_string()
                {
                    let s = x.as_str().unwrap();
                    if s.starts_with("#/") {
                        saida.push(s.to_owned());
                    }
                }
                refs(x, saida);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| refs(x, saida)),
        _ => {}
    }
}

#[test]
fn toda_referencia_existe() {
    let e = esquema();
    let mut r = Vec::new();
    refs(&e, &mut r);
    assert!(r.len() > 50);
    for alvo in r {
        let ponteiro = alvo.trim_start_matches('#');
        assert!(e.pointer(ponteiro).is_some(), "referência quebrada: {alvo}");
    }
}

#[test]
fn padroes_do_codigo_estao_no_texto() {
    use motor::padroes::*;
    let doc = texto_do_contrato();
    let exige = |s: String| assert!(doc.contains(&s), "contrato.md não traz: {s}");
    exige(format!("{} pedidos", TETO_PEDIDOS_PERMISSAO_POR_TURNO));
    exige(format!("{} segundos", PRAZO_PARADA_APOS_CANCELAR.as_secs()));
    exige(format!("{} MiB", DEGRAU1_BYTES / (1024 * 1024)));
    exige(format!("{} MiB", DEGRAU2_BYTES / (1024 * 1024)));
    exige(format!("{} eventos", fmt_milhar(DEGRAU1_EVENTOS)));
    exige(format!("{} eventos", fmt_milhar(DEGRAU2_EVENTOS)));
    exige(format!("{} dias", JANELA_IDEMPOTENCIA.as_secs() / 86400));
}

fn fmt_milhar(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push('.');
        }
        out.push(c);
    }
    out
}

/// Revisão 9: bloco `carga` de `no.estado` no esquema, no texto e no código.
#[test]
fn revisao_9_carga_no_esquema_texto_e_codigo() {
    let e = esquema();
    const { assert!(contrato::REVISAO_CONTRATO >= 9) };
    assert_eq!(
        e["$defs"]["no_estado"]["properties"]["carga"]["$ref"],
        "#/$defs/carga_no"
    );
    let c = &e["$defs"]["carga_no"];
    let obrig: Vec<&str> = c["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        obrig,
        ["lido_em", "fila_local", "tetos", "saturado", "motivo"]
    );
    let motivos: Vec<&str> = c["properties"]["motivo"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(motivos, contrato::MOTIVOS_CARGA, "esquema e código");
    let campos = chaves(&c["properties"]);
    let doc = texto_do_contrato();
    for campo in &campos {
        assert!(
            doc.contains(&format!("`{campo}`")),
            "docs/contrato.md não cita carga.{campo}"
        );
    }
    // O que o motor monta cabe no esquema: só campos conhecidos.
    let tetos = motor::carga::Tetos {
        sessoes_acordadas: 2,
        memoria_no_mb: 512,
    };
    let contagens = motor::carga::Contagens {
        sessoes_acordadas: 2,
        memoria_bytes: 0,
        fila_local: 0,
    };
    let medida = motor::carga::Medida {
        cpus: Some(4),
        carga_1m: Some(0.5),
        cpu_pct: Some(10.0),
        mem_total_bytes: Some(8 << 30),
        mem_disponivel_bytes: Some(4 << 30),
        psi_cpu_some10: Some(0.0),
        psi_mem_some10: Some(0.0),
        disco_total_bytes: Some(100 << 30),
        disco_livre_bytes: Some(50 << 30),
        rede_rx_bps: Some(1024),
        rede_tx_bps: Some(512),
    };
    let v = motor::carga::montar("2026-12-08T00:00:00.000Z", &medida, &contagens, &tetos);
    for k in chaves(&v) {
        assert!(campos.contains(&k), "campo {k} fora do esquema");
    }
    assert_eq!(v["motivo"], "teto_sessoes");
    let lido: contrato::CargaNo = serde_json::from_value(v).unwrap();
    assert!(lido.saturado);
}

/// Revisão 11: pedidos `repasse.*`, recurso `repasse`, campo opcional `repasse` em `perfil.criar`
/// e códigos de erro no esquema, no texto e no código.
#[test]
fn revisao_11_repasse_no_esquema_texto_e_codigo() {
    let e = esquema();
    assert_eq!(contrato::REVISAO_CONTRATO, 11);
    for p in ["repasse.abrir", "repasse.ler", "repasse.cancelar"] {
        assert!(e["x-pedidos-do-no"].get(p).is_some(), "falta pedido {p}");
    }
    assert!(
        e["$defs"]["cmd_perfil_criar"]["properties"]
            .get("repasse")
            .is_some(),
        "falta campo opcional repasse em cmd_perfil_criar"
    );
    assert!(
        e["$defs"]["no_estado"]["properties"]
            .get("revisao_contrato")
            .is_some(),
        "falta revisao_contrato em no_estado"
    );
    let doc = texto_do_contrato();
    for codigo in [
        "repasse.sem_alcance",
        "repasse.destino_proibido",
        "repasse.grande_demais",
        "repasse.tempo_esgotado",
        "repasse.fornecedor_indisponivel",
        "repasse.limite",
        "conta.teto_pessoa_atingido",
    ] {
        assert!(e["x-codigos-erro"].get(codigo).is_some(), "falta {codigo}");
        assert!(doc.contains(&format!("`{codigo}`")), "doc sem {codigo}");
    }
}
