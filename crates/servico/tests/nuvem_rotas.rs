//! Testes HTTP de integração da sincronização em nuvem (F3/F4):
//! - Autenticação (401), permissão (403 `so_apps`, não-membro, não-admin), `X-Nucleo-Acao` (403),
//!   `Idempotency-Key` (400) e prova Nível 3 (403) nas mutações privilegiadas;
//! - Listagem de destinos sem segredos + vínculos + políticas + trabalhos;
//! - Fusão transparente na árvore da área (`pasta_virtual: true`, abrir pasta sem existir no disco,
//!   item `somente_nuvem: true` com selo `nuvem`), busca de arquivos (`somente_nuvem`) e bloqueio
//!   `409 nuvem.somente_nuvem` em `PUT /arquivos/conteudo`;
//! - Selo `nuvem` e contadores `uso.nuvem_arquivos` / `uso.nuvem_bytes` em `GET /api/orq/drive`;
//! - Remoção apenas do vínculo local (`apagar_remoto: false`) vs exigência de Nível 3 para
//!   `apagar_remoto: true`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{
    Ambiente, Resp, TOK_ADM, TOK_ANA, TOK_BOB, TOK_SO_APPS, TOK_SVC, acao, bearer, origem, pedir,
    subir,
};
use nucleo_arquivos_eventos::drive::{ChamadorArea, QuemDrive, ViaDrive};
use nucleo_nuvem_arquivos::dominio::{
    ConfigDestino, ConfigDestinoR2, EstadoLocalVinculo, OrigemVinculo,
};
use nucleo_nuvem_arquivos::repositorio::{EntradaDestinoNuvem, EntradaVinculoNuvem};
use serde_json::{Value, json};

const AREA: &str = "/api/v1/areas/trabalho";

fn idem(n: &str) -> (&'static str, String) {
    ("Idempotency-Key", format!("nuvem-it-{n}-0123456789"))
}

async fn ler(a: &Ambiente, tok: &str, caminho: &str) -> Resp {
    pedir(a.porta, "GET", caminho, &[bearer(tok), origem()], None).await
}

async fn mudar(
    a: &Ambiente,
    tok: &str,
    metodo: &str,
    caminho: &str,
    chave: Option<&str>,
    corpo: Option<&Value>,
) -> Resp {
    let txt = corpo.map(Value::to_string);
    let mut cabs = vec![bearer(tok), origem(), acao()];
    if let Some(k) = chave {
        cabs.push(idem(k));
    }
    pedir(a.porta, metodo, caminho, &cabs, txt.as_deref()).await
}

#[tokio::test]
async fn nuvem_seguranca_arvore_virtual_busca_409_e_drive() {
    let a = subir().await;
    let agora_ms = servico::nucleo::agora_ms();

    // 1. Sem token → 401
    let r = pedir(a.porta, "GET", "/api/v1/nuvem/destinos", &[origem()], None).await;
    assert_eq!(r.status, 401);

    // 2. Sem X-Nucleo-Acao em mutação → 403
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/nuvem/destinos",
        &[bearer(TOK_ADM), origem(), idem("sem-acao")],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403);

    // 3. Sem Idempotency-Key em POST /api/v1/nuvem/destinos → 400
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/nuvem/destinos",
        None,
        Some(&json!({})),
    )
    .await;
    assert_eq!(r.status, 400);

    // 4. Não-admin (Ana) tentando criar destino → 403
    let corpo_dest = json!({
        "nome": "R2 Teste",
        "provedor": "r2",
        "cofre_ref": "cofre://r2-teste",
        "config": { "account_id": "acc1", "bucket": "bkt-teste", "prefixo": "videos" },
        "ativo": true
    });
    let r = mudar(
        &a,
        TOK_ANA,
        "POST",
        "/api/v1/nuvem/destinos",
        Some("ana-dest"),
        Some(&corpo_dest),
    )
    .await;
    assert_eq!(r.status, 403);

    // 5. Admin sem prova Nível 3 tentando criar destino → 403
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        "/api/v1/nuvem/destinos",
        Some("adm-sem-n3"),
        Some(&corpo_dest),
    )
    .await;
    assert_eq!(r.status, 403);

    // 6. Token so_apps e serviço não acessam vínculos da área (403); membro Bob não cria política (403)
    assert_eq!(
        ler(&a, TOK_SO_APPS, &format!("{AREA}/nuvem/vinculos"))
            .await
            .status,
        403
    );
    assert_eq!(
        ler(&a, TOK_SVC, &format!("{AREA}/nuvem/vinculos"))
            .await
            .status,
        403
    );
    assert_eq!(
        mudar(
            &a,
            TOK_BOB,
            "POST",
            &format!("{AREA}/nuvem/politicas"),
            Some("bob-pol"),
            Some(&json!({ "destino_id": "dst-x", "modo": "copiar" })),
        )
        .await
        .status,
        403
    );

    // 7. Semeia um destino R2 e dois vínculos somente_nuvem (Área + Drive) via repositório
    let dest = a
        .nucleo
        .nuvem_arquivos
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "dst-r2-demo".into(),
                nome: "R2 Vídeos".into(),
                area_id: None,
                cofre_ref: "cofre://r2-videos".into(),
                config: ConfigDestino::R2(ConfigDestinoR2 {
                    account_id: "acc-demo".into(),
                    bucket: "bkt-videos".into(),
                    prefixo: "arquivo".into(),
                    endpoint: None,
                    regiao: "auto".into(),
                }),
                somente_leitura: false,
                ativo: true,
                criado_por: "admin".into(),
            },
            agora_ms,
        )
        .await
        .unwrap();

    let vinc_area = a
        .nucleo
        .nuvem_arquivos
        .salvar_vinculo(
            &EntradaVinculoNuvem {
                origem: OrigemVinculo::Area,
                area_id: "trabalho".into(),
                caminho_rel: "videos-remotos/aula-demo.mp4".into(),
                drive_arquivo_id: None,
                drive_versao: None,
                destino_id: dest.id.clone(),
                chave_remota: "arquivo/videos-remotos/aula-demo.mp4".into(),
                id_remoto: None,
                etag_remoto: Some("\"etag-demo\"".into()),
                sha256: "a".repeat(64),
                md5: None,
                tamanho_bytes: 15_000_000,
                mime_seguro: "video/mp4".into(),
                mtime_ms: agora_ms,
                estado_local: EstadoLocalVinculo::SomenteNuvem,
                miniatura_chave: None,
            },
            agora_ms,
        )
        .await
        .unwrap();

    // 8. GET /api/v1/nuvem/destinos retorna destino sem segredos nem cofre_ref
    let r = ler(&a, TOK_ADM, "/api/v1/nuvem/destinos").await;
    assert_eq!(r.status, 200);
    let body_txt = String::from_utf8_lossy(&r.corpo);
    assert!(body_txt.contains("R2 Vídeos"));
    assert!(!body_txt.contains("cofre://"));
    assert!(!body_txt.contains("secret_access_key"));

    // 9. Árvore raiz mostra pasta virtual `videos-remotos` mesmo sem existir no disco!
    assert!(!a.raiz_trabalho.join("videos-remotos").exists());
    let r = ler(&a, TOK_ADM, &format!("{AREA}/arquivos/arvore")).await;
    assert_eq!(r.status, 200);
    let itens_raiz = r.json()["itens"].as_array().unwrap().clone();
    let pasta_v = itens_raiz
        .iter()
        .find(|i| i["caminho"] == "videos-remotos")
        .expect("pasta virtual videos-remotos deve aparecer na raiz");
    assert_eq!(pasta_v["tipo"], "pasta");
    assert_eq!(pasta_v["pasta_virtual"], true);

    // 10. Abrir a pasta virtual `videos-remotos` funciona sem 404 e traz o vídeo com selo nuvem
    let r = ler(
        &a,
        TOK_ADM,
        &format!("{AREA}/arquivos/arvore?caminho=videos-remotos"),
    )
    .await;
    assert_eq!(r.status, 200);
    let itens_sub = r.json()["itens"].as_array().unwrap().clone();
    assert_eq!(itens_sub.len(), 1);
    assert_eq!(itens_sub[0]["caminho"], "videos-remotos/aula-demo.mp4");
    assert_eq!(itens_sub[0]["somente_nuvem"], true);
    assert_eq!(itens_sub[0]["nuvem"]["provedor"], "r2");
    assert_eq!(itens_sub[0]["nuvem"]["estado"], "somente_nuvem");

    // 11. Busca de arquivos encontra o vídeo somente_nuvem
    let r = ler(&a, TOK_ADM, &format!("{AREA}/arquivos/buscar?q=aula-demo")).await;
    assert_eq!(r.status, 200);
    let achados = r.json()["itens"].as_array().unwrap().clone();
    assert!(
        achados
            .iter()
            .any(|i| i["caminho"] == "videos-remotos/aula-demo.mp4" && i["somente_nuvem"] == true),
        "busca deve incluir arquivos somente_nuvem: {achados:?}"
    );

    // 12. PUT /arquivos/conteudo em arquivo somente_nuvem devolve 409 nuvem.somente_nuvem
    let r = mudar(
        &a,
        TOK_ADM,
        "PUT",
        &format!("{AREA}/arquivos/conteudo"),
        Some("put-nuvem"),
        Some(&json!({
            "caminho": "videos-remotos/aula-demo.mp4",
            "conteudo": "sobrescrever"
        })),
    )
    .await;
    assert_eq!(r.status, 409);
    assert_eq!(r.codigo(), "nuvem.somente_nuvem");

    // 13. Drive: arquivo salvo e vinculado como somente_nuvem recebe selo `nuvem` e soma em `uso`
    let salvo = a
        .nucleo
        .drive
        .salvar_bytes_na_area(
            &ChamadorArea::Sistema,
            "trabalho",
            &QuemDrive {
                email: "admin@exemplo.invalid".into(),
                via: ViaDrive::Tela,
                funcionario_id: None,
                conversa_id: None,
            },
            "relatorios/video-drive.mp4",
            b"conteudo-drive-demo",
            "teste nuvem",
            None,
            agora_ms,
        )
        .await
        .unwrap();
    a.nucleo
        .nuvem_arquivos
        .salvar_vinculo(
            &EntradaVinculoNuvem {
                origem: OrigemVinculo::Drive,
                area_id: "trabalho".into(),
                caminho_rel: "relatorios/video-drive.mp4".into(),
                drive_arquivo_id: Some(salvo.id),
                drive_versao: None,
                destino_id: dest.id.clone(),
                chave_remota: "arquivo/drive/video-drive.mp4".into(),
                id_remoto: None,
                etag_remoto: None,
                sha256: "b".repeat(64),
                md5: None,
                tamanho_bytes: 2_500_000,
                mime_seguro: "video/mp4".into(),
                mtime_ms: agora_ms,
                estado_local: EstadoLocalVinculo::SomenteNuvem,
                miniatura_chave: None,
            },
            agora_ms,
        )
        .await
        .unwrap();

    let r = ler(&a, TOK_ADM, "/api/orq/drive?pasta=relatorios").await;
    assert_eq!(r.status, 200);
    let dj = r.json();
    assert_eq!(dj["uso"]["nuvem_arquivos"], 1);
    assert_eq!(dj["uso"]["nuvem_bytes"], 2_500_000);
    let item_drive = dj["arquivos"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["nome"] == "video-drive.mp4")
        .expect("item do drive deve estar listado");
    assert_eq!(item_drive["nuvem"]["provedor"], "r2");
    assert_eq!(item_drive["nuvem"]["estado"], "somente_nuvem");

    // 14. DELETE vínculo com apagar_remoto:true sem Nível 3 → 403; apagar_remoto:false → 200
    let r = mudar(
        &a,
        TOK_ADM,
        "DELETE",
        &format!("{AREA}/nuvem/vinculos/{}", vinc_area.id),
        None,
        Some(&json!({ "apagar_remoto": true })),
    )
    .await;
    assert_eq!(r.status, 403);

    let r = mudar(
        &a,
        TOK_ADM,
        "DELETE",
        &format!("{AREA}/nuvem/vinculos/{}", vinc_area.id),
        None,
        Some(&json!({ "apagar_remoto": false })),
    )
    .await;
    assert_eq!(r.status, 200);

    // 15. Listagens de políticas e trabalhos respondem 200
    assert_eq!(
        ler(&a, TOK_ADM, &format!("{AREA}/nuvem/politicas"))
            .await
            .status,
        200
    );
    assert_eq!(
        ler(&a, TOK_ADM, &format!("{AREA}/nuvem/trabalhos"))
            .await
            .status,
        200
    );

    // 16. Regressões R1 (#1 e #9):
    // - GET /api/v1/nuvem/destinos bloqueia TOK_SO_APPS e TOK_SVC (403)
    assert_eq!(
        ler(&a, TOK_SO_APPS, "/api/v1/nuvem/destinos").await.status,
        403
    );
    assert_eq!(ler(&a, TOK_SVC, "/api/v1/nuvem/destinos").await.status, 403);
    // - Cria segunda área `privada` + arquivo do Drive nela + destino restrito a `privada`
    let raiz_priv = a.raiz_trabalho.parent().unwrap().join("area-privada");
    std::fs::create_dir_all(&raiz_priv).unwrap();
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, criado_em, atualizado_em) \
         VALUES ('privada', 'Privada', 'area-privada', ?, ?)",
    )
    .bind(agora_ms)
    .bind(agora_ms)
    .execute(a.nucleo.pool_nucleo())
    .await
    .unwrap();
    let arq_priv = a
        .nucleo
        .drive
        .salvar_bytes_na_area(
            &ChamadorArea::Sistema,
            "privada",
            &QuemDrive {
                email: "admin@exemplo.invalid".into(),
                via: ViaDrive::Tela,
                funcionario_id: None,
                conversa_id: None,
            },
            "sigilo/plano.txt",
            b"segredo-area-privada",
            "teste cross-area",
            None,
            agora_ms,
        )
        .await
        .unwrap();
    // #1: Tentar enviar arquivo do Drive de `privada` pela rota de `trabalho` deve dar 403!
    let r_cross = mudar(
        &a,
        TOK_ADM,
        "POST",
        &format!("{AREA}/nuvem/enviar"),
        Some("cross-area-drive"),
        Some(&json!({
            "destino_id": dest.id,
            "origem": "drive",
            "drive_arquivo_id": arq_priv.id,
            "liberar_local": true
        })),
    )
    .await;
    assert_eq!(
        r_cross.status, 403,
        "arquivo do Drive de outra área deve ser recusado com 403"
    );

    // #9: Destino restrito à área `privada` não pode ser usado em política da área `trabalho` (403)
    let dest_priv = a
        .nucleo
        .nuvem_arquivos
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "dst-privada".into(),
                nome: "R2 Privada".into(),
                area_id: Some("privada".into()),
                cofre_ref: "cofre://R2_PRIVADA".into(),
                config: ConfigDestino::R2(ConfigDestinoR2 {
                    account_id: "acc-p".into(),
                    bucket: "bkt-priv".into(),
                    prefixo: String::new(),
                    endpoint: None,
                    regiao: "auto".into(),
                }),
                somente_leitura: false,
                ativo: true,
                criado_por: "admin".into(),
            },
            agora_ms,
        )
        .await
        .unwrap();
    // Membro não-admin (Ana, só em `trabalho`) não vê destino de `privada` em GET /nuvem/destinos
    let r_ana_dest = ler(&a, TOK_ANA, "/api/v1/nuvem/destinos").await;
    assert_eq!(r_ana_dest.status, 200);
    assert!(
        !String::from_utf8_lossy(&r_ana_dest.corpo).contains("dst-privada"),
        "não-membro da área privada não pode enumerar destino privado"
    );
    // Política em `trabalho` apontando para `dst-privada` deve dar 403
    let r_pol_cross = mudar(
        &a,
        TOK_ADM,
        "POST",
        &format!("{AREA}/nuvem/politicas"),
        Some("pol-cross-dest"),
        Some(&json!({
            "destino_id": dest_priv.id,
            "prefixo_caminho": "docs",
            "modo": "copiar",
            "habilitada": false
        })),
    )
    .await;
    assert_eq!(r_pol_cross.status, 403);

    //  A6 extra: membro sem acesso à área `privada` recebe 403 em GET /nuvem/destinos?area=privada
    assert_eq!(
        ler(&a, TOK_ANA, "/api/v1/nuvem/destinos?area=privada")
            .await
            .status,
        403
    );

    //  B1: GET /nuvem/trabalhos nunca serializa rodada_token
    let trab_cas = a
        .nucleo
        .nuvem_arquivos
        .criar_trabalho(
            &nucleo_nuvem_arquivos::repositorio::EntradaTrabalhoNuvem {
                tipo: nucleo_nuvem_arquivos::dominio::TipoTrabalhoNuvem::Enviar,
                area_id: "trabalho".into(),
                destino_id: dest.id.clone(),
                origem: OrigemVinculo::Area,
                caminho_rel: "videos-remotos/aula-demo.mp4".into(),
                vinculo_id: None,
                bytes_total: 100,
                arquivos_total: 1,
                pedido_por: "adm".into(),
            },
            agora_ms,
        )
        .await
        .unwrap();
    a.nucleo
        .nuvem_arquivos
        .iniciar_trabalho_cas(&trab_cas.id, "rod-segredo-nao-vaza", agora_ms)
        .await
        .unwrap();
    let r_trabs = ler(&a, TOK_ADM, &format!("{AREA}/nuvem/trabalhos")).await;
    assert_eq!(r_trabs.status, 200);
    let trabs_txt = String::from_utf8_lossy(&r_trabs.corpo);
    assert!(
        !trabs_txt.contains("rodada_token") && !trabs_txt.contains("rod-segredo-nao-vaza"),
        "GET /nuvem/trabalhos não pode serializar rodada_token: {trabs_txt}"
    );
}

#[tokio::test]
async fn nuvem_regressao_r3_mcp_auth_paginacao_ocultos_pdf_e_drive() {
    use nucleo_arquivos_eventos::c5::PapelConta;

    let a = subir().await;
    let agora_ms = servico::nucleo::agora_ms();

    let dest = a
        .nucleo
        .nuvem_arquivos
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "dst-r3".into(),
                area_id: None,
                nome: "R2 R3".into(),
                config: ConfigDestino::R2(ConfigDestinoR2 {
                    account_id: "acc123".into(),
                    bucket: "bkt-r3".into(),
                    prefixo: "r3".into(),
                    endpoint: None,
                    regiao: "auto".into(),
                }),
                cofre_ref: "cofre://R2_R3".into(),
                somente_leitura: false,
                ativo: true,
                criado_por: "adm".into(),
            },
            agora_ms,
        )
        .await
        .unwrap();

    // -----------------------------------------------------------------
    // 1. Achado CRÍTICO: executar_acao_mcp exige autorização completa por área
    //    (escopo_acesso='completo', areas_membros, papel_area != somente_leitura em escrita,
    //     e área não arquivada).
    // -----------------------------------------------------------------
    let raiz_fin = a.raiz_trabalho.parent().unwrap().join("area-fin");
    std::fs::create_dir_all(&raiz_fin).unwrap();
    std::fs::write(raiz_fin.join("relatorio.pdf"), b"%PDF-1.4\n%%EOF\n").unwrap();
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, politica_acesso, arquivada, criado_em, atualizado_em) \
         VALUES ('financeiro', 'Financeiro', 'area-fin', 'lista', 0, ?1, ?1)",
    )
    .bind(agora_ms)
    .execute(a.nucleo.pool_nucleo())
    .await
    .unwrap();
    // bob é somente_leitura em financeiro; ana NÃO é membro; soapps tem escopo_acesso='so_apps'
    sqlx::query(
        "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
         VALUES ('financeiro', 'bob', 'somente_leitura', 'adm', ?1)",
    )
    .bind(agora_ms)
    .execute(a.nucleo.pool_nucleo())
    .await
    .unwrap();

    let ch_soapps = ChamadorArea::Conversa {
        pessoa: "soapps".into(),
        papel_conta: PapelConta::Membro,
        area_id: "trabalho".into(),
    };
    let e_soapps = servico::nuvem_rotas::executar_acao_mcp(
        &a.nucleo,
        &ch_soapps,
        "soapps",
        false,
        "trabalho",
        "nuvem_destinos",
        &json!({}),
        agora_ms,
    )
    .await
    .unwrap_err();
    assert_eq!(
        e_soapps.status, 403,
        "so_apps bloqueado em MCP nuvem_destinos"
    );

    // Removido/não-membro da área (ana não está em financeiro): 403 até para leitura
    let ch_ana_fin = ChamadorArea::Conversa {
        pessoa: "ana".into(),
        papel_conta: PapelConta::Membro,
        area_id: "financeiro".into(),
    };
    let e_rem = servico::nuvem_rotas::executar_acao_mcp(
        &a.nucleo,
        &ch_ana_fin,
        "ana",
        false,
        "financeiro",
        "nuvem_destinos",
        &json!({}),
        agora_ms,
    )
    .await
    .unwrap_err();
    assert_eq!(
        e_rem.status, 403,
        "não-membro bloqueado em MCP nuvem_destinos"
    );

    // somente_leitura (bob em financeiro): leitura OK, escrita (nuvem_enviar liberar_local) 403
    // e arquivo local preservado intacto!
    let ch_bob_fin = ChamadorArea::Conversa {
        pessoa: "bob".into(),
        papel_conta: PapelConta::Membro,
        area_id: "financeiro".into(),
    };
    let ok_read = servico::nuvem_rotas::executar_acao_mcp(
        &a.nucleo,
        &ch_bob_fin,
        "bob",
        false,
        "financeiro",
        "nuvem_destinos",
        &json!({}),
        agora_ms,
    )
    .await;
    assert!(
        ok_read.is_ok(),
        "somente_leitura pode listar destinos da sua área"
    );
    let e_wr = servico::nuvem_rotas::executar_acao_mcp(
        &a.nucleo,
        &ch_bob_fin,
        "bob",
        false,
        "financeiro",
        "nuvem_enviar",
        &json!({
            "destino_id": dest.id,
            "origem": "area",
            "caminho": "relatorio.pdf",
            "liberar_local": true
        }),
        agora_ms,
    )
    .await
    .unwrap_err();
    assert_eq!(
        e_wr.status, 403,
        "somente_leitura bloqueado em nuvem_enviar"
    );
    assert!(
        raiz_fin.join("relatorio.pdf").exists(),
        "arquivo local não pode ser apagado por conta somente_leitura"
    );

    // Área arquivada bloqueia leitura e escrita via MCP
    sqlx::query("UPDATE areas SET arquivada = 1 WHERE id = 'financeiro'")
        .execute(a.nucleo.pool_nucleo())
        .await
        .unwrap();
    let e_arq = servico::nuvem_rotas::executar_acao_mcp(
        &a.nucleo,
        &ch_bob_fin,
        "bob",
        false,
        "financeiro",
        "nuvem_destinos",
        &json!({}),
        agora_ms,
    )
    .await
    .unwrap_err();
    assert_eq!(e_arq.status, 409, "área arquivada bloqueada em MCP");

    // -----------------------------------------------------------------
    // 2. Achado ALTO: arvore_interno pagina APÓS mesclar nuvem, nunca promove
    //    local_e_nuvem a somente_nuvem na página 2, filtra ocultos=0 e buscar respeita limite.
    // -----------------------------------------------------------------
    let dir_pag = a.raiz_trabalho.join("pag-r3");
    std::fs::create_dir_all(&dir_pag).unwrap();
    for i in 1..=5 {
        std::fs::write(dir_pag.join(format!("a{i}.txt")), format!("conteudo {i}")).unwrap();
    }
    std::fs::write(dir_pag.join(".oculto-local"), "h").unwrap();
    let sha_zero = "0".repeat(64);
    // a1.txt é local_e_nuvem (página 1)
    a.nucleo
        .nuvem_arquivos
        .salvar_vinculo(
            &EntradaVinculoNuvem {
                origem: OrigemVinculo::Area,
                area_id: "trabalho".into(),
                caminho_rel: "pag-r3/a1.txt".into(),
                drive_arquivo_id: None,
                drive_versao: None,
                destino_id: dest.id.clone(),
                chave_remota: "r3/a1.txt".into(),
                id_remoto: None,
                etag_remoto: Some("\"e1\"".into()),
                sha256: sha_zero.clone(),
                md5: None,
                tamanho_bytes: 10,
                mime_seguro: "text/plain".into(),
                mtime_ms: agora_ms,
                estado_local: EstadoLocalVinculo::LocalENuvem,
                miniatura_chave: None,
            },
            agora_ms,
        )
        .await
        .unwrap();
    // .oculto-nuv é somente_nuvem oculto (deve sumir com ocultos=0)
    a.nucleo
        .nuvem_arquivos
        .salvar_vinculo(
            &EntradaVinculoNuvem {
                origem: OrigemVinculo::Area,
                area_id: "trabalho".into(),
                caminho_rel: "pag-r3/.oculto-nuv".into(),
                drive_arquivo_id: None,
                drive_versao: None,
                destino_id: dest.id.clone(),
                chave_remota: "r3/oculto".into(),
                id_remoto: None,
                etag_remoto: Some("\"eo\"".into()),
                sha256: sha_zero.clone(),
                md5: None,
                tamanho_bytes: 5,
                mime_seguro: "text/plain".into(),
                mtime_ms: agora_ms,
                estado_local: EstadoLocalVinculo::SomenteNuvem,
                miniatura_chave: None,
            },
            agora_ms,
        )
        .await
        .unwrap();
    // z-nuv.txt é somente_nuvem visível (vai para página 2)
    a.nucleo
        .nuvem_arquivos
        .salvar_vinculo(
            &EntradaVinculoNuvem {
                origem: OrigemVinculo::Area,
                area_id: "trabalho".into(),
                caminho_rel: "pag-r3/z-nuv.txt".into(),
                drive_arquivo_id: None,
                drive_versao: None,
                destino_id: dest.id.clone(),
                chave_remota: "r3/z-nuv.txt".into(),
                id_remoto: None,
                etag_remoto: Some("\"ez\"".into()),
                sha256: sha_zero.clone(),
                md5: None,
                tamanho_bytes: 20,
                mime_seguro: "text/plain".into(),
                mtime_ms: agora_ms,
                estado_local: EstadoLocalVinculo::SomenteNuvem,
                miniatura_chave: None,
            },
            agora_ms,
        )
        .await
        .unwrap();

    let p1 = ler(
        &a,
        TOK_ADM,
        &format!("{AREA}/arquivos/arvore?caminho=pag-r3&limite=3&ocultos=0"),
    )
    .await;
    assert_eq!(p1.status, 200);
    let j1 = p1.json();
    assert_eq!(
        j1["total"], 6,
        "total deve ser 5 locais visíveis + 1 somente_nuvem visível"
    );
    let it1 = j1["itens"].as_array().unwrap();
    assert_eq!(it1.len(), 3, "página 1 respeita limite=3");
    let a1_p1 = it1
        .iter()
        .find(|x| x["nome"] == "a1.txt")
        .expect("a1 na p1");
    assert!(a1_p1.get("nuvem").is_some(), "a1 tem selo nuvem");
    assert_ne!(a1_p1.get("somente_nuvem"), Some(&json!(true)));
    let cur = j1["proximo_cursor"].as_str().expect("cursor p2");

    let p2 = ler(
        &a,
        TOK_ADM,
        &format!("{AREA}/arquivos/arvore?caminho=pag-r3&limite=3&ocultos=0&cursor={cur}"),
    )
    .await;
    assert_eq!(p2.status, 200);
    let j2 = p2.json();
    assert_eq!(j2["total"], 6, "total na p2 não infla");
    let it2 = j2["itens"].as_array().unwrap();
    assert_eq!(it2.len(), 3, "página 2 respeita limite=3");
    assert!(
        !it2.iter().any(|x| x["nome"] == "a1.txt"),
        "a1.txt local_e_nuvem NÃO pode reaparecer duplicado na p2: {j2}"
    );
    assert!(
        !it1.iter()
            .chain(it2.iter())
            .any(|x| x["nome"].as_str().unwrap_or("").starts_with('.')),
        "ocultos=0 não pode vazar .oculto-local nem .oculto-nuv"
    );
    let z_p2 = it2
        .iter()
        .find(|x| x["nome"] == "z-nuv.txt")
        .expect("z-nuv na p2");
    assert_eq!(z_p2["somente_nuvem"], true);

    // buscar_interno respeita limite e nunca promove local_e_nuvem para somente_nuvem
    let r_bus = ler(
        &a,
        TOK_ADM,
        &format!("{AREA}/arquivos/buscar?q=pag-r3&limite=2"),
    )
    .await;
    assert_eq!(r_bus.status, 200);
    let jb = r_bus.json();
    let ib = jb["itens"].as_array().unwrap();
    assert!(ib.len() <= 2, "buscar respeita limite=2: {jb}");
    assert!(
        !ib.iter()
            .any(|x| x["caminho"] == "pag-r3/a1.txt" && x["somente_nuvem"] == true),
        "a1.txt local_e_nuvem nunca sai como somente_nuvem em buscar: {jb}"
    );

    // -----------------------------------------------------------------
    // 3. Achado MÉDIO: PDF somente_nuvem tem fallback nas 3 rotas (/pdf/meta,
    //    /pdf/pagina/1, /pdf/original) em vez de devolver 404 do disco local.
    // -----------------------------------------------------------------
    // Caso A: PDF somente_nuvem acima de MAX_PDF_BYTES (200 MiB) devolve 413 (não 404 do disco) nas 3 rotas.
    a.nucleo
        .nuvem_arquivos
        .salvar_vinculo(
            &EntradaVinculoNuvem {
                origem: OrigemVinculo::Area,
                area_id: "trabalho".into(),
                caminho_rel: "docs/enorme.pdf".into(),
                drive_arquivo_id: None,
                drive_versao: None,
                destino_id: dest.id.clone(),
                chave_remota: "r3/enorme.pdf".into(),
                id_remoto: None,
                etag_remoto: Some("\"epdf\"".into()),
                sha256: sha_zero.clone(),
                md5: None,
                tamanho_bytes: 250 * 1024 * 1024,
                mime_seguro: "application/pdf".into(),
                mtime_ms: agora_ms,
                estado_local: EstadoLocalVinculo::SomenteNuvem,
                miniatura_chave: None,
            },
            agora_ms,
        )
        .await
        .unwrap();
    for rota_pdf in [
        format!("{AREA}/arquivos/pdf/meta?caminho=docs/enorme.pdf"),
        format!("{AREA}/arquivos/pdf/pagina/1?caminho=docs/enorme.pdf"),
        format!("{AREA}/arquivos/pdf/original?caminho=docs/enorme.pdf"),
    ] {
        let r_pdf = ler(&a, TOK_ADM, &rota_pdf).await;
        assert_eq!(
            r_pdf.status,
            413,
            "PDF somente_nuvem acima do teto deve cair no fallback nuvem (413, não 404) em {rota_pdf}: {}",
            String::from_utf8_lossy(&r_pdf.corpo)
        );
    }

    // -----------------------------------------------------------------
    // 4. Achado MÉDIO: Drive multi-área traz selo + area_id + uso somado, e
    //    ?versao=<atual> acha o vínculo drive_versao=NULL em vez de 404.
    // -----------------------------------------------------------------
    let raiz_mkt = a.raiz_trabalho.parent().unwrap().join("area-mkt");
    std::fs::create_dir_all(&raiz_mkt).unwrap();
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, politica_acesso, arquivada, criado_em, atualizado_em) \
         VALUES ('marketing', 'Marketing', 'area-mkt', 'lista', 0, ?1, ?1)",
    )
    .bind(agora_ms)
    .execute(a.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
         VALUES ('marketing', 'ana', 'operador', 'adm', ?1)",
    )
    .bind(agora_ms)
    .execute(a.nucleo.pool_nucleo())
    .await
    .unwrap();

    let arq_mkt = a
        .nucleo
        .drive
        .salvar_bytes_na_area(
            &ChamadorArea::Sistema,
            "marketing",
            &QuemDrive {
                email: "adm@exemplo.invalid".into(),
                via: ViaDrive::Tela,
                funcionario_id: None,
                conversa_id: None,
            },
            "campanhas/video.mp4",
            b"conteudo-mkt-v1",
            "v1",
            None,
            agora_ms,
        )
        .await
        .unwrap();
    // Sobe para v2 e remove do disco simulando somente_nuvem com drive_versao=NULL
    let arq_mkt_v2 = a
        .nucleo
        .drive
        .salvar_bytes_na_area(
            &ChamadorArea::Sistema,
            "marketing",
            &QuemDrive {
                email: "adm@exemplo.invalid".into(),
                via: ViaDrive::Tela,
                funcionario_id: None,
                conversa_id: None,
            },
            "campanhas/video.mp4",
            b"conteudo-mkt-v2",
            "v2",
            None,
            agora_ms + 1,
        )
        .await
        .unwrap();
    assert_eq!(arq_mkt.id, arq_mkt_v2.id);
    assert_eq!(arq_mkt_v2.versao, 2);
    let _ = std::fs::remove_file(a.nucleo.drive.raiz().join(&arq_mkt_v2.caminho));

    a.nucleo
        .nuvem_arquivos
        .salvar_vinculo(
            &EntradaVinculoNuvem {
                origem: OrigemVinculo::Drive,
                area_id: "marketing".into(),
                caminho_rel: arq_mkt_v2.caminho.clone(),
                drive_arquivo_id: Some(arq_mkt_v2.id),
                drive_versao: None,
                destino_id: dest.id.clone(),
                chave_remota: "r3/campanhas/video.mp4".into(),
                id_remoto: None,
                etag_remoto: Some("\"emkt\"".into()),
                sha256: sha_zero,
                md5: None,
                tamanho_bytes: 15,
                mime_seguro: "video/mp4".into(),
                mtime_ms: agora_ms,
                estado_local: EstadoLocalVinculo::SomenteNuvem,
                miniatura_chave: None,
            },
            agora_ms,
        )
        .await
        .unwrap();

    // Ana (área ativa = trabalho, também membro de marketing) lista Drive na pasta campanhas
    let r_drv = ler(&a, TOK_ANA, "/api/orq/drive?pasta=campanhas").await;
    assert_eq!(r_drv.status, 200);
    let jd = r_drv.json();
    let item_mkt = jd["arquivos"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == arq_mkt_v2.id)
        .expect("arquivo de marketing listado no Drive");
    assert_eq!(
        item_mkt["area_id"], "marketing",
        "area_id real incluído: {item_mkt}"
    );
    assert_eq!(
        item_mkt["somente_nuvem"], true,
        "selo somente_nuvem multi-área: {item_mkt}"
    );
    assert!(
        item_mkt.get("nuvem").is_some(),
        "objeto nuvem presente: {item_mkt}"
    );
    assert!(
        jd["uso"]["nuvem_arquivos"].as_i64().unwrap_or(0) >= 1,
        "uso.nuvem_arquivos inclui áreas legíveis: {jd}"
    );

    // ?versao=2 (versão atual) cai no vínculo drive_versao=NULL -> tenta abrir credencial no
    // Cofre (404/503 de credencial) e NÃO o 404 de "Arquivo não encontrado no Drive"!
    let r_v2 = ler(
        &a,
        TOK_ANA,
        &format!(
            "/api/orq/drive/arquivo/{}/conteudo?versao=2&baixar=1",
            arq_mkt_v2.id
        ),
    )
    .await;
    let body_v2 = String::from_utf8_lossy(&r_v2.corpo);
    assert!(
        !body_v2.contains("Arquivo não encontrado"),
        "?versao=2 deve encontrar o vínculo drive_versao=NULL e entrar no proxy nuvem: {} {body_v2}",
        r_v2.status
    );
}

#[tokio::test]
async fn nuvem_regressao_r2_bloqueado_http_ps_a6_a7_inativo_e_arquivada() {
    use nucleo_arquivos_eventos::c5::PapelConta;
    use nucleo_nuvem_arquivos::dominio::ModoPolitica;
    use nucleo_nuvem_arquivos::repositorio::EntradaPoliticaNuvem;

    let a = subir().await;
    let agora_ms = servico::nucleo::agora_ms();
    let sha_zero = "0".repeat(64);

    let dest_ok = a
        .nucleo
        .nuvem_arquivos
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "dst-r2b-ok".into(),
                area_id: None,
                nome: "R2 Ativo".into(),
                config: ConfigDestino::R2(ConfigDestinoR2 {
                    account_id: "acc123".into(),
                    bucket: "bkt-r2b".into(),
                    prefixo: "r2b".into(),
                    endpoint: None,
                    regiao: "auto".into(),
                }),
                cofre_ref: "cofre://R2_R2B_OK".into(),
                somente_leitura: false,
                ativo: true,
                criado_por: "adm".into(),
            },
            agora_ms,
        )
        .await
        .unwrap();

    let dest_off = a
        .nucleo
        .nuvem_arquivos
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "dst-r2b-off".into(),
                area_id: None,
                nome: "R2 Desligado".into(),
                config: ConfigDestino::R2(ConfigDestinoR2 {
                    account_id: "acc123".into(),
                    bucket: "bkt-r2b-off".into(),
                    prefixo: "r2b".into(),
                    endpoint: None,
                    regiao: "auto".into(),
                }),
                cofre_ref: "cofre://R2_R2B_OFF".into(),
                somente_leitura: false,
                ativo: false,
                criado_por: "adm".into(),
            },
            agora_ms,
        )
        .await
        .unwrap();

    // -----------------------------------------------------------------
    // 1. Achado CRÍTICO (R2): rotas HTTP /nuvem/enviar e /nuvem/trazer aplicam
    //    PS-A6 (classificar_sensivel) para todos e PS-A7 (eh_execucao_automatica) para não-admin.
    // -----------------------------------------------------------------
    std::fs::create_dir_all(a.raiz_trabalho.join(".aws")).unwrap();
    std::fs::create_dir_all(a.raiz_trabalho.join(".claude/hooks")).unwrap();
    std::fs::create_dir_all(a.raiz_trabalho.join(".github/workflows")).unwrap();
    std::fs::write(a.raiz_trabalho.join("service-account.json"), b"{\"k\":1}").unwrap();
    std::fs::write(a.raiz_trabalho.join(".aws/credentials"), b"[default]\n").unwrap();
    std::fs::write(a.raiz_trabalho.join("auth.json"), b"{\"t\":1}").unwrap();
    std::fs::write(
        a.raiz_trabalho.join(".npmrc"),
        b"//registry/:_authToken=x\n",
    )
    .unwrap();
    std::fs::write(
        a.raiz_trabalho.join(".claude/settings.local.json"),
        b"{\"env\":{}}",
    )
    .unwrap();
    std::fs::write(a.raiz_trabalho.join("id_ed25519_work"), b"PRIVATE KEY").unwrap();
    std::fs::write(a.raiz_trabalho.join(".mcp.json"), b"{\"mcpServers\":{}}").unwrap();
    std::fs::write(a.raiz_trabalho.join(".claude/hooks/run.sh"), b"#!/bin/sh\n").unwrap();

    // PS-A6: bloqueado (403) para não-admin e para admin em /nuvem/enviar
    for (i, cam) in [
        "service-account.json",
        ".aws/credentials",
        "auth.json",
        ".npmrc",
        ".claude/settings.local.json",
        "id_ed25519_work",
    ]
    .iter()
    .enumerate()
    {
        let r = mudar(
            &a,
            TOK_ANA,
            "POST",
            &format!("{AREA}/nuvem/enviar"),
            Some(&format!("r2b-psa6-ana-{i}")),
            Some(&json!({
                "destino_id": dest_ok.id,
                "origem": "area",
                "caminho": cam,
                "liberar_local": true
            })),
        )
        .await;
        assert_eq!(
            r.status, 403,
            "PS-A6 em /nuvem/enviar (ana) para {cam}: {:?}",
            r.corpo
        );
        assert!(
            a.raiz_trabalho.join(cam).exists(),
            "{cam} não pode ser apagado"
        );
    }
    let r_adm_sens = mudar(
        &a,
        TOK_ADM,
        "POST",
        &format!("{AREA}/nuvem/enviar"),
        Some("r2b-psa6-adm"),
        Some(&json!({
            "destino_id": dest_ok.id,
            "origem": "area",
            "caminho": "service-account.json",
            "liberar_local": true
        })),
    )
    .await;
    assert_eq!(
        r_adm_sens.status, 403,
        "PS-A6 vale também para admin em /nuvem/enviar"
    );

    // PS-A7: bloqueado (403) para não-admin em /nuvem/enviar
    for (i, cam) in [".mcp.json", ".claude/hooks/run.sh"].iter().enumerate() {
        let r = mudar(
            &a,
            TOK_ANA,
            "POST",
            &format!("{AREA}/nuvem/enviar"),
            Some(&format!("r2b-psa7-ana-{i}")),
            Some(&json!({
                "destino_id": dest_ok.id,
                "origem": "area",
                "caminho": cam,
                "liberar_local": true
            })),
        )
        .await;
        assert_eq!(r.status, 403, "PS-A7 em /nuvem/enviar (ana) para {cam}");
        assert!(
            a.raiz_trabalho.join(cam).exists(),
            "{cam} preservado no disco"
        );
    }

    // PS-A6 e PS-A7 em /nuvem/trazer (mesmo com vínculo pré-existente no banco)
    for cam in [
        "service-account.json",
        ".mcp.json",
        ".github/workflows/ci.yml",
    ] {
        a.nucleo
            .nuvem_arquivos
            .salvar_vinculo(
                &EntradaVinculoNuvem {
                    origem: OrigemVinculo::Area,
                    area_id: "trabalho".into(),
                    caminho_rel: cam.into(),
                    drive_arquivo_id: None,
                    drive_versao: None,
                    destino_id: dest_ok.id.clone(),
                    chave_remota: format!("r2b/{cam}"),
                    id_remoto: None,
                    etag_remoto: None,
                    sha256: sha_zero.clone(),
                    md5: None,
                    tamanho_bytes: 16,
                    mime_seguro: "text/plain".into(),
                    mtime_ms: agora_ms,
                    estado_local: EstadoLocalVinculo::SomenteNuvem,
                    miniatura_chave: None,
                },
                agora_ms,
            )
            .await
            .unwrap();
        let r = mudar(
            &a,
            TOK_ANA,
            "POST",
            &format!("{AREA}/nuvem/trazer"),
            None,
            Some(&json!({ "caminho": cam })),
        )
        .await;
        assert_eq!(
            r.status, 403,
            "PS-A6/PS-A7 em /nuvem/trazer (ana) para {cam}"
        );
    }

    // -----------------------------------------------------------------
    // 2. Achado MÉDIO (R2): destino.ativo == false recusado ANTES do Cofre em
    //    baixar_pdf_nuvem_temporario (503), /nuvem/trazer (409), MCP nuvem_trazer (409),
    //    /nuvem/indexar (409) e /nuvem/enviar (409).
    // -----------------------------------------------------------------
    a.nucleo
        .nuvem_arquivos
        .salvar_vinculo(
            &EntradaVinculoNuvem {
                origem: OrigemVinculo::Area,
                area_id: "trabalho".into(),
                caminho_rel: "docs/inativo.pdf".into(),
                drive_arquivo_id: None,
                drive_versao: None,
                destino_id: dest_off.id.clone(),
                chave_remota: "r2b/docs/inativo.pdf".into(),
                id_remoto: None,
                etag_remoto: Some("\"off\"".into()),
                sha256: sha_zero.clone(),
                md5: None,
                tamanho_bytes: 128,
                mime_seguro: "application/pdf".into(),
                mtime_ms: agora_ms,
                estado_local: EstadoLocalVinculo::SomenteNuvem,
                miniatura_chave: None,
            },
            agora_ms,
        )
        .await
        .unwrap();

    let r_pdf_off = ler(
        &a,
        TOK_ANA,
        &format!("{AREA}/arquivos/pdf/meta?caminho=docs/inativo.pdf"),
    )
    .await;
    assert_eq!(
        r_pdf_off.status,
        503,
        "PDF em destino inativo deve retornar 503 nuvem.destino_indisponivel (sem abrir Cofre): {}",
        String::from_utf8_lossy(&r_pdf_off.corpo)
    );

    let r_tr_off = mudar(
        &a,
        TOK_ANA,
        "POST",
        &format!("{AREA}/nuvem/trazer"),
        None,
        Some(&json!({ "caminho": "docs/inativo.pdf" })),
    )
    .await;
    assert_eq!(
        r_tr_off.status, 409,
        "/nuvem/trazer em destino inativo -> 409"
    );

    let ch_ana = ChamadorArea::Conversa {
        pessoa: "ana".into(),
        papel_conta: PapelConta::Membro,
        area_id: "trabalho".into(),
    };
    let e_mcp_tr_off = servico::nuvem_rotas::executar_acao_mcp(
        &a.nucleo,
        &ch_ana,
        "ana",
        false,
        "trabalho",
        "nuvem_trazer",
        &json!({ "caminho": "docs/inativo.pdf" }),
        agora_ms,
    )
    .await
    .unwrap_err();
    assert_eq!(
        e_mcp_tr_off.status, 409,
        "MCP nuvem_trazer em destino inativo -> 409"
    );

    let r_idx_off = mudar(
        &a,
        TOK_ANA,
        "POST",
        &format!("{AREA}/nuvem/indexar"),
        None,
        Some(&json!({ "destino_id": dest_off.id })),
    )
    .await;
    assert_eq!(
        r_idx_off.status, 409,
        "/nuvem/indexar em destino inativo -> 409"
    );

    std::fs::write(a.raiz_trabalho.join("ok-off.txt"), b"oi").unwrap();
    let r_env_off = mudar(
        &a,
        TOK_ANA,
        "POST",
        &format!("{AREA}/nuvem/enviar"),
        Some("r2b-env-off"),
        Some(&json!({
            "destino_id": dest_off.id,
            "origem": "area",
            "caminho": "ok-off.txt",
            "liberar_local": false
        })),
    )
    .await;
    assert_eq!(
        r_env_off.status, 409,
        "/nuvem/enviar em destino inativo -> 409"
    );

    // -----------------------------------------------------------------
    // 3. Achado MÉDIO (R2): manutencao de políticas pula áreas arquivadas.
    // -----------------------------------------------------------------
    let raiz_leg = a.raiz_trabalho.parent().unwrap().join("area-legado");
    std::fs::create_dir_all(&raiz_leg).unwrap();
    std::fs::write(raiz_leg.join("antigo.bin"), b"dados-preservados").unwrap();
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, politica_acesso, arquivada, criado_em, atualizado_em) \
         VALUES ('legado', 'Legado', 'area-legado', 'todos_membros', 1, ?1, ?1)",
    )
    .bind(agora_ms)
    .execute(a.nucleo.pool_nucleo())
    .await
    .unwrap();
    let pol_leg = a
        .nucleo
        .nuvem_arquivos
        .salvar_politica(
            &EntradaPoliticaNuvem {
                id: Some("pol-legado".into()),
                area_id: "legado".into(),
                origem: OrigemVinculo::Area,
                prefixo_caminho: String::new(),
                destino_id: dest_ok.id.clone(),
                modo: ModoPolitica::Descarregar,
                dias_inativo: 0,
                tamanho_min_bytes: 1,
                habilitada: true,
                pausada: false,
                criado_por: "adm".into(),
            },
            agora_ms,
        )
        .await
        .unwrap();

    let metricas = servico::nuvem_rotas::manutencao(&a.srv, &a.nucleo, agora_ms + 600_000).await;
    assert!(
        !metricas
            .iter()
            .any(|(k, _)| k == "nuvem.politicas_disparadas"),
        "manutencao NÃO pode disparar política em área arquivada: {metricas:?}"
    );
    let pols_leg = a
        .nucleo
        .nuvem_arquivos
        .listar_politicas(Some("legado"))
        .await
        .unwrap();
    let pol_pos = pols_leg.iter().find(|p| p.id == pol_leg.id).unwrap();
    assert!(
        pol_pos.ultima_rodada_em.is_none(),
        "política em área arquivada não deve marcar rodada"
    );
    assert!(
        raiz_leg.join("antigo.bin").exists(),
        "arquivo local de área arquivada permanece intacto"
    );
}
