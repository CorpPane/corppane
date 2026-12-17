//! Testes integrados da crate `nucleo-nuvem-arquivos`:
//! - Repositório `sqlx` real sobre `nucleo.db` v92 (`abrir_conjunto_bancos`);
//! - Pastas virtuais, busca, resumo de uso e reconciliação de trabalhos órfãos;
//! - R2 AWS SigV4 (envio, descarregamento com trava de hash, proxy Range 206, trazer SHA-256, indexar);
//! - Google Drive v3 (OAuth2 refresh, upload resumível, Range 206, indexação recursiva);
//! - GitHub (Contents API, bloqueio de arquivo > 100 MiB / vídeo pesado, Release Asset, executor `orq-envio`).

use std::collections::BTreeMap;
use std::sync::Mutex;

use nucleo_fundacao::Recusa;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_nuvem_arquivos::dominio::{
    ConfigDestino, ConfigDestinoGithub, ConfigDestinoGoogleDrive, ConfigDestinoR2,
    EstadoLocalVinculo, EstadoTrabalhoNuvem, ModoAuthGoogleDrive, ModoDestinoGithub, ModoPolitica,
    OrigemVinculo, ProvedorNuvem, TipoTrabalhoNuvem, caminho_execucao_automatica_para_nuvem,
    caminho_sensivel_para_nuvem, sanitizar_erro, validar_tamanho_para_destino,
};
use nucleo_nuvem_arquivos::github::{
    ClienteGithub, CredenciaisGithub, ModoIntegracaoOrqEnvio, executar_orq_envio,
    executar_orq_envio_com_modo,
};
use nucleo_nuvem_arquivos::google_drive::CredenciaisGoogleDrive;
use nucleo_nuvem_arquivos::http_ssrf::{
    FutNuvem, RequisicaoNuvem, RespostaNuvem, TransporteNuvem, host_permitido,
};
use nucleo_nuvem_arquivos::motor::{
    CredencialProvedor, PedidoEnvioLocal, apagar_no_remoto, avaliar_politica_area,
    enviar_ou_descarregar, indexar_remoto, ler_faixa_remota, testar_destino, trazer_para_disco,
};
use nucleo_nuvem_arquivos::r2::{
    ClienteR2, CredenciaisR2, LIMIAR_MULTIPART, assinar_sigv4, sigv4_canonical_uri,
};
use nucleo_nuvem_arquivos::repositorio::{
    EntradaDestinoNuvem, EntradaPoliticaNuvem, EntradaTrabalhoNuvem, RepositorioNuvem,
};
use sha2::{Digest, Sha256};

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Transporte falso em memória para testes determinísticos sem rede.
struct TransporteFalso {
    respostas: Mutex<Vec<RespostaNuvem>>,
    recebidas: Mutex<Vec<(String, String, Vec<String>)>>,
}

impl TransporteFalso {
    fn com_respostas(resps: Vec<RespostaNuvem>) -> Self {
        Self {
            respostas: Mutex::new(resps),
            recebidas: Mutex::new(Vec::new()),
        }
    }

    fn ok_resp(status: u16, cab: &[(&str, &str)], corpo: &[u8]) -> RespostaNuvem {
        let mut cabecalhos = BTreeMap::new();
        for (k, v) in cab {
            cabecalhos.insert((*k).to_ascii_lowercase(), (*v).to_owned());
        }
        RespostaNuvem {
            status,
            cabecalhos,
            corpo: corpo.to_vec(),
        }
    }
}

impl TransporteNuvem for TransporteFalso {
    fn enviar<'a>(
        &'a self,
        req: RequisicaoNuvem,
        hosts_permitidos: &'a [&'a str],
    ) -> FutNuvem<'a, Result<RespostaNuvem, Recusa>> {
        Box::pin(async move {
            let parsed = url::Url::parse(&req.url)
                .map_err(|_| Recusa::entrada_invalida("url inválida no mock"))?;
            let host = parsed.host_str().unwrap_or("");
            if !host_permitido(host, hosts_permitidos) {
                return Err(Recusa::proibido("host fora da allowlist"));
            }
            if let Ok(mut g) = self.recebidas.lock() {
                let nomes_cab: Vec<String> = req
                    .cabecalhos
                    .iter()
                    .map(|(k, v)| format!("{k}: {}", v.as_str()))
                    .collect();
                g.push((req.metodo, req.url, nomes_cab));
            }
            let next = self
                .respostas
                .lock()
                .ok()
                .and_then(|mut v| {
                    if v.is_empty() {
                        None
                    } else {
                        Some(v.remove(0))
                    }
                })
                .ok_or_else(|| Recusa::indisponivel("fila de respostas mock esgotada"))?;
            Ok(next)
        })
    }
}

fn sha256_hex(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    hex::encode(h.finalize())
}

async fn preparar_banco(dir: &std::path::Path) -> Res<RepositorioNuvem> {
    let conj = abrir_conjunto_bancos(&dir.join("dados")).await?;
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, criado_em, atualizado_em) \
         VALUES ('trabalho', 'Trabalho', 'areas/trabalho', 1000, 1000)",
    )
    .execute(&conj.nucleo.pool)
    .await?;
    Ok(RepositorioNuvem::novo(conj.nucleo.pool))
}

/// Lyber 1214 #23: multipart que falha depois do CreateMultipartUpload (parte sem ETag, ou
/// Complete com erro de transporte) aborta o upload no R2, como os outros erros.
#[tokio::test]
async fn r2_multipart_com_falha_no_meio_aborta_o_upload() -> Res {
    let cfg = ConfigDestinoR2 {
        account_id: "acc123".into(),
        bucket: "so-conteudo".into(),
        prefixo: "arq".into(),
        endpoint: None,
        regiao: "auto".into(),
    };
    let cred = CredenciaisR2 {
        access_key_id: "id123".into(),
        secret_access_key: "sec123".into(),
    };
    let dados = vec![7u8; LIMIAR_MULTIPART + 1];
    let sha = sha256_hex(&dados);
    let ini = TransporteFalso::ok_resp(
        200,
        &[],
        b"<InitiateMultipartUploadResult><UploadId>up-1</UploadId></InitiateMultipartUploadResult>",
    );
    let com_etag = || TransporteFalso::ok_resp(200, &[("etag", "\"e\"")], b"");

    // (a) Parte sem ETag.
    let t = TransporteFalso::com_respostas(vec![
        ini.clone(),
        TransporteFalso::ok_resp(200, &[], b""),
        TransporteFalso::ok_resp(204, &[], b""),
    ]);
    let r = ClienteR2::novo(&cfg, &cred, &t)
        .enviar_bytes("x/grande.bin", &dados, "application/octet-stream", &sha)
        .await;
    assert!(r.is_err(), "parte sem ETag tem de falhar");
    let metodos: Vec<String> = t
        .recebidas
        .lock()
        .map_err(|_| "trava")?
        .iter()
        .map(|(m, _, _)| m.clone())
        .collect();
    assert_eq!(metodos, ["POST", "PUT", "DELETE"], "sem ETag: aborta");

    // (b) Complete com erro de transporte (a fila do mock acaba no Complete).
    let t = TransporteFalso::com_respostas(vec![ini, com_etag(), com_etag()]);
    let r = ClienteR2::novo(&cfg, &cred, &t)
        .enviar_bytes("x/grande.bin", &dados, "application/octet-stream", &sha)
        .await;
    assert!(r.is_err(), "Complete sem resposta tem de falhar");
    let metodos: Vec<String> = t
        .recebidas
        .lock()
        .map_err(|_| "trava")?
        .iter()
        .map(|(m, _, _)| m.clone())
        .collect();
    assert_eq!(
        metodos,
        ["POST", "PUT", "PUT", "POST", "DELETE"],
        "Complete com erro de transporte: aborta"
    );
    Ok(())
}

#[test]
fn sigv4_host_allowlist_e_limites_github() -> Res {
    assert!(host_permitido(
        "acc123.r2.cloudflarestorage.com",
        &["*.r2.cloudflarestorage.com"]
    ));
    assert!(!host_permitido(
        "r2.cloudflarestorage.com.evil.test",
        &["*.r2.cloudflarestorage.com"]
    ));

    let cred = CredenciaisR2 {
        access_key_id: "AKIAEXEMPLO".into(),
        secret_access_key: "segredo-super-secreto".into(),
    };
    let dt = time::OffsetDateTime::from_unix_timestamp(1_733_800_000)?;
    let hdrs = assinar_sigv4(
        "GET",
        "https://acc123.r2.cloudflarestorage.com/midia/videos/a%20b.mp4?list-type=2",
        "auto",
        &cred,
        &[],
        &sha256_hex(b""),
        dt,
    )?;
    let auth = hdrs
        .iter()
        .find(|(k, _)| k == "authorization")
        .map(|(_, v)| v.as_str().to_owned())
        .ok_or("sem authorization")?;
    assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAEXEMPLO/"));
    assert!(auth.contains("/auto/s3/aws4_request"));

    // Máscara de erro não vaza segredo
    let m = sanitizar_erro(
        "falha com segredo-super-secreto na resposta",
        &["segredo-super-secreto"],
    );
    assert!(!m.contains("segredo-super-secreto"));
    assert!(m.contains("***"));

    // GitHub recusa > 100 MiB e vídeo > 25 MiB em RepoArquivos
    let gh_repo = ConfigDestino::Github(ConfigDestinoGithub {
        owner: "org".into(),
        repo: "docs".into(),
        ramo: "main".into(),
        prefixo: String::new(),
        modo: ModoDestinoGithub::RepoArquivos,
        release_tag: None,
    });
    assert!(
        validar_tamanho_para_destino(&gh_repo, 101 * 1024 * 1024, "application/octet-stream")
            .is_err()
    );
    assert!(validar_tamanho_para_destino(&gh_repo, 30 * 1024 * 1024, "video/mp4").is_err());
    assert!(validar_tamanho_para_destino(&gh_repo, 2 * 1024 * 1024, "text/markdown").is_ok());
    Ok(())
}

#[tokio::test]
async fn fluxo_r2_completo_enviar_descarregar_range_trazer_e_pastas_virtuais() -> Res {
    let tmp = tempfile::tempdir()?;
    let repo = preparar_banco(tmp.path()).await?;

    let dest = repo
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "r2-videos".into(),
                area_id: Some("trabalho".into()),
                nome: "R2 Vídeos".into(),
                config: ConfigDestino::R2(ConfigDestinoR2 {
                    account_id: "acc123".into(),
                    bucket: "so-conteudo".into(),
                    prefixo: "arq".into(),
                    endpoint: None,
                    regiao: "auto".into(),
                }),
                cofre_ref: "cofre://r2_videos".into(),
                somente_leitura: false,
                ativo: true,
                criado_por: "ana".into(),
            },
            10_000,
        )
        .await?;
    // Visão pública jamais expõe cofre_ref
    let vis = dest.visao_publica().to_string();
    assert!(!vis.contains("cofre://"));

    let cred = CredencialProvedor::R2(CredenciaisR2 {
        access_key_id: "id123".into(),
        secret_access_key: "sec123".into(),
    });

    // 1. Testar conexão (HeadBucket 200)
    let tr_teste = TransporteFalso::com_respostas(vec![TransporteFalso::ok_resp(200, &[], b"")]);
    testar_destino(&repo, &dest, &cred, &tr_teste, 10_100).await?;

    // 2. Criar arquivo local e descarregar (PutObject + HeadObject conferindo tamanho e sha256)
    let area_dir = tmp.path().join("area");
    let arq_path = area_dir.join("conteudo/videos/vsl-1/clip.mp4");
    std::fs::create_dir_all(arq_path.parent().ok_or("pai")?)?;
    let payload = b"0123456789abcdefghijklmnopqrstuvwxyzVIDEO_DATA_OK";
    std::fs::write(&arq_path, payload)?;
    let sha = sha256_hex(payload);

    // 2a. Falha de hash no HeadObject NÃO pode apagar o arquivo local!
    let tr_hash_ruim = TransporteFalso::com_respostas(vec![
        TransporteFalso::ok_resp(200, &[("etag", "\"e1\"")], b""),
        TransporteFalso::ok_resp(
            200,
            &[
                ("content-length", &payload.len().to_string()),
                ("x-amz-meta-sha256", &"f".repeat(64)),
            ],
            b"",
        ),
    ]);
    let falha = enviar_ou_descarregar(
        &repo,
        &dest,
        &cred,
        &tr_hash_ruim,
        &PedidoEnvioLocal {
            origem: OrigemVinculo::Area,
            area_id: "trabalho",
            caminho_rel: "conteudo/videos/vsl-1/clip.mp4",
            raiz_confinamento: &area_dir,
            drive_arquivo_id: None,
            drive_versao: None,
            mime_seguro: "video/mp4",
            miniatura_chave: None,
            liberar_local: true,
            agora_ms: 10_200,
        },
    )
    .await;
    assert!(falha.is_err());
    assert!(
        arq_path.exists(),
        "arquivo local deve ficar intacto quando hash diverge"
    );

    // 2b. Descarregamento com HeadObject válido libera o disco e mantém vínculo somente_nuvem
    let tr_ok = TransporteFalso::com_respostas(vec![
        TransporteFalso::ok_resp(200, &[("etag", "\"e1\"")], b""),
        TransporteFalso::ok_resp(
            200,
            &[
                ("content-length", &payload.len().to_string()),
                ("etag", "\"e1\""),
                ("x-amz-meta-sha256", &sha),
            ],
            b"",
        ),
    ]);
    let vinc = enviar_ou_descarregar(
        &repo,
        &dest,
        &cred,
        &tr_ok,
        &PedidoEnvioLocal {
            origem: OrigemVinculo::Area,
            area_id: "trabalho",
            caminho_rel: "conteudo/videos/vsl-1/clip.mp4",
            raiz_confinamento: &area_dir,
            drive_arquivo_id: None,
            drive_versao: None,
            mime_seguro: "video/mp4",
            miniatura_chave: None,
            liberar_local: true,
            agora_ms: 10_300,
        },
    )
    .await?;
    assert!(
        !arq_path.exists(),
        "cópia local deve ser liberada após conferência"
    );
    assert_eq!(vinc.estado_local, EstadoLocalVinculo::SomenteNuvem);
    assert_eq!(
        vinc.chave_remota,
        "arq/areas/trabalho/conteudo/videos/vsl-1/clip.mp4"
    );

    // 3. Pastas virtuais + listagem na pasta + busca + uso
    let raiz = repo
        .listar_pasta_e_virtuais(OrigemVinculo::Area, "trabalho", "")
        .await?;
    assert_eq!(raiz.pastas_virtuais.len(), 1);
    assert_eq!(raiz.pastas_virtuais[0].nome, "conteudo");
    assert_eq!(raiz.pastas_virtuais[0].itens_nuvem, 1);

    let pasta_vsl = repo
        .listar_pasta_e_virtuais(OrigemVinculo::Area, "trabalho", "conteudo/videos/vsl-1")
        .await?;
    assert_eq!(pasta_vsl.arquivos.len(), 1);
    assert_eq!(pasta_vsl.arquivos[0].1.provedor, ProvedorNuvem::R2);

    let uso = repo
        .uso_nuvem_area("trabalho", Some(OrigemVinculo::Area))
        .await?;
    assert_eq!(uso.somente_nuvem_arquivos, 1);
    assert_eq!(uso.somente_nuvem_bytes, payload.len() as u64);

    // 4. Proxy Range 206 (visualização de vídeo sem gravar no disco)
    let tr_range = TransporteFalso::com_respostas(vec![TransporteFalso::ok_resp(
        206,
        &[("content-range", &format!("bytes 10-19/{}", payload.len()))],
        &payload[10..20],
    )]);
    let faixa = ler_faixa_remota(&dest, &vinc, &cred, &tr_range, 10, 19).await?;
    assert_eq!(faixa.status, 206);
    assert_eq!(faixa.bytes, &payload[10..20]);
    assert!(!arq_path.exists());

    // 5. Trazer de volta para o disco com conferência SHA-256
    let tr_trazer = TransporteFalso::com_respostas(vec![TransporteFalso::ok_resp(
        206,
        &[(
            "content-range",
            &format!("bytes 0-{}/{}", payload.len() - 1, payload.len()),
        )],
        payload,
    )]);
    let hidratado =
        trazer_para_disco(&repo, &dest, &vinc, &cred, &tr_trazer, &area_dir, 10_400).await?;
    assert_eq!(hidratado.estado_local, EstadoLocalVinculo::LocalENuvem);
    assert_eq!(std::fs::read(&arq_path)?, payload);

    // 6. Indexar objetos já existentes no bucket sem baixar bytes
    let xml_list = r#"<?xml version="1.0" encoding="UTF-8"?>
    <ListBucketResult>
      <IsTruncated>false</IsTruncated>
      <Contents>
        <Key>arq/conteudo/videos/antigo/demo.mp4</Key>
        <Size>999999</Size>
        <ETag>"abcd1234"</ETag>
        <LastModified>2026-12-01T12:00:00.000Z</LastModified>
      </Contents>
    </ListBucketResult>"#;
    let tr_idx = TransporteFalso::com_respostas(vec![TransporteFalso::ok_resp(
        200,
        &[("content-type", "application/xml")],
        xml_list.as_bytes(),
    )]);
    let idx = indexar_remoto(
        &repo,
        &dest,
        &cred,
        &tr_idx,
        "trabalho",
        Some(&area_dir),
        "",
        100,
        10_500,
    )
    .await?;
    assert_eq!(idx.vinculados, 1);
    let vinc_antigo = repo
        .obter_vinculo_area("trabalho", "conteudo/videos/antigo/demo.mp4")
        .await?
        .ok_or("vínculo indexado ausente")?;
    assert_eq!(vinc_antigo.estado_local, EstadoLocalVinculo::SomenteNuvem);
    assert_eq!(vinc_antigo.mime_seguro, "video/mp4");

    // 7. Apagar no remoto remove no provedor e no banco
    let tr_del = TransporteFalso::com_respostas(vec![TransporteFalso::ok_resp(204, &[], b"")]);
    apagar_no_remoto(&repo, &dest, &vinc_antigo, &cred, &tr_del).await?;
    assert!(
        repo.obter_vinculo_area("trabalho", "conteudo/videos/antigo/demo.mp4")
            .await?
            .is_none()
    );
    Ok(())
}

#[tokio::test]
async fn fluxo_google_drive_indexacao_e_range() -> Res {
    let tmp = tempfile::tempdir()?;
    let repo = preparar_banco(tmp.path()).await?;

    let dest = repo
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "gdrive-time".into(),
                area_id: Some("trabalho".into()),
                nome: "Google Drive Time".into(),
                config: ConfigDestino::GoogleDrive(ConfigDestinoGoogleDrive {
                    modo_auth: ModoAuthGoogleDrive::Oauth2Refresh,
                    pasta_raiz_id: "root".into(),
                    drive_compartilhado_id: None,
                    prefixo: String::new(),
                }),
                cofre_ref: "cofre://gdrive_time".into(),
                somente_leitura: false,
                ativo: true,
                criado_por: "ana".into(),
            },
            20_000,
        )
        .await?;
    let cred = CredencialProvedor::GoogleDrive(CredenciaisGoogleDrive::Oauth2Refresh {
        client_id: "cid".into(),
        client_secret: "csec".into(),
        refresh_token: "rtok".into(),
    });

    // OAuth token + files.list raiz (1 pasta) + files.list subpasta (1 vídeo)
    let tr_idx = TransporteFalso::com_respostas(vec![
        TransporteFalso::ok_resp(200, &[], br#"{"access_token":"tok-1","expires_in":3600}"#),
        TransporteFalso::ok_resp(
            200,
            &[],
            br#"{"files":[{"id":"fld1","name":"reels","mimeType":"application/vnd.google-apps.folder"}]}"#,
        ),
        TransporteFalso::ok_resp(
            200,
            &[],
            br#"{"files":[{"id":"file99","name":"meme.mp4","mimeType":"video/mp4","size":"5000","md5Checksum":"0123456789abcdef0123456789abcdef","modifiedTime":"2026-12-08T10:00:00Z"}]}"#,
        ),
    ]);
    let res = indexar_remoto(
        &repo, &dest, &cred, &tr_idx, "trabalho", None, "", 100, 20_100,
    )
    .await?;
    assert_eq!(res.vinculados, 1);

    let vinc = repo
        .obter_vinculo_area("trabalho", "reels/meme.mp4")
        .await?
        .ok_or("vínculo drive ausente")?;
    assert_eq!(vinc.id_remoto.as_deref(), Some("file99"));

    // Proxy Range 206 no Google Drive
    let tr_range = TransporteFalso::com_respostas(vec![
        TransporteFalso::ok_resp(200, &[], br#"{"access_token":"tok-2","expires_in":3600}"#),
        TransporteFalso::ok_resp(206, &[("content-range", "bytes 0-3/5000")], b"ftyp"),
    ]);
    let f = ler_faixa_remota(&dest, &vinc, &cred, &tr_range, 0, 3).await?;
    assert_eq!(f.status, 206);
    assert_eq!(f.bytes, b"ftyp");
    Ok(())
}

#[tokio::test]
async fn politicas_trabalhos_orfaos_e_orq_envio_git() -> Res {
    let tmp = tempfile::tempdir()?;
    let repo = preparar_banco(tmp.path()).await?;

    let dest = repo
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "gh-docs".into(),
                area_id: Some("trabalho".into()),
                nome: "GitHub Docs".into(),
                config: ConfigDestino::Github(ConfigDestinoGithub {
                    owner: "acme".into(),
                    repo: "docs".into(),
                    ramo: "main".into(),
                    prefixo: String::new(),
                    modo: ModoDestinoGithub::GitSync,
                    release_tag: None,
                }),
                cofre_ref: "cofre://gh_docs".into(),
                somente_leitura: false,
                ativo: true,
                criado_por: "ana".into(),
            },
            30_000,
        )
        .await?;

    // Política opt-in nasce desligada e pode ser atualizada
    let pol = repo
        .salvar_politica(
            &EntradaPoliticaNuvem {
                id: None,
                area_id: "trabalho".into(),
                origem: OrigemVinculo::Area,
                prefixo_caminho: "conteudo/videos".into(),
                destino_id: dest.id.clone(),
                modo: ModoPolitica::Descarregar,
                dias_inativo: 7,
                tamanho_min_bytes: 1024,
                habilitada: false,
                pausada: false,
                criado_por: "ana".into(),
            },
            30_100,
        )
        .await?;
    assert!(!pol.habilitada);
    assert_eq!(repo.listar_politicas(Some("trabalho")).await?.len(), 1);

    // Trabalho durável + reconciliação de órfão
    let trab = repo
        .criar_trabalho(
            &EntradaTrabalhoNuvem {
                tipo: TipoTrabalhoNuvem::Enviar,
                area_id: "trabalho".into(),
                destino_id: dest.id.clone(),
                origem: OrigemVinculo::Area,
                caminho_rel: "notas.md".into(),
                vinculo_id: None,
                bytes_total: 100,
                arquivos_total: 1,
                pedido_por: "ana".into(),
            },
            30_200,
        )
        .await?;
    assert!(
        repo.iniciar_trabalho_cas(&trab.id, "tok-r1", 30_200)
            .await?
    );
    assert!(
        !repo
            .iniciar_trabalho_cas(&trab.id, "tok-r2", 30_250)
            .await?
    );
    let rec = repo
        .reconciliar_trabalhos_orfaos(30_200 + 20 * 60_000, 15 * 60_000)
        .await?;
    assert_eq!(rec, 1);
    let t_fim = repo.obter_trabalho(&trab.id).await?.ok_or("trabalho")?;
    assert_eq!(t_fim.estado, EstadoTrabalhoNuvem::Erro);

    // Executor orq-envio em repositório git real: bloqueia .env e aceita arquivo estável
    let git_dir = tmp.path().join("repo-git");
    std::fs::create_dir_all(&git_dir)?;
    let init = std::process::Command::new("git")
        .current_dir(&git_dir)
        .args(["init", "-b", "main"])
        .output()?;
    assert!(init.status.success());
    std::fs::write(git_dir.join(".env"), "SECRET=123\n")?;
    let bloq = executar_orq_envio(&git_dir, "", "main", None, 2_000_000_000).await;
    assert!(bloq.is_err());
    std::fs::remove_file(git_dir.join(".env"))?;
    std::fs::write(git_dir.join("README.md"), "# ok\n")?;
    // mtime atual vs agora_s no futuro (+300 s) -> arquivo estável vai para o commit!
    let agora_futuro = time::OffsetDateTime::now_utc().unix_timestamp() + 300;
    let ok = executar_orq_envio(&git_dir, "", "main", None, agora_futuro).await?;
    assert!(ok.commit_sha.is_some());
    assert_eq!(ok.arquivos_enviados, vec!["README.md".to_owned()]);
    assert!(!ok.enviado_ao_remoto);

    // Credencial Github crua no Cofre também funciona
    let _ = CredenciaisGithub {
        token: "ghp_teste".into(),
    };

    // Política automática opt-in (F4): pula arquivo novo/sensível e descarrega arquivo antigo elegível
    let dest_r2 = repo
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "dst-r2-pol".into(),
                nome: "R2 Política".into(),
                area_id: Some("trabalho".into()),
                cofre_ref: "cofre://r2-pol".into(),
                config: ConfigDestino::R2(ConfigDestinoR2 {
                    account_id: "acc1".into(),
                    bucket: "bkt-pol".into(),
                    prefixo: "arq".into(),
                    endpoint: None,
                    regiao: "auto".into(),
                }),
                somente_leitura: false,
                ativo: true,
                criado_por: "leo".into(),
            },
            1_700_000_000_000,
        )
        .await?;
    let pol_auto = repo
        .salvar_politica(
            &EntradaPoliticaNuvem {
                id: None,
                area_id: "trabalho".into(),
                origem: OrigemVinculo::Area,
                prefixo_caminho: "videos".into(),
                destino_id: dest_r2.id.clone(),
                modo: ModoPolitica::Descarregar,
                dias_inativo: 1,
                tamanho_min_bytes: 10,
                habilitada: true,
                pausada: false,
                criado_por: "leo".into(),
            },
            1_700_000_000_000,
        )
        .await?;
    let area_pol = tmp.path().join("area-pol");
    std::fs::create_dir_all(area_pol.join("videos"))?;
    let arq_elegivel = area_pol.join("videos/velho.mp4");
    let dados_elegivel = vec![0x42u8; 64];
    std::fs::write(&arq_elegivel, &dados_elegivel)?;
    std::fs::write(area_pol.join("videos/.env"), "SECRET=1\n")?;
    std::fs::write(area_pol.join("videos/peq.mp4"), b"123")?;
    let sha_elegivel = sha256_hex(&dados_elegivel);
    let t_r2 = TransporteFalso::com_respostas(vec![
        TransporteFalso::ok_resp(200, &[("etag", "\"e-pol\"")], b""),
        TransporteFalso::ok_resp(
            200,
            &[
                ("content-length", &dados_elegivel.len().to_string()),
                ("x-amz-meta-sha256", &sha_elegivel),
            ],
            b"",
        ),
    ]);
    let cred_r2 = CredencialProvedor::R2(CredenciaisR2 {
        access_key_id: "AKIA".into(),
        secret_access_key: "SECRET".into(),
    });
    // Simula agora = agora_real + 2 dias para tornar velho.mp4 elegível (> 1 dia inativo)
    let agora_2d_ms = (time::OffsetDateTime::now_utc().unix_timestamp() + 2 * 86_400) * 1000;
    let res_pol = avaliar_politica_area(
        &repo,
        &pol_auto,
        &dest_r2,
        &cred_r2,
        &t_r2,
        &area_pol,
        10,
        agora_2d_ms,
    )
    .await?;
    assert_eq!(res_pol.processados, 1);
    assert!(res_pol.pulados >= 2);
    assert!(
        !arq_elegivel.exists(),
        "arquivo antigo deve ser liberado do disco"
    );
    let v_pol = repo
        .obter_vinculo_area("trabalho", "videos/velho.mp4")
        .await?
        .ok_or("vínculo criado pela política")?;
    assert_eq!(v_pol.estado_local, EstadoLocalVinculo::SomenteNuvem);
    Ok(())
}

#[tokio::test]
async fn regressao_r1_sigv4_symlink_cascade_drive_prefixo_sha_e_github() -> Res {
    // #5: sigv4_canonical_uri não duplica %20 -> %2520 em caminhos com espaço/acento
    assert_eq!(
        sigv4_canonical_uri("/bkt/videos/aula%2001.mp4"),
        "/bkt/videos/aula%2001.mp4"
    );
    assert_eq!(
        sigv4_canonical_uri("/bkt/docs/relat%C3%B3rio.pdf"),
        "/bkt/docs/relat%C3%B3rio.pdf"
    );
    let cred_sig = CredenciaisR2 {
        access_key_id: "AKIA".into(),
        secret_access_key: "SECRET".into(),
    };
    let dt = time::OffsetDateTime::from_unix_timestamp(1_733_800_000)?;
    let h1 = assinar_sigv4(
        "GET",
        "https://acc.r2.cloudflarestorage.com/bkt/videos/aula%2001.mp4",
        "auto",
        &cred_sig,
        &[],
        &sha256_hex(b""),
        dt,
    )?;
    let h2 = assinar_sigv4(
        "GET",
        "https://acc.r2.cloudflarestorage.com/bkt/videos/aula 01.mp4",
        "auto",
        &cred_sig,
        &[],
        &sha256_hex(b""),
        dt,
    )?;
    assert_eq!(
        h1, h2,
        "SigV4 deve produzir assinatura idêntica sem dupla codificação"
    );

    let tmp = tempfile::tempdir()?;
    let repo = preparar_banco(tmp.path()).await?;

    // #2: symlink em enviar_ou_descarregar e trazer_para_disco é recusado pelo kernel (openat2)
    let fora = tmp.path().join("segredo-fora.txt");
    std::fs::write(&fora, b"SEGREDO_FORA_DA_AREA")?;
    let area_dir = tmp.path().join("area-sym");
    std::fs::create_dir_all(area_dir.join("docs"))?;
    std::os::unix::fs::symlink(&fora, area_dir.join("docs/info.txt"))?;
    let fora_dir = tmp.path().join("dir-externo");
    std::fs::create_dir_all(&fora_dir)?;
    std::os::unix::fs::symlink(&fora_dir, area_dir.join("sub"))?;

    let dest_r2 = repo
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "dst-sym".into(),
                area_id: Some("trabalho".into()),
                nome: "R2 Sym".into(),
                config: ConfigDestino::R2(ConfigDestinoR2 {
                    account_id: "acc1".into(),
                    bucket: "bkt-sym".into(),
                    prefixo: "p".into(),
                    endpoint: None,
                    regiao: "auto".into(),
                }),
                cofre_ref: "cofre://R2_SYM".into(),
                somente_leitura: false,
                ativo: true,
                criado_por: "ana".into(),
            },
            40_000,
        )
        .await?;
    let cred_r2 = CredencialProvedor::R2(cred_sig);
    let tr_vazio = TransporteFalso::com_respostas(vec![]);
    let err_env = enviar_ou_descarregar(
        &repo,
        &dest_r2,
        &cred_r2,
        &tr_vazio,
        &PedidoEnvioLocal {
            origem: OrigemVinculo::Area,
            area_id: "trabalho",
            caminho_rel: "docs/info.txt",
            raiz_confinamento: &area_dir,
            drive_arquivo_id: None,
            drive_versao: None,
            mime_seguro: "text/plain",
            miniatura_chave: None,
            liberar_local: false,
            agora_ms: 40_100,
        },
    )
    .await;
    let Err(e_env) = err_env else {
        return Err("symlink em enviar_ou_descarregar deveria falhar".into());
    };
    assert_eq!(e_env.status, 403);

    // trazer_para_disco em pasta symlink (`sub/arquivo.txt`) deve recusar com 403 sem escrever fora
    let vinc_sub = repo
        .salvar_vinculo(
            &nucleo_nuvem_arquivos::repositorio::EntradaVinculoNuvem {
                origem: OrigemVinculo::Area,
                area_id: "trabalho".into(),
                caminho_rel: "sub/arquivo.txt".into(),
                drive_arquivo_id: None,
                drive_versao: None,
                destino_id: dest_r2.id.clone(),
                chave_remota: "p/sub/arquivo.txt".into(),
                id_remoto: None,
                etag_remoto: Some("\"e\"".into()),
                sha256: sha256_hex(b"oi"),
                md5: None,
                tamanho_bytes: 2,
                mime_seguro: "text/plain".into(),
                mtime_ms: 40_100,
                estado_local: EstadoLocalVinculo::SomenteNuvem,
                miniatura_chave: None,
            },
            40_100,
        )
        .await?;
    let err_tr = trazer_para_disco(
        &repo, &dest_r2, &vinc_sub, &cred_r2, &tr_vazio, &area_dir, 40_200,
    )
    .await;
    let Err(e_tr) = err_tr else {
        return Err("symlink em trazer_para_disco deveria falhar".into());
    };
    assert_eq!(e_tr.status, 403);
    assert!(!fora_dir.join("arquivo.txt").exists());

    // #14: indexar_remoto preserva sha256 real já gravado em vez de sobrescrever com 64 zeros
    let sha_real = vinc_sub.sha256.clone();
    let xml_same = r#"<?xml version="1.0" encoding="UTF-8"?>
    <ListBucketResult><IsTruncated>false</IsTruncated>
      <Contents><Key>p/sub/arquivo.txt</Key><Size>2</Size><ETag>"e"</ETag></Contents>
    </ListBucketResult>"#;
    let tr_idx = TransporteFalso::com_respostas(vec![TransporteFalso::ok_resp(
        200,
        &[("content-type", "application/xml")],
        xml_same.as_bytes(),
    )]);
    indexar_remoto(
        &repo, &dest_r2, &cred_r2, &tr_idx, "trabalho", None, "", 50, 40_300,
    )
    .await?;
    let vinc_pos = repo
        .obter_vinculo_area("trabalho", "sub/arquivo.txt")
        .await?
        .ok_or("vínculo sumiu")?;
    assert_eq!(
        vinc_pos.sha256, sha_real,
        "indexar_remoto deve preservar sha256 real"
    );

    // #6: remover_destino funciona após desvinculação mesmo com trabalhos históricos (ON DELETE CASCADE)
    repo.remover_vinculo(&vinc_sub.id).await?;
    let trb_hist = repo
        .criar_trabalho(
            &EntradaTrabalhoNuvem {
                tipo: TipoTrabalhoNuvem::Enviar,
                area_id: "trabalho".into(),
                destino_id: dest_r2.id.clone(),
                origem: OrigemVinculo::Area,
                caminho_rel: "x.txt".into(),
                vinculo_id: None,
                bytes_total: 2,
                arquivos_total: 1,
                pedido_por: "ana".into(),
            },
            40_400,
        )
        .await?;
    assert!(
        repo.iniciar_trabalho_cas(&trb_hist.id, "t1", 40_400)
            .await?
    );
    repo.finalizar_trabalho(
        &trb_hist.id,
        "t1",
        EstadoTrabalhoNuvem::Concluido,
        2,
        1,
        None,
        40_450,
    )
    .await?;
    repo.remover_destino(&dest_r2.id).await?;
    assert!(repo.obter_destino(&dest_r2.id).await?.is_none());

    // #11: Google Drive indexar_remoto filtra por prefixo_busca e remove c.prefixo
    let dest_gd = repo
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "dst-gd-pref".into(),
                area_id: Some("trabalho".into()),
                nome: "Drive Prefixo".into(),
                config: ConfigDestino::GoogleDrive(ConfigDestinoGoogleDrive {
                    modo_auth: ModoAuthGoogleDrive::Oauth2Refresh,
                    pasta_raiz_id: "root".into(),
                    drive_compartilhado_id: None,
                    prefixo: "area1".into(),
                }),
                cofre_ref: "cofre://GD_PREF".into(),
                somente_leitura: false,
                ativo: true,
                criado_por: "ana".into(),
            },
            41_000,
        )
        .await?;
    let cred_gd = CredencialProvedor::GoogleDrive(CredenciaisGoogleDrive::Oauth2Refresh {
        client_id: "c".into(),
        client_secret: "s".into(),
        refresh_token: "r".into(),
    });
    let tr_gd = TransporteFalso::com_respostas(vec![
        TransporteFalso::ok_resp(200, &[], br#"{"access_token":"tk","expires_in":3600}"#),
        TransporteFalso::ok_resp(
            200,
            &[],
            br#"{"files":[{"id":"f_a1","name":"area1","mimeType":"application/vnd.google-apps.folder"},{"id":"f_outro","name":"fora.txt","mimeType":"text/plain","size":"5"}]}"#,
        ),
        TransporteFalso::ok_resp(
            200,
            &[],
            br#"{"files":[{"id":"f_doc","name":"doc.pdf","mimeType":"application/pdf","size":"120"}]}"#,
        ),
    ]);
    let r_gd = indexar_remoto(
        &repo, &dest_gd, &cred_gd, &tr_gd, "trabalho", None, "", 50, 41_100,
    )
    .await?;
    assert_eq!(r_gd.vinculados, 1);
    let v_gd = repo
        .obter_vinculo_area("trabalho", "doc.pdf")
        .await?
        .ok_or("doc.pdf deve ter prefixo area1 removido")?;
    assert_eq!(v_gd.chave_remota, "area1/doc.pdf");
    assert!(
        repo.obter_vinculo_area("trabalho", "fora.txt")
            .await?
            .is_none()
    );

    // #12: GitHub RepoArquivos fatia resposta 200 mesmo quando inicio == 0
    let gh_cfg = ConfigDestinoGithub {
        owner: "acme".into(),
        repo: "docs".into(),
        ramo: "main".into(),
        prefixo: String::new(),
        modo: ModoDestinoGithub::RepoArquivos,
        release_tag: None,
    };
    let gh_cred = CredenciaisGithub {
        token: "ghp_demo".into(),
    };
    let tr_gh =
        TransporteFalso::com_respostas(vec![TransporteFalso::ok_resp(200, &[], b"0123456789")]);
    let cli_gh = ClienteGithub::novo(&gh_cfg, &gh_cred, &tr_gh);
    let fx = cli_gh.ler_faixa("arq.bin", None, 0, 3).await?;
    assert_eq!(fx.status, 206);
    assert_eq!(fx.bytes, b"0123");
    assert_eq!(fx.content_range.as_deref(), Some("bytes 0-3/10"));

    // #10: orq-envio com pasta nova contendo .env (bloqueado graças a -uall) + rename limpo
    let git_dir = tmp.path().join("repo-uall");
    std::fs::create_dir_all(git_dir.join("nova"))?;
    let init = std::process::Command::new("git")
        .current_dir(&git_dir)
        .args(["init", "-b", "main"])
        .output()?;
    assert!(init.status.success());
    std::fs::write(git_dir.join("nova/.env"), "TOKEN=secreto\n")?;
    let bloq_sub = executar_orq_envio(&git_dir, "", "main", None, 2_000_000_000).await;
    assert!(
        bloq_sub.is_err(),
        "pasta não rastreada com nova/.env deve ser bloqueada por -uall"
    );
    std::fs::remove_file(git_dir.join("nova/.env"))?;
    std::fs::write(git_dir.join("nova/a.txt"), "oi\n")?;
    let fut = time::OffsetDateTime::now_utc().unix_timestamp() + 300;
    let r1 = executar_orq_envio(&git_dir, "", "main", None, fut).await?;
    assert!(r1.commit_sha.is_some());
    // Renomeia com git mv e confirma que orq-envio trata os 2 registros NUL sem falhar
    let mv = std::process::Command::new("git")
        .current_dir(&git_dir)
        .args(["mv", "nova/a.txt", "nova/b.txt"])
        .output()?;
    assert!(mv.status.success());
    let r2 = executar_orq_envio(&git_dir, "", "main", None, fut + 300).await?;
    assert!(r2.commit_sha.is_some());
    assert_eq!(r2.arquivos_enviados, vec!["nova/b.txt".to_owned()]);
    Ok(())
}

/// Servidor HTTP/1.1 mínimo em memória sobre `git-http-backend` para testar `fetch`, `ff_only`,
/// `rebase` (limpo e com conflito + `--abort`), redação de PAT Base64 e `http.followRedirects=false`
/// sem abrir rede externa nem liberar `protocol.file.allow`.
async fn subir_servidor_git_http(
    raiz_repos: std::path::PathBuf,
    modo_extra: Option<&'static str>,
) -> Res<(String, tokio::task::JoinHandle<()>)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let url_base = format!("http://{addr}/remoto.git");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let raiz = raiz_repos.clone();
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 4096];
                let fim_cab = loop {
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p;
                    }
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                };
                let cab_txt = String::from_utf8_lossy(&buf[..fim_cab]).into_owned();
                let mut linhas = cab_txt.split("\r\n");
                let Some(primeira) = linhas.next() else {
                    return;
                };
                let mut partes = primeira.split_whitespace();
                let metodo = partes.next().unwrap_or("GET").to_owned();
                let alvo = partes.next().unwrap_or("/").to_owned();
                let mut cl: Option<usize> = None;
                let mut chunked = false;
                let mut expect_100 = false;
                let mut content_type = String::new();
                let mut content_encoding = String::new();
                let mut auth_hdr = String::new();
                for l in linhas {
                    if let Some((k, v)) = l.split_once(':') {
                        let kl = k.trim().to_ascii_lowercase();
                        let vt = v.trim();
                        if kl == "content-length" {
                            cl = vt.parse().ok();
                        } else if kl == "transfer-encoding"
                            && vt.to_ascii_lowercase().contains("chunked")
                        {
                            chunked = true;
                        } else if kl == "expect" && vt.to_ascii_lowercase().contains("100-continue")
                        {
                            expect_100 = true;
                        } else if kl == "content-type" {
                            content_type = vt.to_owned();
                        } else if kl == "content-encoding" {
                            content_encoding = vt.to_owned();
                        } else if kl == "authorization" {
                            auth_hdr = vt.to_owned();
                        }
                    }
                }
                if expect_100 {
                    let _ = sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
                }
                let mut resto = buf[fim_cab + 4..].to_vec();
                let corpo = if chunked {
                    let mut dec = Vec::new();
                    loop {
                        while !resto.windows(2).any(|w| w == b"\r\n") {
                            match sock.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => resto.extend_from_slice(&tmp[..n]),
                            }
                        }
                        let Some(pos_rn) = resto.windows(2).position(|w| w == b"\r\n") else {
                            return;
                        };
                        let tam_str = String::from_utf8_lossy(&resto[..pos_rn]);
                        let tam_hex = tam_str.split(';').next().unwrap_or("").trim();
                        let Ok(tam) = usize::from_str_radix(tam_hex, 16) else {
                            return;
                        };
                        resto.drain(..pos_rn + 2);
                        if tam == 0 {
                            break;
                        }
                        while resto.len() < tam + 2 {
                            match sock.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => resto.extend_from_slice(&tmp[..n]),
                            }
                        }
                        dec.extend_from_slice(&resto[..tam]);
                        resto.drain(..tam + 2);
                    }
                    dec
                } else {
                    let alvo_cl = cl.unwrap_or(0);
                    while resto.len() < alvo_cl {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => resto.extend_from_slice(&tmp[..n]),
                        }
                    }
                    resto.truncate(alvo_cl);
                    resto
                };

                if modo_extra == Some("redirect") {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{addr}/redirecionado.git/info/refs\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                if modo_extra == Some("ecoar_auth_403") {
                    let body = format!("acesso negado para {auth_hdr}\n");
                    let resp = format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }

                let (path_info, query_str) = match alvo.split_once('?') {
                    Some((p, q)) => (p, q),
                    None => (alvo.as_str(), ""),
                };
                let mut cmd = tokio::process::Command::new("git");
                cmd.arg("http-backend")
                    .env("GIT_PROJECT_ROOT", &raiz)
                    .env("GIT_HTTP_EXPORT_ALL", "1")
                    .env("REMOTE_USER", "teste")
                    .env("REMOTE_ADDR", "127.0.0.1")
                    .env("SERVER_PROTOCOL", "HTTP/1.1")
                    .env("REQUEST_METHOD", &metodo)
                    .env("PATH_INFO", path_info)
                    .env("QUERY_STRING", query_str)
                    .env("CONTENT_TYPE", &content_type)
                    .env("CONTENT_LENGTH", corpo.len().to_string())
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::null());
                if !content_encoding.is_empty() {
                    cmd.env("HTTP_CONTENT_ENCODING", &content_encoding);
                }
                let Ok(mut child) = cmd.spawn() else {
                    return;
                };
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(&corpo).await;
                }
                let Ok(out) = child.wait_with_output().await else {
                    return;
                };
                let cgi = out.stdout;
                let sep = cgi
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|p| (p, 4usize))
                    .or_else(|| {
                        cgi.windows(2)
                            .position(|w| w == b"\n\n")
                            .map(|p| (p, 2usize))
                    });
                let Some((pos, slen)) = sep else {
                    return;
                };
                let cgi_hdrs = String::from_utf8_lossy(&cgi[..pos]);
                let cgi_body = &cgi[pos + slen..];
                let mut status_line = "200 OK".to_owned();
                let mut out_hdrs = String::new();
                for l in cgi_hdrs.lines() {
                    let lt = l.trim_end_matches('\r');
                    if let Some(st) = lt.strip_prefix("Status:") {
                        status_line = st.trim().to_owned();
                    } else if !lt.is_empty() {
                        out_hdrs.push_str(lt);
                        out_hdrs.push_str("\r\n");
                    }
                }
                let cab_http = format!(
                    "HTTP/1.1 {status_line}\r\n{out_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    cgi_body.len()
                );
                let _ = sock.write_all(cab_http.as_bytes()).await;
                let _ = sock.write_all(cgi_body).await;
            });
        }
    });
    Ok((url_base, handle))
}

async fn rodar_git_async(dir: &std::path::Path, args: &[&str]) -> Res<String> {
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        tokio::process::Command::new("git")
            .current_dir(dir)
            .args(args)
            .output(),
    )
    .await
    .map_err(|_| format!("timeout executando git {args:?}"))??;
    if !out.status.success() {
        return Err(format!(
            "git {:?} falhou: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn regressao_r2_rodada_token_oculto_orq_envio_rebase_ffonly_redacao_e_redirect() -> Res {
    use base64::Engine as _;

    // B1: TrabalhoNuvem.rodada_token não é serializado em JSON (skip_serializing)
    let tmp = tempfile::tempdir()?;
    let repo = preparar_banco(tmp.path()).await?;
    let dest = repo
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "dst-r2-b1".into(),
                area_id: Some("trabalho".into()),
                nome: "R2 B1".into(),
                config: ConfigDestino::R2(ConfigDestinoR2 {
                    account_id: "acc1".into(),
                    bucket: "bkt-b1".into(),
                    prefixo: String::new(),
                    endpoint: None,
                    regiao: "auto".into(),
                }),
                cofre_ref: "cofre://R2_B1".into(),
                somente_leitura: false,
                ativo: true,
                criado_por: "ana".into(),
            },
            50_000,
        )
        .await?;
    let trab = repo
        .criar_trabalho(
            &EntradaTrabalhoNuvem {
                tipo: TipoTrabalhoNuvem::Enviar,
                area_id: "trabalho".into(),
                destino_id: dest.id.clone(),
                origem: OrigemVinculo::Area,
                caminho_rel: "doc.txt".into(),
                vinculo_id: None,
                bytes_total: 10,
                arquivos_total: 1,
                pedido_por: "ana".into(),
            },
            50_100,
        )
        .await?;
    assert!(
        repo.iniciar_trabalho_cas(&trab.id, "rod-segredo-cas-interno", 50_100)
            .await?
    );
    let trab_lido = repo.obter_trabalho(&trab.id).await?.ok_or("trabalho")?;
    assert_eq!(
        trab_lido.rodada_token.as_deref(),
        Some("rod-segredo-cas-interno")
    );
    let serializado = serde_json::to_string(&trab_lido)?;
    assert!(
        !serializado.contains("rodada_token") && !serializado.contains("rod-segredo-cas-interno"),
        "rodada_token não pode vazar na serialização JSON: {serializado}"
    );

    // A8(b) + C4: orq-envio com remoto real via git-http-backend testando ff_only vs rebase
    let raiz_http = tmp.path().join("http-repos");
    let bare = raiz_http.join("remoto.git");
    std::fs::create_dir_all(&bare)?;
    rodar_git_async(&bare, &["init", "--bare", "-b", "main"]).await?;
    rodar_git_async(&bare, &["config", "http.receivepack", "true"]).await?;

    let (url_remoto_cru, srv_git) = subir_servidor_git_http(raiz_http.clone(), None).await?;
    let porta_remoto = url::Url::parse(&url_remoto_cru)?
        .port()
        .ok_or("porta remoto")?;
    let url_remoto = format!("http://git-teste.publico.exemplo:{porta_remoto}/remoto.git");

    struct DnsPublicoTeste(std::net::IpAddr);
    impl nucleo_fundacao::ssrf::ResolvedorDns for DnsPublicoTeste {
        fn resolver<'a>(
            &'a self,
            _host: &'a str,
            porta: u16,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Vec<std::net::SocketAddr>, Recusa>>
                    + Send
                    + 'a,
            >,
        > {
            let ip = self.0;
            Box::pin(async move { Ok(vec![std::net::SocketAddr::new(ip, porta)]) })
        }
    }
    struct ConectorLocalTeste(u16);
    impl nucleo_nuvem_arquivos::github::ConectorTcpGit for ConectorLocalTeste {
        fn conectar<'a>(
            &'a self,
            _destino: &'a nucleo_fundacao::ssrf::DestinoPinado,
            _timeout: std::time::Duration,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<Box<dyn nucleo_fundacao::ssrf::FluxoHttp>, Recusa>,
                    > + Send
                    + 'a,
            >,
        > {
            let p = self.0;
            Box::pin(async move {
                let s = tokio::net::TcpStream::connect(("127.0.0.1", p))
                    .await
                    .map_err(|e| Recusa::indisponivel(format!("conectar teste local: {e}")))?;
                Ok(Box::new(s) as Box<dyn nucleo_fundacao::ssrf::FluxoHttp>)
            })
        }
    }
    let dns_pub = DnsPublicoTeste(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
        93, 184, 216, 34,
    )));
    let con_remoto = std::sync::Arc::new(ConectorLocalTeste(porta_remoto));

    // Clone A (área local) e Clone B (outro cliente adiantando o remoto)
    let local = tmp.path().join("area-local");
    let outro = tmp.path().join("outro-cliente");
    rodar_git_async(
        tmp.path(),
        &["clone", &url_remoto_cru, local.to_str().ok_or("local")?],
    )
    .await?;
    rodar_git_async(&local, &["checkout", "-B", "main"]).await?;
    std::fs::write(local.join("base.txt"), "v1\n")?;
    rodar_git_async(&local, &["add", "base.txt"]).await?;
    rodar_git_async(
        &local,
        &[
            "-c",
            "user.name=Init",
            "-c",
            "user.email=init@local",
            "commit",
            "-m",
            "base",
        ],
    )
    .await?;
    rodar_git_async(&local, &["push", "origin", "main"]).await?;

    rodar_git_async(
        tmp.path(),
        &["clone", &url_remoto_cru, outro.to_str().ok_or("outro")?],
    )
    .await?;
    std::fs::write(outro.join("remoto.txt"), "do remoto\n")?;
    rodar_git_async(&outro, &["add", "remoto.txt"]).await?;
    rodar_git_async(
        &outro,
        &[
            "-c",
            "user.name=Outro",
            "-c",
            "user.email=outro@local",
            "commit",
            "-m",
            "remoto 1",
        ],
    )
    .await?;
    rodar_git_async(&outro, &["push", "origin", "main"]).await?;

    // Alteração local divergente em outro arquivo
    std::fs::write(local.join("local.txt"), "do local\n")?;
    let fut = time::OffsetDateTime::now_utc().unix_timestamp() + 300;

    // 1) Em modo ff_only, divergência deve falhar com "travado:" sem perder o commit local
    let err_ff = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        nucleo_nuvem_arquivos::github::executar_orq_envio_com_transporte(
            &local,
            &url_remoto,
            "main",
            None,
            ModoIntegracaoOrqEnvio::FfOnly,
            fut,
            &dns_pub,
            std::sync::Arc::clone(&con_remoto)
                as std::sync::Arc<dyn nucleo_nuvem_arquivos::github::ConectorTcpGit>,
        ),
    )
    .await
    .map_err(|_| "timeout ff_only")?;
    let Err(e_ff) = err_ff else {
        return Err("ff_only deveria recusar divergência".into());
    };
    assert!(
        e_ff.mensagem.starts_with("travado:"),
        "ff_only divergente deve marcar travado: {}",
        e_ff.mensagem
    );
    assert!(local.join("local.txt").exists());

    // 2) Em modo rebase, faz fetch + rebase limpo sobre o commit remoto + push!
    let ok_reb = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        nucleo_nuvem_arquivos::github::executar_orq_envio_com_transporte(
            &local,
            &url_remoto,
            "main",
            None,
            ModoIntegracaoOrqEnvio::Rebase,
            fut + 10,
            &dns_pub,
            std::sync::Arc::clone(&con_remoto)
                as std::sync::Arc<dyn nucleo_nuvem_arquivos::github::ConectorTcpGit>,
        ),
    )
    .await
    .map_err(|_| "timeout rebase limpo")??;
    assert!(ok_reb.enviado_ao_remoto);
    assert!(local.join("remoto.txt").exists());
    assert!(local.join("local.txt").exists());
    let log_remoto = rodar_git_async(&bare, &["log", "--oneline", "main"]).await?;
    assert!(log_remoto.contains("remoto 1"));
    assert!(log_remoto.contains("sync(orq-envio)"));

    // 3) Em modo rebase com conflito real no mesmo arquivo: executa --abort e deixa repo limpo!
    rodar_git_async(&outro, &["pull", "--ff-only", "origin", "main"]).await?;
    std::fs::write(outro.join("base.txt"), "alteracao-remota-conflito\n")?;
    rodar_git_async(&outro, &["add", "base.txt"]).await?;
    rodar_git_async(
        &outro,
        &[
            "-c",
            "user.name=Outro",
            "-c",
            "user.email=outro@local",
            "commit",
            "-m",
            "conflito remoto",
        ],
    )
    .await?;
    rodar_git_async(&outro, &["push", "origin", "main"]).await?;

    std::fs::write(local.join("base.txt"), "alteracao-local-conflito\n")?;
    let err_conf = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        nucleo_nuvem_arquivos::github::executar_orq_envio_com_transporte(
            &local,
            &url_remoto,
            "main",
            None,
            ModoIntegracaoOrqEnvio::Rebase,
            fut + 20,
            &dns_pub,
            std::sync::Arc::clone(&con_remoto)
                as std::sync::Arc<dyn nucleo_nuvem_arquivos::github::ConectorTcpGit>,
        ),
    )
    .await
    .map_err(|_| "timeout rebase conflito")?;
    let Err(e_conf) = err_conf else {
        return Err("conflito de rebase deveria retornar erro travado".into());
    };
    assert!(
        e_conf.mensagem.starts_with("travado:"),
        "conflito de rebase deve marcar travado: {}",
        e_conf.mensagem
    );
    assert!(
        !local.join(".git/rebase-merge").exists() && !local.join(".git/rebase-apply").exists(),
        "rebase --abort deve limpar estado intermediário"
    );
    assert_eq!(
        std::fs::read_to_string(local.join("base.txt"))?,
        "alteracao-local-conflito\n",
        "conteúdo local preservado após rebase --abort"
    );
    srv_git.abort();

    // 4) http.followRedirects=false recusa 302
    let (url_redir_cru, srv_redir) =
        subir_servidor_git_http(raiz_http.clone(), Some("redirect")).await?;
    let porta_redir = url::Url::parse(&url_redir_cru)?
        .port()
        .ok_or("porta redir")?;
    let url_redir = format!("http://git-teste.publico.exemplo:{porta_redir}/remoto.git");
    let err_redir = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        nucleo_nuvem_arquivos::github::executar_orq_envio_com_transporte(
            &local,
            &url_redir,
            "main",
            Some("ghp_SegredoRedirect999"),
            ModoIntegracaoOrqEnvio::FfOnly,
            fut + 30,
            &dns_pub,
            std::sync::Arc::new(ConectorLocalTeste(porta_redir)),
        ),
    )
    .await
    .map_err(|_| "timeout redirect 302")?;
    assert!(err_redir.is_err(), "redirect 302 deve ser recusado");
    srv_redir.abort();

    // 5) Redação de PAT bruto e Base64 em erro de autenticação HTTP
    let pat = "ghp_SuperSecretoPatBase64Teste999";
    let b64_pat = base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{pat}"));
    let (url_403_cru, srv_403) = subir_servidor_git_http(raiz_http, Some("ecoar_auth_403")).await?;
    let porta_403 = url::Url::parse(&url_403_cru)?.port().ok_or("porta 403")?;
    let url_403 = format!("http://git-teste.publico.exemplo:{porta_403}/remoto.git");
    let err_403 = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        nucleo_nuvem_arquivos::github::executar_orq_envio_com_transporte(
            &local,
            &url_403,
            "main",
            Some(pat),
            ModoIntegracaoOrqEnvio::FfOnly,
            fut + 40,
            &dns_pub,
            std::sync::Arc::new(ConectorLocalTeste(porta_403)),
        ),
    )
    .await
    .map_err(|_| "timeout ecoar_auth_403")?;
    let Err(e_403) = err_403 else {
        return Err("403 deveria falhar".into());
    };
    assert!(
        !e_403.mensagem.contains(pat) && !e_403.mensagem.contains(&b64_pat),
        "erro git não pode vazar PAT nem Base64: {}",
        e_403.mensagem
    );
    let redigido = nucleo_nuvem_arquivos::dominio::sanitizar_erro(
        &format!("stderr echo Authorization: Basic {b64_pat} e {pat}"),
        &[pat, &b64_pat],
    );
    assert!(
        !redigido.contains(pat) && !redigido.contains(&b64_pat),
        "sanitizar_erro deve redigir PAT bruto e Base64: {redigido}"
    );
    srv_403.abort();

    // 6) avaliar_politica_area recusa prefixo que é link simbólico para fora da área
    let fora_pol = tmp.path().join("fora-pol");
    std::fs::create_dir_all(&fora_pol)?;
    std::fs::write(fora_pol.join("x.mp4"), vec![1u8; 64])?;
    let area_sym_pol = tmp.path().join("area-sym-pol");
    std::fs::create_dir_all(&area_sym_pol)?;
    std::os::unix::fs::symlink(&fora_pol, area_sym_pol.join("atalho"))?;
    let pol_sym = repo
        .salvar_politica(
            &EntradaPoliticaNuvem {
                id: None,
                area_id: "trabalho".into(),
                origem: OrigemVinculo::Area,
                prefixo_caminho: "atalho".into(),
                destino_id: dest.id.clone(),
                modo: ModoPolitica::Copiar,
                dias_inativo: 0,
                tamanho_min_bytes: 1,
                habilitada: true,
                pausada: false,
                criado_por: "ana".into(),
            },
            50_200,
        )
        .await?;
    let cred_r2 = CredencialProvedor::R2(CredenciaisR2 {
        access_key_id: "AKIA".into(),
        secret_access_key: "SECRET".into(),
    });
    let tr_vazio = TransporteFalso::com_respostas(vec![]);
    let err_pol_sym = avaliar_politica_area(
        &repo,
        &pol_sym,
        &dest,
        &cred_r2,
        &tr_vazio,
        &area_sym_pol,
        5,
        (fut + 3600) * 1000,
    )
    .await;
    let Err(e_ps) = err_pol_sym else {
        return Err("prefixo symlink em avaliar_politica_area deve ser recusado".into());
    };
    assert_eq!(e_ps.status, 403);
    Ok(())
}

/// Transporte espião que comprova envio em fluxo (`enviar_arquivo`, sem bufferizar em `motor.rs`)
/// e registra `max_resposta_bytes` recebido em cada requisição `enviar`.
struct TransporteEspiaoR3 {
    respostas: Mutex<Vec<RespostaNuvem>>,
    max_respostas: Mutex<Vec<usize>>,
    envios_arquivo: Mutex<Vec<(String, u64)>>,
}

impl TransporteEspiaoR3 {
    fn novo(resps: Vec<RespostaNuvem>) -> Self {
        Self {
            respostas: Mutex::new(resps),
            max_respostas: Mutex::new(Vec::new()),
            envios_arquivo: Mutex::new(Vec::new()),
        }
    }
}

impl TransporteNuvem for TransporteEspiaoR3 {
    fn enviar<'a>(
        &'a self,
        req: RequisicaoNuvem,
        hosts_permitidos: &'a [&'a str],
    ) -> FutNuvem<'a, Result<RespostaNuvem, Recusa>> {
        Box::pin(async move {
            let parsed =
                url::Url::parse(&req.url).map_err(|_| Recusa::entrada_invalida("url inválida"))?;
            if !host_permitido(parsed.host_str().unwrap_or(""), hosts_permitidos) {
                return Err(Recusa::proibido("host fora da allowlist"));
            }
            if let Ok(mut m) = self.max_respostas.lock() {
                m.push(req.max_resposta_bytes);
            }
            self.respostas
                .lock()
                .ok()
                .and_then(|mut v| {
                    if v.is_empty() {
                        None
                    } else {
                        Some(v.remove(0))
                    }
                })
                .ok_or_else(|| Recusa::indisponivel("fila mock esgotada"))
        })
    }

    fn enviar_arquivo<'a>(
        &'a self,
        req: RequisicaoNuvem,
        _arq: &'a mut tokio::fs::File,
        tamanho: u64,
        hosts_permitidos: &'a [&'a str],
    ) -> FutNuvem<'a, Result<RespostaNuvem, Recusa>> {
        Box::pin(async move {
            let parsed =
                url::Url::parse(&req.url).map_err(|_| Recusa::entrada_invalida("url inválida"))?;
            if !host_permitido(parsed.host_str().unwrap_or(""), hosts_permitidos) {
                return Err(Recusa::proibido("host fora da allowlist"));
            }
            if let Ok(mut ev) = self.envios_arquivo.lock() {
                ev.push((req.url.clone(), tamanho));
            }
            self.respostas
                .lock()
                .ok()
                .and_then(|mut v| {
                    if v.is_empty() {
                        None
                    } else {
                        Some(v.remove(0))
                    }
                })
                .ok_or_else(|| Recusa::indisponivel("fila mock esgotada"))
        })
    }
}

#[tokio::test]
async fn regressao_r3_release_stream_gitsync_e_orq_envio_staged_instavel() -> Res {
    let tmp = tempfile::tempdir()?;
    let repo = preparar_banco(tmp.path()).await?;

    // 1) Achado alto: envio GitHub ReleaseAssets usa `TransporteNuvem::enviar_arquivo`
    //    em streaming (O(1) RAM) sem read_to_end/to_vec de até 2 GiB em motor.rs.
    let area = tmp.path().join("area-rel");
    std::fs::create_dir_all(area.join("dist"))?;
    let payload = vec![b'Z'; 4096];
    std::fs::write(area.join("dist/pacote.bin"), &payload)?;
    let dest_rel = repo
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "dst-gh-rel".into(),
                area_id: Some("trabalho".into()),
                nome: "GH Release".into(),
                config: ConfigDestino::Github(ConfigDestinoGithub {
                    owner: "acme".into(),
                    repo: "builds".into(),
                    ramo: "main".into(),
                    prefixo: "v1".into(),
                    modo: ModoDestinoGithub::ReleaseAssets,
                    release_tag: Some("v1.0.0".into()),
                }),
                cofre_ref: "cofre://GH_REL".into(),
                somente_leitura: false,
                ativo: true,
                criado_por: "ana".into(),
            },
            60_000,
        )
        .await?;
    let cred_gh = CredencialProvedor::Github(CredenciaisGithub {
        token: "ghp_stream_teste".into(),
    });
    let espiao_rel = TransporteEspiaoR3::novo(vec![
        TransporteFalso::ok_resp(200, &[], br#"{"id":777}"#),
        TransporteFalso::ok_resp(201, &[], br#"{"id":8888,"name":"v1__dist__pacote.bin"}"#),
    ]);
    let vinc_rel = enviar_ou_descarregar(
        &repo,
        &dest_rel,
        &cred_gh,
        &espiao_rel,
        &PedidoEnvioLocal {
            origem: OrigemVinculo::Area,
            area_id: "trabalho",
            caminho_rel: "dist/pacote.bin",
            raiz_confinamento: &area,
            drive_arquivo_id: None,
            drive_versao: None,
            mime_seguro: "application/octet-stream",
            miniatura_chave: None,
            liberar_local: false,
            agora_ms: 60_100,
        },
    )
    .await?;
    assert_eq!(vinc_rel.id_remoto.as_deref(), Some("8888"));
    let cham_stream = espiao_rel
        .envios_arquivo
        .lock()
        .map_err(|_| "lock")?
        .clone();
    assert_eq!(
        cham_stream.len(),
        1,
        "ReleaseAssets deve transmitir via TransporteNuvem::enviar_arquivo"
    );
    assert_eq!(cham_stream[0].1, 4096);
    assert!(cham_stream[0].0.contains("uploads.github.com"));

    // 2) Achado médio: ClienteGithub::ler_faixa em ModoDestinoGithub::GitSync eleva
    //    max_resposta_bytes para >= 100 MiB (não falha 413 em arquivos > 8 MiB).
    let gh_sync_cfg = ConfigDestinoGithub {
        owner: "acme".into(),
        repo: "docs".into(),
        ramo: "main".into(),
        prefixo: String::new(),
        modo: ModoDestinoGithub::GitSync,
        release_tag: None,
    };
    let gh_sync_cred = CredenciaisGithub {
        token: "ghp_sync_teste".into(),
    };
    let espiao_gs = TransporteEspiaoR3::novo(vec![TransporteFalso::ok_resp(
        200,
        &[],
        b"0123456789abcdef",
    )]);
    let cli_gs = ClienteGithub::novo(&gh_sync_cfg, &gh_sync_cred, &espiao_gs);
    let fx_gs = cli_gs.ler_faixa("grande.bin", None, 4, 7).await?;
    assert_eq!(fx_gs.status, 206);
    assert_eq!(fx_gs.bytes, b"4567");
    let max_rs = espiao_gs.max_respostas.lock().map_err(|_| "lock")?.clone();
    assert_eq!(max_rs.len(), 1);
    assert!(
        max_rs[0] >= 100 * 1024 * 1024,
        "GitSync ler_faixa precisa aceitar teto de 100 MiB, veio {}",
        max_rs[0]
    );

    // 3) Achado médio: orq-envio NÃO commita arquivo instável (mtime < 2 min) que já estava
    //    staged no índice Git, mesmo ao commitar outro arquivo estável na mesma rodada.
    let gdir = tmp.path().join("repo-staged-instavel");
    std::fs::create_dir_all(&gdir)?;
    rodar_git_async(&gdir, &["init", "-b", "main"]).await?;
    std::fs::write(gdir.join("base.txt"), "v0\n")?;
    rodar_git_async(&gdir, &["add", "base.txt"]).await?;
    rodar_git_async(
        &gdir,
        &[
            "-c",
            "user.name=Init",
            "-c",
            "user.email=init@local",
            "commit",
            "-m",
            "base",
        ],
    )
    .await?;

    // Cria pronto.md e rascunho.md; volta o mtime de pronto.md em 5 min (estável) e deixa
    // rascunho.md recente (< 120 s) E já staged no índice!
    std::fs::write(gdir.join("pronto.md"), "estavel\n")?;
    std::fs::write(gdir.join("rascunho.md"), "ainda-digitando\n")?;
    let agora_real = time::OffsetDateTime::now_utc().unix_timestamp();
    let mtime_antigo = filetime_retroceder_5min(&gdir.join("pronto.md"))?;
    assert!(agora_real - mtime_antigo >= 200);
    rodar_git_async(&gdir, &["add", "rascunho.md"]).await?;

    let res = executar_orq_envio_com_modo(
        &gdir,
        "",
        "main",
        None,
        ModoIntegracaoOrqEnvio::FfOnly,
        agora_real,
    )
    .await?;
    assert!(res.commit_sha.is_some(), "pronto.md deve gerar commit");
    assert_eq!(res.arquivos_enviados, vec!["pronto.md".to_owned()]);
    assert_eq!(res.aguardando_estabilidade, vec!["rascunho.md".to_owned()]);

    let arqs_commit =
        rodar_git_async(&gdir, &["show", "--name-only", "--pretty=format:", "HEAD"]).await?;
    assert!(
        arqs_commit.contains("pronto.md"),
        "pronto.md no commit: {arqs_commit}"
    );
    assert!(
        !arqs_commit.contains("rascunho.md"),
        "rascunho.md instável já staged NÃO pode entrar no commit: {arqs_commit}"
    );
    let st_pos = rodar_git_async(&gdir, &["status", "--porcelain=v1"]).await?;
    assert!(
        st_pos.contains("rascunho.md"),
        "rascunho.md deve permanecer pendente no índice para a próxima rodada: {st_pos}"
    );
    Ok(())
}

fn filetime_retroceder_5min(path: &std::path::Path) -> Res<i64> {
    let status = std::process::Command::new("touch")
        .args(["-d", "5 minutes ago"])
        .arg(path)
        .status()?;
    if !status.success() {
        return Err("touch -d falhou".into());
    }
    let m = std::fs::metadata(path)?
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    Ok(i64::try_from(m).unwrap_or(0))
}

#[tokio::test]
async fn regressao_r2_bloqueado_ps_a6_a7_e_destino_inativo() -> Res {
    // 1) PS-A6 completo (service-account.json, .aws/credentials, auth.json, .npmrc,
    //    .claude/settings.local.json, id_ed25519_work, .config/gcloud, .env.production) + PS-A7.
    for sens in [
        "service-account.json",
        "ops/service-account-prod.json",
        ".aws/credentials",
        "auth.json",
        ".npmrc",
        ".claude/settings.local.json",
        "chaves/id_ed25519_work",
        "chaves/id_rsa.bak",
        ".config/gcloud/adc.json",
        "tokens/token-api.json",
        "cookies-prod.json",
        "storage-state.json",
        ".env.production",
        ".kube/config",
        ".docker/config.json",
        "rclone.conf",
    ] {
        assert!(
            caminho_sensivel_para_nuvem(sens),
            "PS-A6 deveria bloquear caminho sensível: {sens}"
        );
    }
    for ok_cam in [
        "docs/relatorio.pdf",
        ".env.example",
        "chaves/id_ed25519.pub",
    ] {
        assert!(
            !caminho_sensivel_para_nuvem(ok_cam),
            "caminho normal não deveria ser bloqueado: {ok_cam}"
        );
    }
    for auto in [
        ".mcp.json",
        "sub/.mcp.json",
        ".claude/hooks/pre.sh",
        ".claude/settings.json",
        ".github/workflows/ci.yml",
        ".husky/pre-commit",
        ".codex/config.toml",
        ".githooks/post-merge",
    ] {
        assert!(
            caminho_execucao_automatica_para_nuvem(auto),
            "PS-A7 deveria detectar execução automática: {auto}"
        );
    }

    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("dados")).await?;
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, criado_em, atualizado_em) \
         VALUES ('trabalho', 'Trabalho', 'areas/trabalho', 1000, 1000)",
    )
    .execute(&conj.nucleo.pool)
    .await?;
    let repo = RepositorioNuvem::novo(conj.nucleo.pool.clone());
    let area = tmp.path().join("area");
    std::fs::create_dir_all(area.join(".claude/hooks"))?;
    std::fs::create_dir_all(area.join(".github/workflows"))?;
    std::fs::create_dir_all(area.join(".aws"))?;
    std::fs::write(
        area.join("service-account.json"),
        b"{\"private_key\":\"x\"}",
    )?;
    std::fs::write(area.join(".aws/credentials"), b"[default]\naws_secret=x\n")?;
    std::fs::write(area.join(".mcp.json"), b"{\"mcpServers\":{}}")?;
    std::fs::write(area.join(".claude/hooks/pre.sh"), b"#!/bin/sh\necho hi\n")?;
    std::fs::write(area.join(".github/workflows/ci.yml"), b"name: ci\n")?;
    std::fs::write(area.join("normal.txt"), b"conteudo normal\n")?;
    for p in [
        "service-account.json",
        ".aws/credentials",
        ".mcp.json",
        ".claude/hooks/pre.sh",
        ".github/workflows/ci.yml",
        "normal.txt",
    ] {
        let _ = filetime_retroceder_5min(&area.join(p))?;
    }

    let dest_ativo = repo
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "dst-r2-ok".into(),
                area_id: Some("trabalho".into()),
                nome: "R2 Ativo".into(),
                config: ConfigDestino::R2(ConfigDestinoR2 {
                    account_id: "acc123".into(),
                    bucket: "bkt-r2".into(),
                    prefixo: "p".into(),
                    endpoint: None,
                    regiao: "auto".into(),
                }),
                cofre_ref: "cofre://R2_OK".into(),
                somente_leitura: false,
                ativo: true,
                criado_por: "ana".into(),
            },
            1000,
        )
        .await?;
    let dest_off = repo
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "dst-r2-off".into(),
                area_id: Some("trabalho".into()),
                nome: "R2 Inativo".into(),
                config: ConfigDestino::R2(ConfigDestinoR2 {
                    account_id: "acc123".into(),
                    bucket: "bkt-r2".into(),
                    prefixo: "p".into(),
                    endpoint: None,
                    regiao: "auto".into(),
                }),
                cofre_ref: "cofre://R2_OFF".into(),
                somente_leitura: false,
                ativo: false,
                criado_por: "ana".into(),
            },
            1000,
        )
        .await?;
    let cred = CredencialProvedor::R2(CredenciaisR2 {
        access_key_id: "ak".into(),
        secret_access_key: "sk".into(),
    });

    // 2) indexar_remoto recusa destino inativo (409) e ignora PS-A6 + PS-A7 sem vincular
    let t_vazio = TransporteFalso::com_respostas(vec![]);
    let err_idx_off = indexar_remoto(
        &repo,
        &dest_off,
        &cred,
        &t_vazio,
        "trabalho",
        Some(&area),
        "",
        100,
        2000,
    )
    .await
    .err()
    .ok_or("indexar_remoto em destino inativo deveria falhar")?;
    assert_eq!(
        err_idx_off.status, 409,
        "indexar_remoto em destino inativo deve falhar 409"
    );

    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <IsTruncated>false</IsTruncated>
  <Contents><Key>p/service-account.json</Key><Size>12</Size><ETag>"e1"</ETag></Contents>
  <Contents><Key>p/.aws/credentials</Key><Size>12</Size><ETag>"e2"</ETag></Contents>
  <Contents><Key>p/.mcp.json</Key><Size>12</Size><ETag>"e3"</ETag></Contents>
  <Contents><Key>p/.claude/hooks/evil.sh</Key><Size>12</Size><ETag>"e4"</ETag></Contents>
  <Contents><Key>p/.github/workflows/ci.yml</Key><Size>12</Size><ETag>"e5"</ETag></Contents>
  <Contents><Key>p/docs/ok.txt</Key><Size>4</Size><ETag>"e6"</ETag></Contents>
</ListBucketResult>"#;
    let t_idx = TransporteFalso::com_respostas(vec![TransporteFalso::ok_resp(
        200,
        &[("content-type", "application/xml")],
        xml.as_bytes(),
    )]);
    let res_idx = indexar_remoto(
        &repo,
        &dest_ativo,
        &cred,
        &t_idx,
        "trabalho",
        Some(&area),
        "",
        100,
        2000,
    )
    .await?;
    assert_eq!(res_idx.total_encontrados, 6);
    assert_eq!(
        res_idx.vinculados, 1,
        "apenas docs/ok.txt deve ser vinculado"
    );
    assert_eq!(
        res_idx.ignorados_invalidos, 5,
        "PS-A6 e PS-A7 devem ser ignorados"
    );

    // 3) trazer_para_disco recusa destino inativo (409) e caminho sensível PS-A6 (403)
    let vinc_ok = repo
        .obter_vinculo_area("trabalho", "docs/ok.txt")
        .await?
        .ok_or("vínculo docs/ok.txt ausente")?;
    let err_tr_off = trazer_para_disco(&repo, &dest_off, &vinc_ok, &cred, &t_vazio, &area, 2100)
        .await
        .err()
        .ok_or("trazer_para_disco em destino inativo deveria falhar")?;
    assert_eq!(
        err_tr_off.status, 409,
        "trazer_para_disco em destino inativo deve falhar 409"
    );

    let mut vinc_sens = vinc_ok.clone();
    vinc_sens.caminho_rel = "service-account.json".into();
    let err_tr_sens =
        trazer_para_disco(&repo, &dest_ativo, &vinc_sens, &cred, &t_vazio, &area, 2100)
            .await
            .err()
            .ok_or("trazer_para_disco em PS-A6 deveria falhar")?;
    assert_eq!(
        err_tr_sens.status, 403,
        "trazer_para_disco em PS-A6 deve falhar 403"
    );

    // 4) avaliar_politica_area (descarregar) pula PS-A6 e PS-A7 preservando-os no disco
    let pol = repo
        .salvar_politica(
            &EntradaPoliticaNuvem {
                id: Some("pol-r2-seg".into()),
                area_id: "trabalho".into(),
                origem: OrigemVinculo::Area,
                prefixo_caminho: String::new(),
                destino_id: dest_ativo.id.clone(),
                modo: ModoPolitica::Descarregar,
                dias_inativo: 0,
                tamanho_min_bytes: 1,
                habilitada: true,
                pausada: false,
                criado_por: "ana".into(),
            },
            2200,
        )
        .await?;
    let sha_normal = hex::encode(Sha256::digest(b"conteudo normal\n"));
    let t_pol = TransporteFalso::com_respostas(vec![
        TransporteFalso::ok_resp(200, &[("etag", "\"n1\"")], b""),
        TransporteFalso::ok_resp(
            200,
            &[
                ("content-length", "16"),
                ("etag", "\"n1\""),
                ("x-amz-checksum-sha256", &sha_normal),
            ],
            b"",
        ),
    ]);
    let agora_ms = time::OffsetDateTime::now_utc().unix_timestamp() * 1000;
    let res_pol =
        avaliar_politica_area(&repo, &pol, &dest_ativo, &cred, &t_pol, &area, 20, agora_ms).await?;
    assert_eq!(
        res_pol.processados, 1,
        "só normal.txt deve ser descarregado"
    );
    assert!(
        !area.join("normal.txt").exists(),
        "normal.txt foi descarregado"
    );
    for preservado in [
        "service-account.json",
        ".aws/credentials",
        ".mcp.json",
        ".claude/hooks/pre.sh",
        ".github/workflows/ci.yml",
    ] {
        assert!(
            area.join(preservado).exists(),
            "política automática jamais pode remover arquivo PS-A6/PS-A7: {preservado}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn achado_4_namespace_area_drive_posse_409_e_integridade_proxy() -> Res {
    use nucleo_nuvem_arquivos::motor::{validar_etag_remoto, validar_integridade_bytes_completos};
    use nucleo_nuvem_arquivos::repositorio::EntradaVinculoNuvem;

    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("dados")).await?;
    for area in ["trabalho", "marketing"] {
        sqlx::query(
            "INSERT OR IGNORE INTO areas (id, nome, raiz_rel, criado_em, atualizado_em) \
             VALUES (?1, ?1, ?1, 1000, 1000)",
        )
        .bind(area)
        .execute(&conj.nucleo.pool)
        .await?;
    }
    let repo = RepositorioNuvem::novo(conj.nucleo.pool.clone());

    let dest = repo
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "dst-compartilhado".into(),
                area_id: None,
                nome: "R2 Compartilhado".into(),
                config: ConfigDestino::R2(ConfigDestinoR2 {
                    account_id: "acc1".into(),
                    bucket: "bkt-shared".into(),
                    prefixo: "shared".into(),
                    endpoint: None,
                    regiao: "auto".into(),
                }),
                cofre_ref: "cofre://r2_shared".into(),
                somente_leitura: false,
                ativo: true,
                criado_por: "ana".into(),
            },
            10_000,
        )
        .await?;
    let cred = CredencialProvedor::R2(CredenciaisR2 {
        access_key_id: "ak".into(),
        secret_access_key: "sk".into(),
    });

    let dir_t = tmp.path().join("area-trabalho");
    let dir_m = tmp.path().join("area-marketing");
    std::fs::create_dir_all(dir_t.join("docs"))?;
    std::fs::create_dir_all(dir_m.join("docs"))?;
    let bytes_t = b"conteudo-area-trabalho";
    let bytes_m = b"conteudo-area-marketing";
    std::fs::write(dir_t.join("docs/relatorio.pdf"), bytes_t)?;
    std::fs::write(dir_m.join("docs/relatorio.pdf"), bytes_m)?;

    let tr_t = TransporteFalso::com_respostas(vec![
        TransporteFalso::ok_resp(200, &[("etag", "\"et-t\"")], b""),
        TransporteFalso::ok_resp(
            200,
            &[
                ("content-length", &bytes_t.len().to_string()),
                ("etag", "\"et-t\""),
                ("x-amz-meta-sha256", &sha256_hex(bytes_t)),
            ],
            b"",
        ),
    ]);
    let tr_m = TransporteFalso::com_respostas(vec![
        TransporteFalso::ok_resp(200, &[("etag", "\"et-m\"")], b""),
        TransporteFalso::ok_resp(
            200,
            &[
                ("content-length", &bytes_m.len().to_string()),
                ("etag", "\"et-m\""),
                ("x-amz-meta-sha256", &sha256_hex(bytes_m)),
            ],
            b"",
        ),
    ]);

    let vt = enviar_ou_descarregar(
        &repo,
        &dest,
        &cred,
        &tr_t,
        &PedidoEnvioLocal {
            origem: OrigemVinculo::Area,
            area_id: "trabalho",
            caminho_rel: "docs/relatorio.pdf",
            raiz_confinamento: &dir_t,
            drive_arquivo_id: None,
            drive_versao: None,
            mime_seguro: "application/pdf",
            miniatura_chave: None,
            liberar_local: false,
            agora_ms: 11_000,
        },
    )
    .await?;
    let vm = enviar_ou_descarregar(
        &repo,
        &dest,
        &cred,
        &tr_m,
        &PedidoEnvioLocal {
            origem: OrigemVinculo::Area,
            area_id: "marketing",
            caminho_rel: "docs/relatorio.pdf",
            raiz_confinamento: &dir_m,
            drive_arquivo_id: None,
            drive_versao: None,
            mime_seguro: "application/pdf",
            miniatura_chave: None,
            liberar_local: false,
            agora_ms: 11_100,
        },
    )
    .await?;

    assert_eq!(vt.chave_remota, "shared/areas/trabalho/docs/relatorio.pdf");
    assert_eq!(vm.chave_remota, "shared/areas/marketing/docs/relatorio.pdf");
    assert_ne!(vt.chave_remota, vm.chave_remota);

    // Origem Drive também usa namespace isolado (<prefixo>/drive/<area>/<id>/<v>/<caminho>).
    sqlx::query(
        "INSERT INTO drive_arquivos (id, area_id, caminho, tipo, tamanho, sha, versao, criado_por, criado_em, atualizado_em) \
         VALUES (42, 'trabalho', 'docs/relatorio.pdf', 'pdf', 22, ?1, 1, 'ana', 1000, 1000)",
    )
    .bind(sha256_hex(bytes_t))
    .execute(&conj.nucleo.pool)
    .await?;
    let dir_drv = tmp.path().join("drive-raiz");
    std::fs::create_dir_all(dir_drv.join("docs"))?;
    std::fs::write(dir_drv.join("docs/relatorio.pdf"), bytes_t)?;
    let tr_drv = TransporteFalso::com_respostas(vec![
        TransporteFalso::ok_resp(200, &[("etag", "\"et-d\"")], b""),
        TransporteFalso::ok_resp(
            200,
            &[
                ("content-length", &bytes_t.len().to_string()),
                ("etag", "\"et-d\""),
                ("x-amz-meta-sha256", &sha256_hex(bytes_t)),
            ],
            b"",
        ),
    ]);
    let vd = enviar_ou_descarregar(
        &repo,
        &dest,
        &cred,
        &tr_drv,
        &PedidoEnvioLocal {
            origem: OrigemVinculo::Drive,
            area_id: "trabalho",
            caminho_rel: "docs/relatorio.pdf",
            raiz_confinamento: &dir_drv,
            drive_arquivo_id: Some(42),
            drive_versao: None,
            mime_seguro: "application/pdf",
            miniatura_chave: None,
            liberar_local: false,
            agora_ms: 11_200,
        },
    )
    .await?;
    assert_eq!(
        vd.chave_remota,
        "shared/drive/trabalho/42/atual/docs/relatorio.pdf"
    );

    // Vínculo legado existente no mesmo destino preserva sua `chave_remota` ao reenviar,
    // mas outra área tentando usar a mesma `(destino_id, chave_remota)` recebe 409!
    let _v_leg = repo
        .salvar_vinculo(
            &EntradaVinculoNuvem {
                origem: OrigemVinculo::Area,
                area_id: "trabalho".into(),
                caminho_rel: "legado.txt".into(),
                drive_arquivo_id: None,
                drive_versao: None,
                destino_id: dest.id.clone(),
                chave_remota: "shared/legado.txt".into(),
                id_remoto: None,
                etag_remoto: Some("\"leg1\"".into()),
                sha256: sha256_hex(b"v1"),
                md5: None,
                tamanho_bytes: 2,
                mime_seguro: "text/plain".into(),
                mtime_ms: 1000,
                estado_local: EstadoLocalVinculo::LocalENuvem,
                miniatura_chave: None,
            },
            11_300,
        )
        .await?;
    std::fs::write(dir_t.join("legado.txt"), b"v2-leg")?;
    let tr_leg = TransporteFalso::com_respostas(vec![
        TransporteFalso::ok_resp(200, &[("etag", "\"leg2\"")], b""),
        TransporteFalso::ok_resp(
            200,
            &[
                ("content-length", "6"),
                ("etag", "\"leg2\""),
                ("x-amz-meta-sha256", &sha256_hex(b"v2-leg")),
            ],
            b"",
        ),
    ]);
    let v_leg_upd = enviar_ou_descarregar(
        &repo,
        &dest,
        &cred,
        &tr_leg,
        &PedidoEnvioLocal {
            origem: OrigemVinculo::Area,
            area_id: "trabalho",
            caminho_rel: "legado.txt",
            raiz_confinamento: &dir_t,
            drive_arquivo_id: None,
            drive_versao: None,
            mime_seguro: "text/plain",
            miniatura_chave: None,
            liberar_local: false,
            agora_ms: 11_400,
        },
    )
    .await?;
    assert_eq!(v_leg_upd.chave_remota, "shared/legado.txt");

    // Outra área tentando gravar a mesma `(destino_id, chave_remota)` -> 409!
    let err_col = repo
        .salvar_vinculo(
            &EntradaVinculoNuvem {
                origem: OrigemVinculo::Area,
                area_id: "marketing".into(),
                caminho_rel: "outro.txt".into(),
                drive_arquivo_id: None,
                drive_versao: None,
                destino_id: dest.id.clone(),
                chave_remota: "shared/legado.txt".into(),
                id_remoto: None,
                etag_remoto: None,
                sha256: sha256_hex(b"x"),
                md5: None,
                tamanho_bytes: 1,
                mime_seguro: "text/plain".into(),
                mtime_ms: 1000,
                estado_local: EstadoLocalVinculo::LocalENuvem,
                miniatura_chave: None,
            },
            11_500,
        )
        .await
        .err()
        .ok_or("colisão de chave_remota deveria falhar 409")?;
    assert_eq!(err_col.status, 409);

    // `apagar_no_remoto` recusa com 409 se vínculo forjado tentar apagar objeto de outra área
    let mut forjado = v_leg_upd.clone();
    forjado.area_id = "marketing".into();
    let tr_sem_delete = TransporteFalso::com_respostas(vec![]);
    let err_del = apagar_no_remoto(&repo, &dest, &forjado, &cred, &tr_sem_delete)
        .await
        .err()
        .ok_or("apagar_no_remoto de outra área deveria falhar 409")?;
    assert_eq!(err_del.status, 409);
    assert!(
        tr_sem_delete
            .recebidas
            .lock()
            .map_err(|_| "lock")?
            .is_empty(),
        "não pode enviar DELETE ao remoto quando validação de posse recusa"
    );

    // `indexar_remoto` em destino compartilhado ignora objetos de outras áreas e do Drive
    let xml_shared = r#"<?xml version="1.0" encoding="UTF-8"?>
    <ListBucketResult><IsTruncated>false</IsTruncated>
      <Contents><Key>shared/areas/trabalho/novo.txt</Key><Size>4</Size><ETag>"e1"</ETag></Contents>
      <Contents><Key>shared/areas/marketing/docs/relatorio.pdf</Key><Size>23</Size><ETag>"et-m"</ETag></Contents>
      <Contents><Key>shared/drive/trabalho/42/atual/docs/relatorio.pdf</Key><Size>22</Size><ETag>"et-d"</ETag></Contents>
    </ListBucketResult>"#;
    let tr_idx = TransporteFalso::com_respostas(vec![TransporteFalso::ok_resp(
        200,
        &[("content-type", "application/xml")],
        xml_shared.as_bytes(),
    )]);
    let res_idx = indexar_remoto(
        &repo, &dest, &cred, &tr_idx, "trabalho", None, "", 100, 11_600,
    )
    .await?;
    assert_eq!(res_idx.vinculados, 1);
    assert!(
        repo.obter_vinculo_area("trabalho", "novo.txt")
            .await?
            .is_some()
    );
    assert!(
        repo.obter_vinculo_area("trabalho", "areas/marketing/docs/relatorio.pdf")
            .await?
            .is_none()
    );

    // Validação de SHA-256 / ETag para proxy inteiro
    assert!(validar_integridade_bytes_completos(&vt.sha256, bytes_t).is_ok());
    assert_eq!(
        validar_integridade_bytes_completos(&vt.sha256, bytes_m)
            .err()
            .map(|e| e.status),
        Some(409)
    );
    assert!(validar_etag_remoto(Some("\"et-t\""), Some("et-t")).is_ok());
    assert_eq!(
        validar_etag_remoto(Some("\"et-t\""), Some("\"et-m\""))
            .err()
            .map(|e| e.status),
        Some(409)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn achado_10_toctou_offload_preserva_versao_nova_e_serializa() -> Res {
    let tmp = tempfile::tempdir()?;
    let repo = preparar_banco(tmp.path()).await?;
    let dest = repo
        .salvar_destino(
            &EntradaDestinoNuvem {
                id: "dst-r2-toctou".into(),
                area_id: Some("trabalho".into()),
                nome: "R2 TOCTOU".into(),
                config: ConfigDestino::R2(ConfigDestinoR2 {
                    account_id: "acc1".into(),
                    bucket: "bkt-toctou".into(),
                    prefixo: "p".into(),
                    endpoint: None,
                    regiao: "auto".into(),
                }),
                cofre_ref: "cofre://R2_TOCTOU".into(),
                somente_leitura: false,
                ativo: true,
                criado_por: "ana".into(),
            },
            20_000,
        )
        .await?;
    let cred = CredencialProvedor::R2(CredenciaisR2 {
        access_key_id: "ak".into(),
        secret_access_key: "sk".into(),
    });
    let area = tmp.path().join("area-toctou");
    std::fs::create_dir_all(area.join("docs"))?;
    let alvo = area.join("docs/nota.txt");
    let antigo = b"versao-antiga-para-offload";
    std::fs::write(&alvo, antigo)?;
    let sha_antigo = sha256_hex(antigo);

    // Transporte que simula edição concorrente em disco exatamente durante o HeadObject pós-envio
    struct TransporteComMutacao {
        caminho_alvo: std::path::PathBuf,
        respostas: Mutex<Vec<RespostaNuvem>>,
    }
    impl TransporteNuvem for TransporteComMutacao {
        fn enviar<'a>(
            &'a self,
            req: RequisicaoNuvem,
            _hosts: &'a [&'a str],
        ) -> FutNuvem<'a, Result<RespostaNuvem, Recusa>> {
            Box::pin(async move {
                if req.metodo == "HEAD" {
                    // Substitui o arquivo no disco por uma versão nova (via rename atômico de novo inode)
                    let novo_tmp = self.caminho_alvo.with_extension("novo.tmp");
                    std::fs::write(&novo_tmp, b"VERSAO_NOVA_CONCORRENTE_NAO_APAGAR")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    std::fs::rename(&novo_tmp, &self.caminho_alvo)
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                }
                self.respostas
                    .lock()
                    .ok()
                    .and_then(|mut v| {
                        if v.is_empty() {
                            None
                        } else {
                            Some(v.remove(0))
                        }
                    })
                    .ok_or_else(|| Recusa::indisponivel("fila esgotada"))
            })
        }
    }

    let tr_mut = TransporteComMutacao {
        caminho_alvo: alvo.clone(),
        respostas: Mutex::new(vec![
            TransporteFalso::ok_resp(200, &[("etag", "\"e1\"")], b""),
            TransporteFalso::ok_resp(
                200,
                &[
                    ("content-length", &antigo.len().to_string()),
                    ("etag", "\"e1\""),
                    ("x-amz-meta-sha256", &sha_antigo),
                ],
                b"",
            ),
        ]),
    };

    let err = enviar_ou_descarregar(
        &repo,
        &dest,
        &cred,
        &tr_mut,
        &PedidoEnvioLocal {
            origem: OrigemVinculo::Area,
            area_id: "trabalho",
            caminho_rel: "docs/nota.txt",
            raiz_confinamento: &area,
            drive_arquivo_id: None,
            drive_versao: None,
            mime_seguro: "text/plain",
            miniatura_chave: None,
            liberar_local: true,
            agora_ms: 20_100,
        },
    )
    .await
    .err()
    .ok_or("substituição concorrente deveria abortar com 409")?;
    assert_eq!(err.status, 409);
    assert_eq!(
        std::fs::read(&alvo)?,
        b"VERSAO_NOVA_CONCORRENTE_NAO_APAGAR",
        "arquivo novo gravado concorrentemente deve permanecer intacto no disco"
    );
    assert!(
        repo.obter_vinculo_area("trabalho", "docs/nota.txt")
            .await?
            .is_none(),
        "vínculo não pode ser gravado como somente_nuvem quando offload é abortado"
    );

    // Serialização em processo: dois descarregamentos simultâneos no mesmo `(area_id, caminho_rel)`
    // executam em ordem sem corromper o disco nem perder dados (o 2º vê 404 após o 1º liberar).
    let alvo2 = area.join("docs/serial.txt");
    let dados2 = b"serializado-ok";
    std::fs::write(&alvo2, dados2)?;
    let sha2 = sha256_hex(dados2);
    let tr_a = TransporteFalso::com_respostas(vec![
        TransporteFalso::ok_resp(200, &[("etag", "\"s1\"")], b""),
        TransporteFalso::ok_resp(
            200,
            &[
                ("content-length", &dados2.len().to_string()),
                ("etag", "\"s1\""),
                ("x-amz-meta-sha256", &sha2),
            ],
            b"",
        ),
    ]);
    let tr_b = TransporteFalso::com_respostas(vec![
        TransporteFalso::ok_resp(200, &[("etag", "\"s2\"")], b""),
        TransporteFalso::ok_resp(
            200,
            &[
                ("content-length", &dados2.len().to_string()),
                ("etag", "\"s2\""),
                ("x-amz-meta-sha256", &sha2),
            ],
            b"",
        ),
    ]);
    let ped_a = PedidoEnvioLocal {
        origem: OrigemVinculo::Area,
        area_id: "trabalho",
        caminho_rel: "docs/serial.txt",
        raiz_confinamento: &area,
        drive_arquivo_id: None,
        drive_versao: None,
        mime_seguro: "text/plain",
        miniatura_chave: None,
        liberar_local: true,
        agora_ms: 20_200,
    };
    let ped_b = PedidoEnvioLocal {
        origem: OrigemVinculo::Area,
        area_id: "trabalho",
        caminho_rel: "docs/serial.txt",
        raiz_confinamento: &area,
        drive_arquivo_id: None,
        drive_versao: None,
        mime_seguro: "text/plain",
        miniatura_chave: None,
        liberar_local: true,
        agora_ms: 20_201,
    };
    let (ra, rb) = tokio::join!(
        Box::pin(enviar_ou_descarregar(&repo, &dest, &cred, &tr_a, &ped_a)),
        Box::pin(enviar_ou_descarregar(&repo, &dest, &cred, &tr_b, &ped_b)),
    );
    assert!(
        ra.is_ok() ^ rb.is_ok(),
        "um deve concluir e o segundo deve ver 404 serializado"
    );
    let v_ser = repo
        .obter_vinculo_area("trabalho", "docs/serial.txt")
        .await?
        .ok_or("vínculo serializado ausente")?;
    assert_eq!(v_ser.estado_local, EstadoLocalVinculo::SomenteNuvem);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn achados_11_e_12_git_dns_pinning_e_literal_pathspecs() -> Res {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = tempfile::tempdir()?;
    let gdir = tmp.path().join("repo-sec-git");
    std::fs::create_dir_all(&gdir)?;
    rodar_git_async(&gdir, &["init", "-b", "main"]).await?;
    std::fs::write(gdir.join("base.txt"), "base\n")?;
    rodar_git_async(&gdir, &["add", "base.txt"]).await?;
    rodar_git_async(
        &gdir,
        &[
            "-c",
            "user.name=Init",
            "-c",
            "user.email=init@local",
            "commit",
            "-m",
            "base",
        ],
    )
    .await?;

    // #12: Arquivo literalmente chamado `*` (estável >= 120 s) NÃO puxa vizinho instável (< 120 s).
    std::fs::write(gdir.join("*"), "estrela-estavel\n")?;
    let _ = filetime_retroceder_5min(&gdir.join("*"))?;
    std::fs::write(gdir.join("vizinho-instavel.txt"), "digitando-agora\n")?;
    let agora_s = time::OffsetDateTime::now_utc().unix_timestamp();

    let res_lit = executar_orq_envio(&gdir, "", "main", None, agora_s).await?;
    assert!(res_lit.commit_sha.is_some());
    assert_eq!(res_lit.arquivos_enviados, vec!["*".to_owned()]);
    assert_eq!(
        res_lit.aguardando_estabilidade,
        vec!["vizinho-instavel.txt".to_owned()]
    );
    let arqs_commit =
        rodar_git_async(&gdir, &["show", "--name-only", "--pretty=format:", "HEAD"]).await?;
    assert!(arqs_commit.lines().any(|l| l.trim() == "*"));
    assert!(!arqs_commit.contains("vizinho-instavel.txt"));

    // #11: Remotos com IP privado, loopback, CGNAT, link-local, IPv6-mapped e host interno são
    // recusados antes de invocar git fetch/push.
    for url_ruim in [
        "https://127.0.0.1/org/repo.git",
        "http://127.0.0.1:8080/org/repo.git",
        "https://10.0.0.5/org/repo.git",
        "https://192.168.1.1/org/repo.git",
        "https://169.254.169.254/latest/meta-data",
        "https://100.64.0.1/org/repo.git",
        "https://[::1]/org/repo.git",
        "https://[::ffff:127.0.0.1]/org/repo.git",
        "https://localhost/org/repo.git",
        "https://intranet/org/repo.git",
    ] {
        let r = executar_orq_envio_com_modo(
            &gdir,
            url_ruim,
            "main",
            None,
            ModoIntegracaoOrqEnvio::FfOnly,
            agora_s + 5,
        )
        .await;
        assert!(
            r.is_err(),
            "URL privada/interna deveria ser recusada: {url_ruim}"
        );
    }

    // #11 DNS rebinding: se o DNS retornar qualquer IP privado misturado, recusa imediatamente;
    // se retornar apenas IP público, resolve UMA única vez e o proxy pinado conecta no IP fixado.
    struct DnsRebind {
        respostas: Vec<Vec<std::net::IpAddr>>,
        chamadas: AtomicUsize,
    }
    impl nucleo_fundacao::ssrf::ResolvedorDns for DnsRebind {
        fn resolver<'a>(
            &'a self,
            _host: &'a str,
            porta: u16,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Vec<std::net::SocketAddr>, Recusa>>
                    + Send
                    + 'a,
            >,
        > {
            let i = self.chamadas.fetch_add(1, Ordering::SeqCst);
            let ips = self
                .respostas
                .get(i)
                .or_else(|| self.respostas.last())
                .cloned()
                .unwrap_or_default();
            Box::pin(async move {
                Ok(ips
                    .into_iter()
                    .map(|ip| std::net::SocketAddr::new(ip, porta))
                    .collect())
            })
        }
    }
    struct ConectorPinadoEspiao {
        porta_local: u16,
        ips_vistos: Mutex<Vec<std::net::SocketAddr>>,
    }
    impl nucleo_nuvem_arquivos::github::ConectorTcpGit for ConectorPinadoEspiao {
        fn conectar<'a>(
            &'a self,
            destino: &'a nucleo_fundacao::ssrf::DestinoPinado,
            _timeout: std::time::Duration,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<Box<dyn nucleo_fundacao::ssrf::FluxoHttp>, Recusa>,
                    > + Send
                    + 'a,
            >,
        > {
            if let Ok(mut g) = self.ips_vistos.lock() {
                g.extend_from_slice(&destino.ips_fixados);
            }
            let p = self.porta_local;
            Box::pin(async move {
                let s = tokio::net::TcpStream::connect(("127.0.0.1", p))
                    .await
                    .map_err(|e| Recusa::indisponivel(format!("conectar espiao: {e}")))?;
                Ok(Box::new(s) as Box<dyn nucleo_fundacao::ssrf::FluxoHttp>)
            })
        }
    }

    let raiz_http = tmp.path().join("http-pin");
    let bare = raiz_http.join("remoto.git");
    std::fs::create_dir_all(&bare)?;
    rodar_git_async(&bare, &["init", "--bare", "-b", "main"]).await?;
    rodar_git_async(&bare, &["config", "http.receivepack", "true"]).await?;
    let (url_cru, srv_pin) = subir_servidor_git_http(raiz_http, None).await?;
    let porta_pin = url::Url::parse(&url_cru)?.port().ok_or("porta")?;
    let url_pin = format!("http://git-rebinding.publico.exemplo:{porta_pin}/remoto.git");

    // 1) DNS com IP privado misturado é bloqueado antes de qualquer conexão TCP
    let dns_misto = DnsRebind {
        respostas: vec![vec![
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34)),
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 50)),
        ]],
        chamadas: AtomicUsize::new(0),
    };
    let con_misto = std::sync::Arc::new(ConectorPinadoEspiao {
        porta_local: porta_pin,
        ips_vistos: Mutex::new(Vec::new()),
    });
    let err_misto = nucleo_nuvem_arquivos::github::executar_orq_envio_com_transporte(
        &gdir,
        &url_pin,
        "main",
        None,
        ModoIntegracaoOrqEnvio::FfOnly,
        agora_s + 10,
        &dns_misto,
        std::sync::Arc::clone(&con_misto)
            as std::sync::Arc<dyn nucleo_nuvem_arquivos::github::ConectorTcpGit>,
    )
    .await;
    assert!(
        err_misto.is_err(),
        "DNS com IP privado misturado deve falhar"
    );
    assert!(con_misto.ips_vistos.lock().map_err(|_| "lock")?.is_empty());

    // 2) DNS que mudaria para 127.0.0.1 na 2ª consulta: resolve só 1 vez e o proxy usa 93.184.216.34!
    let dns_ok = DnsRebind {
        respostas: vec![
            vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                93, 184, 216, 34,
            ))],
            vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))],
        ],
        chamadas: AtomicUsize::new(0),
    };
    let con_ok = std::sync::Arc::new(ConectorPinadoEspiao {
        porta_local: porta_pin,
        ips_vistos: Mutex::new(Vec::new()),
    });
    let res_pin = nucleo_nuvem_arquivos::github::executar_orq_envio_com_transporte(
        &gdir,
        &url_pin,
        "main",
        None,
        ModoIntegracaoOrqEnvio::FfOnly,
        agora_s + 20,
        &dns_ok,
        std::sync::Arc::clone(&con_ok)
            as std::sync::Arc<dyn nucleo_nuvem_arquivos::github::ConectorTcpGit>,
    )
    .await?;
    assert!(res_pin.enviado_ao_remoto);
    assert_eq!(
        dns_ok.chamadas.load(Ordering::SeqCst),
        1,
        "DNS deve ser resolvido uma única vez por operação (imune a DNS rebinding)"
    );
    let ips_usados = con_ok.ips_vistos.lock().map_err(|_| "lock")?.clone();
    assert!(!ips_usados.is_empty());
    assert!(
        ips_usados
            .iter()
            .all(|a| a.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34))),
        "proxy deve conectar exclusivamente ao IP público pinado: {ips_usados:?}"
    );
    srv_pin.abort();
    Ok(())
}

#[tokio::test]
async fn orq_envio_producao_recusa_http_em_texto_claro() -> Res {
    use nucleo_nuvem_arquivos::github::{ModoIntegracaoOrqEnvio, executar_orq_envio_com_modo};

    let tmp = tempfile::tempdir()?;
    let gdir = tmp.path().join("area_http");
    std::fs::create_dir_all(&gdir)?;
    rodar_git_async(&gdir, &["init", "-b", "main"]).await?;

    let arq = gdir.join("nota.txt");
    std::fs::write(&arq, "conteudo\n")?;
    let _ = filetime_retroceder_5min(&arq)?;
    let agora_s = time::OffsetDateTime::now_utc().unix_timestamp();

    let token_segredo = "ghp_segredo_http_nao_enviar_123456";
    let err = match executar_orq_envio_com_modo(
        &gdir,
        "http://github.com/org/repo.git",
        "main",
        Some(token_segredo),
        ModoIntegracaoOrqEnvio::FfOnly,
        agora_s,
    )
    .await
    {
        Ok(_) => return Err("http:// deve ser recusado em produção".into()),
        Err(e) => e,
    };

    assert_eq!(
        err.status, 400,
        "http:// deve retornar Recusa::entrada_invalida (400): {err:?}"
    );
    assert!(
        err.mensagem.contains("https://"),
        "mensagem deve explicar exigência de https://: {}",
        err.mensagem
    );
    assert!(
        !err.mensagem.contains(token_segredo),
        "erro não pode vazar token: {}",
        err.mensagem
    );
    Ok(())
}

#[tokio::test]
async fn orq_envio_recusa_git_symlink_commondir_alternates_e_config_malicioso() -> Res {
    use nucleo_nuvem_arquivos::github::{ModoIntegracaoOrqEnvio, executar_orq_envio_com_modo};

    let agora_s = time::OffsetDateTime::now_utc().unix_timestamp();

    // 1. .git como symlink é recusado com 403.
    {
        let tmp = tempfile::tempdir()?;
        let fora = tmp.path().join("fora");
        std::fs::create_dir_all(&fora)?;
        let gdir = tmp.path().join("area_symlink");
        std::fs::create_dir_all(&gdir)?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&fora, gdir.join(".git"))?;
        #[cfg(windows)]
        std::os::windows::fs::symlink_dir(&fora, gdir.join(".git"))?;

        let Err(err) = executar_orq_envio_com_modo(
            &gdir,
            "https://github.com/org/repo.git",
            "main",
            Some("ghp_teste_s1"),
            ModoIntegracaoOrqEnvio::FfOnly,
            agora_s,
        )
        .await
        else {
            return Err("symlink .git deve ser rejeitado".into());
        };
        assert_eq!(err.status, 403, "symlink .git: {err:?}");
    }

    // 2. .git/commondir, .git/objects/info/alternates, http-alternates e .git/config malicioso -> 403.
    for caso in [
        "commondir",
        "alternates",
        "http-alternates",
        "config_malicioso",
    ] {
        let tmp = tempfile::tempdir()?;
        let gdir = tmp.path().join(format!("area_{caso}"));
        std::fs::create_dir_all(&gdir)?;
        rodar_git_async(&gdir, &["init", "-b", "main"]).await?;

        match caso {
            "commondir" => {
                std::fs::write(gdir.join(".git/commondir"), "../outro\n")?;
            }
            "alternates" => {
                let info = gdir.join(".git/objects/info");
                std::fs::create_dir_all(&info)?;
                std::fs::write(info.join("alternates"), "/tmp/outro\n")?;
            }
            "http-alternates" => {
                let info = gdir.join(".git/objects/info");
                std::fs::create_dir_all(&info)?;
                std::fs::write(info.join("http-alternates"), "https://evil.invalid/obj\n")?;
            }
            "config_malicioso" => {
                std::fs::write(
                    gdir.join(".git/config"),
                    "[core]\n\tworktree = /etc\n[http \"https://evil.invalid\"]\n\tsslVerify = false\n",
                )?;
            }
            _ => unreachable!(),
        }

        let Err(err) = executar_orq_envio_com_modo(
            &gdir,
            "https://github.com/org/repo.git",
            "main",
            Some("ghp_teste_s1"),
            ModoIntegracaoOrqEnvio::FfOnly,
            agora_s,
        )
        .await
        else {
            return Err(format!("caso {caso} deve retornar 403").into());
        };
        assert_eq!(err.status, 403, "caso {caso} deve retornar 403: {err:?}");
    }

    Ok(())
}
