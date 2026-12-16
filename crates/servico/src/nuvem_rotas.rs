//! Rotas `/api/v1/nuvem/*` e `/api/v1/areas/{area}/nuvem/*` + proxy em fluxo `Range 206` para
//! arquivos `somente_nuvem` da Área e do Drive da empresa (`docs/sincronizacao-nuvem.md`).
//!
//! Segurança:
//! - Credenciais vivem exclusivamente no Cofre (`chaves_cofre` via `cofre://nome`), nunca voltam
//!   em `GET`, erro ou auditoria;
//! - Criação/remoção de destino, políticas e remoção remota de objeto exigem administrador +
//!   prova de Nível 3 (`exigir_nivel3`, `CM-27`) e `Idempotency-Key`;
//! - Proxy `Range` aplica sempre `CSP_CONTEUDO`, `nosniff`, `Content-Disposition: attachment`,
//!   `Cross-Origin-Resource-Policy: same-origin`, `Cache-Control: no-store` e `Content-Type`
//!   conferido por assinatura (`mime_conteudo_seguro`), sem redirecionar a URL externa.

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::HashSet;
use std::io::{Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::sync::{Arc, Mutex, OnceLock};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path as AxPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use nucleo_arquivos_eventos::c5::PapelConta;
use nucleo_arquivos_eventos::c5::arquivos_e_previas::EscopoAcessoConta;
use nucleo_arquivos_eventos::drive::ChamadorArea;
use nucleo_fundacao::Recusa;
use nucleo_nuvem_arquivos::dominio::{
    ConfigDestino, DestinoNuvem, EstadoLocalVinculo, EstadoTrabalhoNuvem, ModoPolitica,
    OrigemVinculo, ProvedorNuvem, TETO_FAIXA_NUVEM_BYTES, TIMEOUT_TRABALHO_ORFAO_MS,
    TipoTrabalhoNuvem, VinculoNuvem, gerar_id_opaco, validar_caminho_relativo,
};
use nucleo_nuvem_arquivos::http_ssrf::ClienteHttpsSsrf;
use nucleo_nuvem_arquivos::motor::{
    CredencialProvedor, PedidoEnvioLocal, apagar_no_remoto, avaliar_politica_area,
    enviar_ou_descarregar, indexar_remoto, ler_faixa_remota, ler_prefixo_confinado, testar_destino,
    trazer_para_disco, validar_etag_remoto, validar_integridade_bytes_completos,
    validar_sha256_calculado,
};
use nucleo_nuvem_arquivos::repositorio::{
    EntradaDestinoNuvem, EntradaPoliticaNuvem, EntradaTrabalhoNuvem,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::api::ErroApi;
use crate::config::validar_area_id;
use crate::i2_comum::{
    com_idempotencia, exigir_acao, exigir_admin_pessoa, exigir_chave_idempotencia, exigir_humano,
    exigir_nivel3, json_corpo,
};
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, util};

/// Rotas `/api/v1` da sincronização em nuvem (na mesma ordem do bloco em `api_v1::ROTAS`).
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/nuvem/destinos"),
    ("POST", "/api/v1/nuvem/destinos"),
    ("DELETE", "/api/v1/nuvem/destinos/{id}"),
    ("POST", "/api/v1/nuvem/destinos/{id}/testar"),
    ("GET", "/api/v1/areas/{area}/nuvem/vinculos"),
    ("POST", "/api/v1/areas/{area}/nuvem/enviar"),
    ("POST", "/api/v1/areas/{area}/nuvem/trazer"),
    ("POST", "/api/v1/areas/{area}/nuvem/indexar"),
    ("DELETE", "/api/v1/areas/{area}/nuvem/vinculos/{id}"),
    ("GET", "/api/v1/areas/{area}/nuvem/politicas"),
    ("POST", "/api/v1/areas/{area}/nuvem/politicas"),
    ("DELETE", "/api/v1/areas/{area}/nuvem/politicas/{id}"),
    ("GET", "/api/v1/areas/{area}/nuvem/trabalhos"),
];

pub const ACAO_N3_DESTINO_SALVAR: &str = "nuvem.destino.salvar";
pub const ACAO_N3_DESTINO_REMOVER: &str = "nuvem.destino.remover";
pub const ACAO_N3_APAGAR_REMOTO: &str = "nuvem.vinculo.apagar_remoto";
pub const ACAO_N3_POLITICA_SALVAR: &str = "nuvem.politica.salvar";
pub const ACAO_N3_POLITICA_REMOVER: &str = "nuvem.politica.remover";

pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route(
            "/api/v1/nuvem/destinos",
            get(listar_destinos).post(salvar_destino),
        )
        .route("/api/v1/nuvem/destinos/{id}", delete(remover_destino))
        .route(
            "/api/v1/nuvem/destinos/{id}/testar",
            post(testar_destino_rota),
        )
        .route("/api/v1/areas/{area}/nuvem/vinculos", get(listar_vinculos))
        .route(
            "/api/v1/areas/{area}/nuvem/enviar",
            post(enviar_ou_arquivar),
        )
        .route(
            "/api/v1/areas/{area}/nuvem/trazer",
            post(trazer_arquivo_rota),
        )
        .route(
            "/api/v1/areas/{area}/nuvem/indexar",
            post(indexar_remoto_rota),
        )
        .route(
            "/api/v1/areas/{area}/nuvem/vinculos/{id}",
            delete(remover_vinculo_rota),
        )
        .route(
            "/api/v1/areas/{area}/nuvem/politicas",
            get(listar_politicas).post(salvar_politica),
        )
        .route(
            "/api/v1/areas/{area}/nuvem/politicas/{id}",
            delete(remover_politica),
        )
        .route(
            "/api/v1/areas/{area}/nuvem/trabalhos",
            get(listar_trabalhos),
        )
}

/// Gancho chamado na subida do laço `i2_manutencao`.
pub(crate) async fn ao_subir(_srv: &Srv, _nucleo: &NucleoDominio) -> Result<(), Recusa> {
    Ok(())
}

/// Intervalo mínimo entre execuções automáticas de uma mesma política (5 min).
const COOLDOWN_POLITICA_MS: i64 = 5 * 60 * 1000;

/// Conjunto em memória de políticas já em execução em segundo plano (evita corridas entre pulsos).
static POLITICAS_EM_CURSO: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

struct GuardaPoliticaEmCurso(String);

impl GuardaPoliticaEmCurso {
    fn adquirir(id: &str) -> Option<Self> {
        let m = POLITICAS_EM_CURSO.get_or_init(|| Mutex::new(HashSet::new()));
        let mut g = m.lock().ok()?;
        if g.insert(id.to_owned()) {
            Some(Self(id.to_owned()))
        } else {
            None
        }
    }
}

impl Drop for GuardaPoliticaEmCurso {
    fn drop(&mut self) {
        if let Some(m) = POLITICAS_EM_CURSO.get()
            && let Ok(mut g) = m.lock()
        {
            g.remove(&self.0);
        }
    }
}

/// Gancho periódico (30 s) do laço `i2_manutencao`:
/// 1. Reconcilia trabalhos `rodando` órfãos (rápido, SQLite);
/// 2. Dispara políticas opt-in ativas (`habilitada=1 && pausada=0`) em tarefas `tokio::spawn`
///    desacopladas, gravando `ultima_rodada_em` ANTES de iniciar para nunca estourar o prazo de
///    10 s do módulo nem entrar em loop de abortar/reiniciar uploads multipart.
pub async fn manutencao(srv: &Srv, nucleo: &NucleoDominio, agora_ms: i64) -> Vec<(String, u64)> {
    let mut metricas = Vec::new();
    match nucleo
        .nuvem_arquivos
        .reconciliar_trabalhos_orfaos(agora_ms, TIMEOUT_TRABALHO_ORFAO_MS)
        .await
    {
        Ok(n) => metricas.push(("nuvem.trabalhos_orfaos_reconciliados".to_owned(), n)),
        Err(e) => {
            util::registrar(&format!(
                "nuvem: reconciliar_trabalhos_orfaos falhou ({})",
                e.status
            ));
        }
    }

    let Some(nucleo_arc) = srv.nucleo().cloned() else {
        return metricas;
    };
    let politicas = match nucleo.nuvem_arquivos.listar_politicas(None).await {
        Ok(p) => p,
        Err(_) => return metricas,
    };
    let mut disparadas = 0u64;
    for pol in politicas {
        if !pol.habilitada || pol.pausada {
            continue;
        }
        if let Some(ult) = pol.ultima_rodada_em
            && agora_ms.saturating_sub(ult) < COOLDOWN_POLITICA_MS
        {
            continue;
        }
        let Ok(Some(dest)) = nucleo.nuvem_arquivos.obter_destino(&pol.destino_id).await else {
            continue;
        };
        if !dest.ativo || dest.somente_leitura {
            continue;
        }
        if let Some(ref d_area) = dest.area_id
            && d_area != &pol.area_id
        {
            let _ = nucleo
                .nuvem_arquivos
                .marcar_rodada_politica(&pol.id, agora_ms, Some("Destino pertence a outra área."))
                .await;
            continue;
        }
        // `raiz_area` recusa área arquivada (`reg.arquivada`) e caminhos proibidos do sistema.
        let Ok(raiz) = raiz_area(nucleo, &pol.area_id).await else {
            continue;
        };
        let Some(guarda) = GuardaPoliticaEmCurso::adquirir(&pol.id) else {
            continue;
        };
        // Marca a rodada ANTES de disparar a tarefa em segundo plano para garantir o cooldown de
        // 5 min mesmo que um upload grande leve vários segundos.
        let _ = nucleo
            .nuvem_arquivos
            .marcar_rodada_politica(&pol.id, agora_ms, None)
            .await;
        let n_cl = Arc::clone(&nucleo_arc);
        tokio::spawn(async move {
            let _guarda = guarda;
            let cred = match abrir_credencial_destino(&n_cl, &pol.criado_por, true, &dest).await {
                Ok(c) => c,
                Err(e) => {
                    let _ = n_cl
                        .nuvem_arquivos
                        .marcar_rodada_politica(
                            &pol.id,
                            crate::nucleo::agora_ms(),
                            Some(&e.mensagem),
                        )
                        .await;
                    return;
                }
            };
            let transporte = ClienteHttpsSsrf::novo();
            if let Err(e) = avaliar_politica_area(
                &n_cl.nuvem_arquivos,
                &pol,
                &dest,
                &cred,
                &transporte,
                &raiz,
                3,
                agora_ms,
            )
            .await
            {
                let _ = n_cl
                    .nuvem_arquivos
                    .marcar_rodada_politica(&pol.id, crate::nucleo::agora_ms(), Some(&e.mensagem))
                    .await;
            }
        });
        disparadas += 1;
    }
    if disparadas > 0 {
        metricas.push(("nuvem.politicas_disparadas".to_owned(), disparadas));
    }
    metricas
}

/// Despacho das ações `nuvem_*` da ferramenta MCP `drive`, estritamente limitado à área da
/// conversa e sem nunca expor segredos do Cofre.
#[allow(clippy::too_many_arguments)]
pub async fn executar_acao_mcp(
    nucleo: &NucleoDominio,
    chamador: &ChamadorArea,
    pessoa: &str,
    eh_admin: bool,
    area_id: &str,
    acao: &str,
    args: &Value,
    agora_ms: i64,
) -> Result<String, Recusa> {
    let exige_escrita = match acao {
        "nuvem_destinos" | "nuvem_vinculos" | "nuvem_trabalhos" => false,
        "nuvem_enviar" | "nuvem_trazer" | "nuvem_indexar" => true,
        outra => {
            return Err(Recusa::entrada_invalida(format!(
                "Ação de nuvem desconhecida: {outra}"
            )));
        }
    };

    // Autorização completa por área (PS-A4 / C3-23.2): bloqueia so_apps, conta sem escopo
    // completo, removida da área, somente_leitura em escrita e área arquivada.
    if !matches!(chamador, ChamadorArea::Sistema) {
        let pessoa_norm = pessoa.trim().to_ascii_lowercase();
        let escopo: Option<String> = sqlx::query_scalar(
            "SELECT escopo_acesso FROM auth_contas WHERE lower(pessoa) = ?1 OR lower(email) = ?1 LIMIT 1",
        )
        .bind(&pessoa_norm)
        .fetch_optional(nucleo.pool_nucleo())
        .await
        .map_err(|e| Recusa::erro_interno(format!("consultar escopo_acesso MCP: {e}")))?;
        if escopo.as_deref() != Some("completo") {
            return Err(Recusa::proibido(
                "Conta sem escopo completo (ou so_apps) não acessa nuvem via MCP (PS-A4).",
            ));
        }
    }
    nucleo_arquivos_eventos::drive::autorizar_area_pool(
        nucleo.pool_nucleo(),
        chamador,
        area_id,
        exige_escrita,
    )
    .await?;
    let reg_area = nucleo
        .areas_srv
        .obter_area(area_id)
        .await?
        .ok_or_else(|| Recusa::nao_encontrado("Área não encontrada."))?;
    if reg_area.arquivada {
        return Err(Recusa::conflito("Esta área está arquivada."));
    }

    match acao {
        "nuvem_destinos" => {
            let dests = nucleo.nuvem_arquivos.listar_destinos(Some(area_id)).await?;
            let lista: Vec<Value> = dests.iter().map(DestinoNuvem::visao_publica).collect();
            Ok(json!({ "destinos": lista }).to_string())
        }
        "nuvem_vinculos" => {
            let pasta = args.get("pasta").and_then(Value::as_str).unwrap_or("");
            let origem_f = match args.get("origem").and_then(Value::as_str) {
                Some("drive") => Some(OrigemVinculo::Drive),
                Some("area") => Some(OrigemVinculo::Area),
                _ => None,
            };
            let lista = nucleo
                .nuvem_arquivos
                .buscar_vinculos(origem_f, area_id, pasta, None, 200)
                .await?;
            let itens: Vec<_> = lista.into_iter().map(|(v, _s)| v).collect();
            Ok(json!({ "vinculos": itens }).to_string())
        }
        "nuvem_trabalhos" => {
            let trabs = nucleo.nuvem_arquivos.listar_trabalhos(area_id, 50).await?;
            Ok(json!({ "trabalhos": trabs }).to_string())
        }
        "nuvem_enviar" => {
            let destino_id = args
                .get("destino_id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| Recusa::entrada_invalida("Informe destino_id."))?;
            let dest = nucleo
                .nuvem_arquivos
                .obter_destino(destino_id)
                .await?
                .ok_or_else(|| Recusa::nao_encontrado("Destino de nuvem não encontrado."))?;
            if let Some(ref d_area) = dest.area_id
                && d_area != area_id
            {
                return Err(Recusa::proibido("Destino pertence a outra área."));
            }
            if !dest.ativo {
                return Err(Recusa::conflito("Destino de nuvem está desativado."));
            }
            if dest.somente_leitura {
                return Err(Recusa::proibido(
                    "Destino de nuvem está em modo somente leitura.",
                ));
            }
            let origem = match args.get("origem").and_then(Value::as_str).unwrap_or("area") {
                "drive" => OrigemVinculo::Drive,
                _ => OrigemVinculo::Area,
            };
            let liberar_local = args
                .get("liberar_local")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let (caminho_rel, raiz_conf, drive_id) = match origem {
                OrigemVinculo::Area => {
                    let cam = validar_caminho_relativo(
                        args.get("caminho").and_then(Value::as_str).unwrap_or(""),
                        false,
                    )?;
                    if crate::arquivos::classificar_sensivel(&cam)
                        != crate::arquivos::NivelSensivel::Normal
                    {
                        return Err(Recusa::proibido(
                            "Caminho sensível/trancado não pode ser enviado via nuvem (PS-A6).",
                        ));
                    }
                    if liberar_local && crate::arquivos::eh_execucao_automatica(&cam) && !eh_admin {
                        return Err(Recusa::proibido(
                            "Arquivo de execução automática exige administrador para liberar do disco (PS-A7).",
                        ));
                    }
                    let raiz = raiz_area(nucleo, area_id)
                        .await
                        .map_err(|e| Recusa::nova(e.status, e.mensagem))?;
                    (cam, raiz, None)
                }
                OrigemVinculo::Drive => {
                    let did = args
                        .get("drive_arquivo_id")
                        .and_then(Value::as_i64)
                        .ok_or_else(|| Recusa::entrada_invalida("Informe drive_arquivo_id."))?;
                    let det = nucleo.drive.detalhe_na_area(chamador, pessoa, did).await?;
                    let area_arq = nucleo.drive.area_do_arquivo(did).await?;
                    let area_efetiva = area_arq
                        .as_deref()
                        .unwrap_or(nucleo.areas_srv.area_padrao());
                    if area_efetiva != area_id {
                        return Err(Recusa::proibido("Arquivo do Drive pertence a outra área."));
                    }
                    let cam = validar_caminho_relativo(&det.arquivo.caminho, false)?;
                    (cam, nucleo.drive.raiz().to_path_buf(), Some(did))
                }
            };
            let cred = abrir_credencial_destino(nucleo, pessoa, eh_admin, &dest)
                .await
                .map_err(|e| Recusa::nova(e.status, e.mensagem))?;
            let transporte = ClienteHttpsSsrf::novo();
            let prefixo_arq = ler_prefixo_confinado(&raiz_conf, &caminho_rel, 1024)?;
            let nome = caminho_rel.rsplit('/').next().unwrap_or("arquivo");
            let mime = crate::arquivos::mime_conteudo_seguro(nome, &prefixo_arq);
            let vinc = enviar_ou_descarregar(
                &nucleo.nuvem_arquivos,
                &dest,
                &cred,
                &transporte,
                &PedidoEnvioLocal {
                    origem,
                    area_id,
                    caminho_rel: &caminho_rel,
                    raiz_confinamento: &raiz_conf,
                    drive_arquivo_id: drive_id,
                    drive_versao: None,
                    mime_seguro: mime,
                    miniatura_chave: None,
                    liberar_local,
                    agora_ms,
                },
            )
            .await?;
            Ok(json!({ "ok": true, "vinculo": vinc }).to_string())
        }
        "nuvem_trazer" => {
            let vinculo = if let Some(vid) = args.get("vinculo_id").and_then(Value::as_str) {
                nucleo.nuvem_arquivos.obter_vinculo(vid).await?
            } else if let Some(did) = args.get("drive_arquivo_id").and_then(Value::as_i64) {
                nucleo.nuvem_arquivos.obter_vinculo_drive(did, None).await?
            } else {
                let cam = validar_caminho_relativo(
                    args.get("caminho").and_then(Value::as_str).unwrap_or(""),
                    false,
                )?;
                nucleo
                    .nuvem_arquivos
                    .obter_vinculo_area(area_id, &cam)
                    .await?
            }
            .filter(|v| v.area_id == area_id)
            .ok_or_else(|| Recusa::nao_encontrado("Vínculo de nuvem não encontrado."))?;
            let dest = nucleo
                .nuvem_arquivos
                .obter_destino(&vinculo.destino_id)
                .await?
                .ok_or_else(|| Recusa::nao_encontrado("Destino do vínculo ausente."))?;
            if !dest.ativo {
                return Err(Recusa::conflito("Destino de nuvem está desativado."));
            }
            let raiz_conf = match vinculo.origem {
                OrigemVinculo::Area => {
                    if crate::arquivos::classificar_sensivel(&vinculo.caminho_rel)
                        != crate::arquivos::NivelSensivel::Normal
                    {
                        return Err(Recusa::proibido(
                            "Caminho sensível/trancado não pode ser hidratado via nuvem (PS-A6).",
                        ));
                    }
                    if crate::arquivos::eh_execucao_automatica(&vinculo.caminho_rel) && !eh_admin {
                        return Err(Recusa::proibido(
                            "Arquivo de execução automática exige administrador (PS-A7).",
                        ));
                    }
                    raiz_area(nucleo, area_id)
                        .await
                        .map_err(|e| Recusa::nova(e.status, e.mensagem))?
                }
                OrigemVinculo::Drive => nucleo.drive.raiz().to_path_buf(),
            };
            let cred = abrir_credencial_destino(nucleo, pessoa, eh_admin, &dest)
                .await
                .map_err(|e| Recusa::nova(e.status, e.mensagem))?;
            let transporte = ClienteHttpsSsrf::novo();
            let hidratado = trazer_para_disco(
                &nucleo.nuvem_arquivos,
                &dest,
                &vinculo,
                &cred,
                &transporte,
                &raiz_conf,
                agora_ms,
            )
            .await?;
            Ok(json!({ "ok": true, "vinculo": hidratado }).to_string())
        }
        "nuvem_indexar" => {
            let destino_id = args
                .get("destino_id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| Recusa::entrada_invalida("Informe destino_id."))?;
            let dest = nucleo
                .nuvem_arquivos
                .obter_destino(destino_id)
                .await?
                .ok_or_else(|| Recusa::nao_encontrado("Destino não encontrado."))?;
            if let Some(ref d_area) = dest.area_id
                && d_area != area_id
            {
                return Err(Recusa::proibido("Destino pertence a outra área."));
            }
            if !dest.ativo {
                return Err(Recusa::conflito("Destino de nuvem está desativado."));
            }
            let raiz = raiz_area(nucleo, area_id)
                .await
                .map_err(|e| Recusa::nova(e.status, e.mensagem))?;
            let prefixo = args.get("prefixo").and_then(Value::as_str).unwrap_or("");
            let cred = abrir_credencial_destino(nucleo, pessoa, eh_admin, &dest)
                .await
                .map_err(|e| Recusa::nova(e.status, e.mensagem))?;
            let transporte = ClienteHttpsSsrf::novo();
            let resumo = indexar_remoto(
                &nucleo.nuvem_arquivos,
                &dest,
                &cred,
                &transporte,
                area_id,
                Some(&raiz),
                prefixo,
                2_000,
                agora_ms,
            )
            .await?;
            Ok(json!({ "ok": true, "resumo": resumo }).to_string())
        }
        outra => Err(Recusa::entrada_invalida(format!(
            "Ação de nuvem desconhecida: {outra}"
        ))),
    }
}

async fn raiz_area(nucleo: &NucleoDominio, area_id: &str) -> Result<std::path::PathBuf, ErroApi> {
    let reg = nucleo
        .areas_srv
        .obter_area(area_id)
        .await
        .map_err(recusa_para_erro)?
        .ok_or_else(|| {
            ErroApi::novo(404, "recurso.nao_encontrado", "Área não encontrada.", false)
        })?;
    if reg.arquivada {
        return Err(ErroApi::novo(
            409,
            "area.arquivada",
            "Área arquivada não aceita sincronização em nuvem.",
            false,
        ));
    }
    let raiz = std::path::PathBuf::from(&reg.caminho);
    if crate::config::caminho_raiz_proibido(&raiz) {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Raiz da área aponta para caminho proibido do sistema.",
            false,
        ));
    }
    if let Ok(canon) = std::fs::canonicalize(&raiz)
        && crate::config::caminho_raiz_proibido(&canon)
    {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Raiz da área resolve para caminho proibido do sistema.",
            false,
        ));
    }
    Ok(raiz)
}

// ------------------------------------------------------------ resolução de credencial no Cofre

/// Abre o segredo referenciado por `destino.cofre_ref` (`cofre://<nome>`) via `RepositorioC5` e
/// `nucleo.cofre`, retornando a credencial tipada pronta para o adaptador do provedor.
pub(crate) async fn abrir_credencial_destino(
    nucleo: &NucleoDominio,
    pessoa: &str,
    eh_admin: bool,
    destino: &DestinoNuvem,
) -> Result<CredencialProvedor, ErroApi> {
    let cfg = destino.config_tipada().map_err(recusa_para_erro)?;
    let nome_chave = destino
        .cofre_ref
        .strip_prefix("cofre://")
        .ok_or_else(|| {
            ErroApi::novo(
                501,
                "servidor.nao_ligado",
                "Cofres externos (pass://, op://) ainda não estão ligados para destinos de nuvem; use cofre://<nome>.",
                false,
            )
        })?;
    let ctx_destino = format!("nuvem:{}", destino.id);
    let agora = util::agora_unix();
    let resolvida = match nucleo
        .c5
        .resolver_chave_por_nome(
            &ctx_destino,
            PapelConta::Administrador,
            EscopoAcessoConta::Completo,
            &nucleo.cofre,
            nome_chave,
            agora,
        )
        .await
    {
        Ok(r) => Ok(r),
        Err(e) if e.status == 404 => {
            let dono = destino.criado_por.trim();
            let res_dono = if !dono.is_empty() {
                nucleo
                    .c5
                    .resolver_chave_por_nome(
                        dono,
                        PapelConta::Administrador,
                        EscopoAcessoConta::Completo,
                        &nucleo.cofre,
                        nome_chave,
                        agora,
                    )
                    .await
            } else {
                Err(e)
            };
            match res_dono {
                Ok(r) => Ok(r),
                Err(e2) if e2.status == 404 && eh_admin && pessoa != dono => {
                    nucleo
                        .c5
                        .resolver_chave_por_nome(
                            pessoa,
                            PapelConta::Administrador,
                            EscopoAcessoConta::Completo,
                            &nucleo.cofre,
                            nome_chave,
                            agora,
                        )
                        .await
                }
                Err(e2) => Err(e2),
            }
        }
        Err(e) => Err(e),
    }
    .map_err(|e| {
        ErroApi::novo(
            502,
            "nuvem.credencial_indisponivel",
            &format!(
                "Não foi possível abrir a credencial do destino no Cofre: {}",
                e.mensagem
            ),
            false,
        )
    })?;
    CredencialProvedor::de_cofre_json(&cfg, &resolvida.valor_aberto).map_err(recusa_para_erro)
}

// ------------------------------------------------------------ proxy em fluxo (Range 206, texto, miniatura)

/// Serve conteúdo de um arquivo `somente_nuvem` em proxy `Range 206`/`416` com cabeçalhos de
/// segurança canônicos (`CSP_CONTEUDO`, `nosniff`, `attachment`, `CORP: same-origin`, `no-store`).
/// Usado por `arquivos::conteudo_comum` (Área) e `nucleo_rotas_api::get_drive_arquivo_conteudo` (Drive).
/// Recusa leitura/serviço quando o vínculo em nuvem está em estado `erro` (`409 Conflict`).
#[allow(clippy::result_large_err)]
pub(crate) fn recusar_vinculo_em_erro(vinculo: &VinculoNuvem) -> Result<(), ErroApi> {
    if vinculo.estado_local == EstadoLocalVinculo::Erro {
        return Err(ErroApi::novo(
            409,
            "nuvem.vinculo_em_erro",
            "Vínculo em nuvem está em estado de erro ou conflito; verifique ou reenvie o arquivo.",
            false,
        ));
    }
    Ok(())
}

pub(crate) async fn servir_conteudo_nuvem(
    srv: &Srv,
    nucleo: &NucleoDominio,
    pessoa: &str,
    eh_admin: bool,
    cabecalhos: &HeaderMap,
    somente_cabeca: bool,
    vinculo: &VinculoNuvem,
) -> Response {
    if let Err(err) = recusar_vinculo_em_erro(vinculo) {
        return err.into_response();
    }
    let destino = match nucleo
        .nuvem_arquivos
        .obter_destino(&vinculo.destino_id)
        .await
    {
        Ok(Some(d)) if d.ativo => d,
        Ok(_) => {
            return ErroApi::novo(
                503,
                "nuvem.destino_indisponivel",
                "Destino de nuvem deste arquivo está inativo ou ausente.",
                true,
            )
            .into_response();
        }
        Err(e) => return recusa_para_erro(e).into_response(),
    };
    let nome = vinculo.caminho_rel.rsplit('/').next().unwrap_or("arquivo");
    let total = vinculo.tamanho_bytes;
    let etag = format!("\"nuv-{}-{}\"", vinculo.id, &vinculo.sha256[..16]);

    let aplicar_base = |h: &mut HeaderMap, mime: &'static str| {
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
        h.insert(
            header::CONTENT_DISPOSITION,
            crate::arquivos::content_disposition_anexo(nome),
        );
        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        h.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        h.insert(
            "cross-origin-resource-policy",
            HeaderValue::from_static("same-origin"),
        );
        if let Ok(v) = HeaderValue::from_str(&etag) {
            h.insert(header::ETAG, v);
        }
    };

    if crate::arquivos::casa_if_none_match(cabecalhos, &etag) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        aplicar_base(resp.headers_mut(), "application/octet-stream");
        return resp;
    }

    let range_cab = cabecalhos.get(header::RANGE).and_then(|v| v.to_str().ok());
    let (status_alvo, ini, fim_inc, content_range) = if let Some(rc) = range_cab
        && crate::arquivos::if_range_permite(cabecalhos, &etag)
    {
        match crate::arquivos::analisar_range(rc, total) {
            crate::arquivos::FaixaResultado::Insatisfazivel => {
                let mut resp = ErroApi::novo(
                    416,
                    "recurso.faixa_invalida",
                    "Faixa pedida fora do tamanho do arquivo.",
                    false,
                )
                .into_response();
                if let Ok(v) = HeaderValue::from_str(&format!("bytes */{total}")) {
                    resp.headers_mut().insert(header::CONTENT_RANGE, v);
                }
                return resp;
            }
            crate::arquivos::FaixaResultado::Parcial { ini, fim } => {
                // Teto de 8 MiB por resposta de faixa (igual SFTP ler_faixa): o <video> pede o próximo bloco.
                let fim_cap = fim.min(ini.saturating_add(TETO_FAIXA_NUVEM_BYTES - 1));
                (
                    StatusCode::PARTIAL_CONTENT,
                    ini,
                    fim_cap,
                    Some(format!("bytes {ini}-{fim_cap}/{total}")),
                )
            }
            crate::arquivos::FaixaResultado::Ignorar => {
                if total == 0 {
                    (StatusCode::OK, 0, 0, None)
                } else {
                    (StatusCode::OK, 0, total - 1, None)
                }
            }
        }
    } else if total == 0 {
        (StatusCode::OK, 0, 0, None)
    } else if total > TETO_FAIXA_NUVEM_BYTES {
        // Pedido sem Range para arquivo > 8 MiB: devolve 206 do primeiro bloco de 8 MiB ou
        // transfere em stream; para download completo (> 8 MiB), fazemos stream em blocos de 8 MiB.
        (StatusCode::OK, 0, total - 1, None)
    } else {
        (StatusCode::OK, 0, total - 1, None)
    };

    if somente_cabeca || total == 0 {
        let len = if total == 0 {
            0
        } else {
            fim_inc.saturating_sub(ini).saturating_add(1)
        };
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = status_alvo;
        aplicar_base(
            resp.headers_mut(),
            mime_estatico_conhecido(&vinculo.mime_seguro),
        );
        if let Some(cr) = content_range
            && let Ok(v) = HeaderValue::from_str(&cr)
        {
            resp.headers_mut().insert(header::CONTENT_RANGE, v);
        }
        resp.headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        return resp;
    }

    // Mesmos tetos de fluxo simultâneo do servidor (PS-A11).
    let chave_pessoa = format!("p:{pessoa}");
    let Some(vaga_p) = srv
        .streams_arquivos
        .pegar(&chave_pessoa, crate::arquivos::TETO_STREAMS_PESSOA)
    else {
        return crate::arquivos::erro_429("Limite de streams simultâneos por pessoa atingido.", 5);
    };
    let Some(vaga_g) = srv
        .streams_arquivos
        .pegar("__global__", crate::arquivos::TETO_STREAMS_GLOBAL)
    else {
        return crate::arquivos::erro_429("Limite global de streams de arquivos atingido.", 5);
    };

    let cred = match abrir_credencial_destino(nucleo, pessoa, eh_admin, &destino).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let transporte = ClienteHttpsSsrf::novo();

    // Para faixa única (<= 8 MiB), busca direto, confere ETag/SHA-256 (quando arquivo inteiro) e
    // assinatura real dos primeiros bytes.
    if fim_inc.saturating_sub(ini) < TETO_FAIXA_NUVEM_BYTES {
        let _vagas = (vaga_p, vaga_g);
        let faixa =
            match ler_faixa_remota(&destino, vinculo, &cred, &transporte, ini, fim_inc).await {
                Ok(f) => f,
                Err(e) => return recusa_para_erro(e).into_response(),
            };
        if faixa.status == 416 {
            let mut resp = ErroApi::novo(
                416,
                "recurso.faixa_invalida",
                "Faixa pedida fora do tamanho do arquivo.",
                false,
            )
            .into_response();
            if let Ok(v) = HeaderValue::from_str(&format!("bytes */{}", faixa.tamanho_total)) {
                resp.headers_mut().insert(header::CONTENT_RANGE, v);
            }
            return resp;
        }
        if let Err(e) = validar_etag_remoto(vinculo.etag_remoto.as_deref(), faixa.etag.as_deref()) {
            return recusa_para_erro(e).into_response();
        }
        if ini == 0 && fim_inc.saturating_add(1) == total {
            if faixa.bytes.len() as u64 != total {
                return ErroApi::novo(
                    502,
                    "nuvem.integridade_divergente",
                    "Tamanho do objeto remoto divergiu do vínculo registrado.",
                    true,
                )
                .into_response();
            }
            if let Err(e) = validar_integridade_bytes_completos(&vinculo.sha256, &faixa.bytes) {
                return recusa_para_erro(e).into_response();
            }
        }
        let mime = if ini == 0 {
            crate::arquivos::mime_conteudo_seguro(nome, &faixa.bytes[..faixa.bytes.len().min(1024)])
        } else {
            mime_estatico_conhecido(&vinculo.mime_seguro)
        };
        let len = faixa.bytes.len();
        if status_alvo == StatusCode::PARTIAL_CONTENT && len == 0 {
            let mut resp = ErroApi::novo(
                416,
                "recurso.faixa_invalida",
                "Faixa pedida fora do tamanho do arquivo.",
                false,
            )
            .into_response();
            if let Ok(v) = HeaderValue::from_str(&format!("bytes */{}", faixa.tamanho_total)) {
                resp.headers_mut().insert(header::CONTENT_RANGE, v);
            }
            return resp;
        }
        let content_range_efetivo = if status_alvo == StatusCode::PARTIAL_CONTENT {
            Some(calcular_content_range_efetivo(
                ini,
                len,
                faixa.tamanho_total,
                faixa.content_range.as_deref(),
            ))
        } else {
            content_range
        };
        let mut resp = Response::new(Body::from(faixa.bytes));
        *resp.status_mut() = status_alvo;
        aplicar_base(resp.headers_mut(), mime);
        if let Some(cr) = content_range_efetivo
            && let Ok(v) = HeaderValue::from_str(&cr)
        {
            resp.headers_mut().insert(header::CONTENT_RANGE, v);
        }
        resp.headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        return resp;
    }

    // Download completo > 8 MiB sem Range: devolve o arquivo em streaming de blocos de 8 MiB sem
    // acumular o arquivo todo na memória nem gravar no disco da VPS. As vagas de stream são
    // movidas para dentro da tarefa para permanecerem contabilizadas até o término real do fluxo.
    let arquivo_completo = ini == 0 && fim_inc.saturating_add(1) == total;
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
    let destino_cl = destino.clone();
    let vinculo_cl = vinculo.clone();
    tokio::spawn(async move {
        let _vagas = (vaga_p, vaga_g);
        let mut off = ini;
        let mut hasher = arquivo_completo.then(Sha256::new);
        while off <= fim_inc {
            let fim_bloco = off.saturating_add(TETO_FAIXA_NUVEM_BYTES - 1).min(fim_inc);
            match ler_faixa_remota(&destino_cl, &vinculo_cl, &cred, &transporte, off, fim_bloco)
                .await
            {
                Ok(f) if !f.bytes.is_empty() => {
                    if let Err(e) =
                        validar_etag_remoto(vinculo_cl.etag_remoto.as_deref(), f.etag.as_deref())
                    {
                        let _ = tx.send(Err(std::io::Error::other(e.mensagem))).await;
                        break;
                    }
                    let av = f.bytes.len() as u64;
                    let prox_off = off.saturating_add(av);
                    if prox_off > fim_inc.saturating_add(1) {
                        let _ = tx
                            .send(Err(std::io::Error::other(
                                "objeto remoto excedeu o tamanho esperado",
                            )))
                            .await;
                        break;
                    }
                    if let Some(ref mut h) = hasher {
                        h.update(&f.bytes);
                    }
                    if prox_off > fim_inc
                        && let Some(h) = hasher.take()
                    {
                        let sha_real: String =
                            h.finalize().iter().map(|b| format!("{b:02x}")).collect();
                        if let Err(e) = validar_sha256_calculado(&vinculo_cl.sha256, &sha_real) {
                            let _ = tx.send(Err(std::io::Error::other(e.mensagem))).await;
                            break;
                        }
                    }
                    if tx.send(Ok(Bytes::from(f.bytes))).await.is_err() {
                        break;
                    }
                    off = prox_off;
                }
                _ => {
                    let _ = tx
                        .send(Err(std::io::Error::other("erro ao transmitir da nuvem")))
                        .await;
                    break;
                }
            }
        }
    });
    let stream =
        futures_util::stream::unfold(
            rx,
            |mut r| async move { r.recv().await.map(|item| (item, r)) },
        );
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = StatusCode::OK;
    aplicar_base(
        resp.headers_mut(),
        mime_estatico_conhecido(&vinculo.mime_seguro),
    );
    resp.headers_mut().insert(
        header::CONTENT_LENGTH,
        HeaderValue::from(fim_inc.saturating_sub(ini).saturating_add(1)),
    );
    resp
}

/// Lê uma faixa de texto UTF-8 de um arquivo `somente_nuvem` sem baixar o arquivo todo.
pub(crate) async fn ler_texto_nuvem(
    nucleo: &NucleoDominio,
    pessoa: &str,
    eh_admin: bool,
    vinculo: &VinculoNuvem,
    inicio: u64,
    limite: usize,
    etag_pedido: Option<&str>,
) -> Result<Response, ErroApi> {
    recusar_vinculo_em_erro(vinculo)?;
    let etag = format!("\"nuv-{}-{}\"", vinculo.id, &vinculo.sha256[..16]);
    if etag_pedido.is_some_and(|e| e != etag) {
        return Err(ErroApi::novo(
            409,
            "arquivo.mudou",
            "O arquivo mudou desde a primeira faixa; recarregue do começo.",
            false,
        ));
    }
    let total = vinculo.tamanho_bytes;
    if inicio > total {
        return Err(crate::arquivos::erro_faixa_texto(
            &crate::arquivos::RecusaFaixaTexto::ForaDoArquivo,
        ));
    }
    let destino = nucleo
        .nuvem_arquivos
        .obter_destino(&vinculo.destino_id)
        .await
        .map_err(recusa_para_erro)?
        .filter(|d| d.ativo)
        .ok_or_else(|| {
            ErroApi::novo(
                503,
                "nuvem.destino_indisponivel",
                "Destino de nuvem deste arquivo está inativo ou ausente.",
                true,
            )
        })?;
    let bytes = if total == 0 || inicio == total {
        Vec::new()
    } else {
        let cred = abrir_credencial_destino(nucleo, pessoa, eh_admin, &destino).await?;
        let transporte = ClienteHttpsSsrf::novo();
        let fim = inicio
            .saturating_add(limite.min(1024 * 1024) as u64)
            .saturating_sub(1)
            .min(total - 1);
        let faixa = ler_faixa_remota(&destino, vinculo, &cred, &transporte, inicio, fim)
            .await
            .map_err(recusa_para_erro)?;
        validar_etag_remoto(vinculo.etag_remoto.as_deref(), faixa.etag.as_deref())
            .map_err(recusa_para_erro)?;
        if inicio == 0 && faixa.bytes.len() as u64 == total {
            validar_integridade_bytes_completos(&vinculo.sha256, &faixa.bytes)
                .map_err(recusa_para_erro)?;
        }
        faixa.bytes
    };

    let faixa = crate::arquivos::recortar_faixa_texto(&bytes, inicio, total)
        .map_err(|r| crate::arquivos::erro_faixa_texto(&r))?;

    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "caminho": vinculo.caminho_rel,
            "tamanho": total,
            "etag": etag,
            "mime": vinculo.mime_seguro,
            "conteudo": faixa.conteudo,
            "inicio": faixa.inicio,
            "fim": faixa.fim,
            "total": total,
            "tem_mais": faixa.tem_mais,
            "linha_cortada": faixa.linha_cortada,
            "somente_nuvem": true,
            "nuvem": {
                "vinculo_id": vinculo.id,
                "destino_id": vinculo.destino_id,
                "provedor": destino.provedor.as_str(),
                "estado_local": vinculo.estado_local.as_str(),
            }
        })),
    )
        .into_response())
}

/// Serve miniatura de imagem `somente_nuvem`: busca até `MAX_ENTRADA_MINI` (20 MiB) em arquivo
/// temporário privado e delega ao subprocesso confinado `img-mini-worker` (com cache LRU).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn servir_miniatura_nuvem(
    srv: &Srv,
    nucleo: &NucleoDominio,
    pessoa: &str,
    eh_admin: bool,
    cabecalhos: &HeaderMap,
    lado: u32,
    origem_cache: &str,
    dono_cache: &str,
    recurso_cache: &str,
    vinculo: &VinculoNuvem,
) -> Result<Response, ErroApi> {
    recusar_vinculo_em_erro(vinculo)?;
    if vinculo.tamanho_bytes > crate::arquivos_mini::MAX_ENTRADA_MINI {
        return Err(ErroApi::novo(
            413,
            "arquivo.grande_demais",
            crate::arquivos_mini::ERRO_GENERICO_MINI,
            false,
        ));
    }
    let etag = format!("\"nuv-{}-{}\"", vinculo.id, &vinculo.sha256[..16]);
    // #15: responde 304 (If-None-Match) ou hit de cache-mini ANTES de baixar bytes da nuvem.
    if let Some(resp_cache) = crate::arquivos_mini::tentar_miniatura_em_cache(
        srv,
        cabecalhos,
        lado,
        origem_cache,
        dono_cache,
        recurso_cache,
        &etag,
    ) {
        return Ok(resp_cache);
    }

    let destino = nucleo
        .nuvem_arquivos
        .obter_destino(&vinculo.destino_id)
        .await
        .map_err(recusa_para_erro)?
        .filter(|d| d.ativo)
        .ok_or_else(|| {
            ErroApi::novo(
                503,
                "nuvem.destino_indisponivel",
                "Destino de nuvem deste arquivo está inativo ou ausente.",
                true,
            )
        })?;
    let cred = abrir_credencial_destino(nucleo, pessoa, eh_admin, &destino).await?;
    let transporte = ClienteHttpsSsrf::novo();

    let mut todos = Vec::with_capacity(usize::try_from(vinculo.tamanho_bytes).unwrap_or(0));
    let mut off = 0u64;
    while off < vinculo.tamanho_bytes {
        let fim = off
            .saturating_add(TETO_FAIXA_NUVEM_BYTES - 1)
            .min(vinculo.tamanho_bytes - 1);
        let f = ler_faixa_remota(&destino, vinculo, &cred, &transporte, off, fim)
            .await
            .map_err(recusa_para_erro)?;
        validar_etag_remoto(vinculo.etag_remoto.as_deref(), f.etag.as_deref())
            .map_err(recusa_para_erro)?;
        if f.bytes.is_empty() {
            break;
        }
        todos.extend_from_slice(&f.bytes);
        off = off.saturating_add(f.bytes.len() as u64);
    }
    if todos.len() as u64 != vinculo.tamanho_bytes {
        return Err(ErroApi::novo(
            502,
            "nuvem.integridade_divergente",
            "Tamanho do objeto remoto divergiu do vínculo registrado.",
            true,
        ));
    }
    validar_integridade_bytes_completos(&vinculo.sha256, &todos).map_err(recusa_para_erro)?;

    let tmp_dir = nucleo.pasta_dados.join("tmp-nuvem-mini");
    let mut db = std::fs::DirBuilder::new();
    db.recursive(true).mode(0o700);
    db.create(&tmp_dir)
        .map_err(|e| ErroApi::interno(&format!("criar pasta tmp miniatura nuvem: {e}")))?;
    let tmp_arq = tmp_dir.join(format!(
        "{}.img",
        gerar_id_opaco("mn").map_err(recusa_para_erro)?
    ));
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .read(true)
        .mode(0o600)
        .open(&tmp_arq)
        .map_err(|e| ErroApi::interno(&format!("criar tmp miniatura nuvem: {e}")))?;
    // Desvincula imediatamente após abrir: nenhum caminho de erro deixa arquivo temporário órfão.
    let _ = std::fs::remove_file(&tmp_arq);
    file.write_all(&todos)
        .map_err(|e| ErroApi::interno(&format!("gravar tmp miniatura nuvem: {e}")))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| ErroApi::interno(&format!("reposicionar tmp miniatura nuvem: {e}")))?;
    let prefixo_len = todos
        .len()
        .min(crate::arquivos_mini::PREFIXO_ASSINATURA_MINI);

    Ok(crate::arquivos_mini::responder_miniatura(
        srv,
        cabecalhos,
        lado,
        crate::arquivos_mini::OriginalMini {
            origem: origem_cache,
            dono: dono_cache,
            recurso: recurso_cache,
            pessoa,
            etag_original: &etag,
            arquivo: file,
            tamanho: todos.len() as u64,
            prefixo: &todos[..prefixo_len],
        },
    )
    .await)
}

/// Baixa um PDF `somente_nuvem` em blocos `Range` diretamente para um arquivo temporário
/// desvinculado (`0o600`), respeitando `max_pdf_bytes` e validando assinatura `%PDF-` antes de
/// entregar o descritor para `/pdf/meta`, `/pdf/pagina/{n}` e `/pdf/original`.
#[allow(clippy::result_large_err)]
pub(crate) async fn baixar_pdf_nuvem_temporario(
    nucleo: &NucleoDominio,
    pessoa: &str,
    eh_admin: bool,
    vinculo: &VinculoNuvem,
    max_pdf_bytes: u64,
    erro_generico_pdf: &str,
) -> Result<(std::fs::File, u64), ErroApi> {
    recusar_vinculo_em_erro(vinculo)?;
    if vinculo.tamanho_bytes > max_pdf_bytes {
        return Err(ErroApi::novo(
            413,
            "arquivo.grande_demais",
            erro_generico_pdf,
            false,
        ));
    }
    let destino = nucleo
        .nuvem_arquivos
        .obter_destino(&vinculo.destino_id)
        .await
        .map_err(recusa_para_erro)?
        .filter(|d| d.ativo)
        .ok_or_else(|| {
            ErroApi::novo(
                503,
                "nuvem.destino_indisponivel",
                "Destino de nuvem deste arquivo está inativo ou ausente.",
                true,
            )
        })?;
    let cred = abrir_credencial_destino(nucleo, pessoa, eh_admin, &destino).await?;
    let transporte = ClienteHttpsSsrf::novo();

    let tmp_dir = nucleo.pasta_dados.join("tmp-nuvem-pdf");
    let mut db = std::fs::DirBuilder::new();
    db.recursive(true).mode(0o700);
    db.create(&tmp_dir)
        .map_err(|e| ErroApi::interno(&format!("criar pasta tmp pdf nuvem: {e}")))?;
    let tmp_arq = tmp_dir.join(format!(
        "{}.pdf",
        gerar_id_opaco("pdf").map_err(recusa_para_erro)?
    ));
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .read(true)
        .mode(0o600)
        .open(&tmp_arq)
        .map_err(|e| ErroApi::interno(&format!("criar tmp pdf nuvem: {e}")))?;
    // Desvincula imediatamente após abrir: nenhum caminho de erro deixa arquivo temporário órfão.
    let _ = std::fs::remove_file(&tmp_arq);

    let mut off = 0u64;
    let mut hasher = Sha256::new();
    let mut header_buf = Vec::<u8>::with_capacity(1024);
    while off < vinculo.tamanho_bytes {
        let fim = off
            .saturating_add(TETO_FAIXA_NUVEM_BYTES - 1)
            .min(vinculo.tamanho_bytes - 1);
        let f = ler_faixa_remota(&destino, vinculo, &cred, &transporte, off, fim)
            .await
            .map_err(recusa_para_erro)?;
        validar_etag_remoto(vinculo.etag_remoto.as_deref(), f.etag.as_deref())
            .map_err(recusa_para_erro)?;
        if f.bytes.is_empty() {
            break;
        }
        let novo_total = off.saturating_add(f.bytes.len() as u64);
        if novo_total > max_pdf_bytes {
            return Err(ErroApi::novo(
                413,
                "arquivo.grande_demais",
                erro_generico_pdf,
                false,
            ));
        }
        if header_buf.len() < 1024 {
            let falta = 1024 - header_buf.len();
            let copiar = f.bytes.len().min(falta);
            header_buf.extend_from_slice(&f.bytes[..copiar]);
        }
        hasher.update(&f.bytes);
        file.write_all(&f.bytes)
            .map_err(|e| ErroApi::interno(&format!("gravar tmp pdf nuvem: {e}")))?;
        off = novo_total;
    }
    if off != vinculo.tamanho_bytes {
        return Err(ErroApi::novo(
            502,
            "nuvem.integridade_divergente",
            "Tamanho do PDF remoto divergiu do vínculo registrado.",
            true,
        ));
    }
    let sha_real: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    validar_sha256_calculado(&vinculo.sha256, &sha_real).map_err(recusa_para_erro)?;
    if !header_buf.windows(5).any(|w| w == b"%PDF-") {
        return Err(ErroApi::novo(
            415,
            "arquivo.nao_pdf",
            erro_generico_pdf,
            false,
        ));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| ErroApi::interno(&format!("reposicionar tmp pdf nuvem: {e}")))?;
    Ok((file, off))
}

// ------------------------------------------------------------ handlers HTTP CRUD & ações

fn responder(r: Result<Response, ErroApi>) -> Response {
    match r {
        Ok(x) => x,
        Err(e) => e.into_response(),
    }
}

fn recusa_para_erro(r: Recusa) -> ErroApi {
    let codigo = match r.status {
        400 => "contrato.campo_invalido",
        403 => "acesso.proibido",
        404 => "recurso.nao_encontrado",
        409 => "recurso.conflito",
        413 => "recurso.grande_demais",
        503 => "servidor.indisponivel",
        _ => "nuvem.erro",
    };
    ErroApi::novo(r.status, codigo, &r.mensagem, r.status >= 500)
}

fn exigir_nucleo(srv: &Srv) -> Result<&Arc<NucleoDominio>, ErroApi> {
    srv.nucleo().ok_or_else(|| {
        ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        )
    })
}

fn decodificar_pct(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(hi), Some(lo)) = (hex_dig(b[i + 1]), hex_dig(b[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_dig(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn query_mapa(uri: &Uri) -> std::collections::HashMap<String, String> {
    let mut m = std::collections::HashMap::new();
    for par in uri.query().unwrap_or("").split('&') {
        if par.is_empty() {
            continue;
        }
        let (k, v) = match par.split_once('=') {
            Some((k, v)) => (decodificar_pct(k), decodificar_pct(v)),
            None => (decodificar_pct(par), String::new()),
        };
        if !k.is_empty() {
            m.insert(k, v);
        }
    }
    m
}

/// Exige que a conta autenticada tenha `escopo_acesso = 'completo'` em `auth_contas`
/// (recusa `so_apps` e contas sem escopo autorizado com `403 acesso.proibido`, PS-A4).
async fn exigir_escopo_completo_nuvem(srv: &Srv, pessoa: &str) -> Result<(), ErroApi> {
    let pessoa_norm = pessoa.trim().to_ascii_lowercase();
    let escopo: Option<String> = sqlx::query_scalar(
        "SELECT escopo_acesso FROM auth_contas WHERE lower(pessoa) = ?1 OR lower(email) = ?1 LIMIT 1",
    )
    .bind(&pessoa_norm)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("consultar escopo_acesso: {e}")))?;
    match escopo.as_deref() {
        Some("completo") => Ok(()),
        Some("so_apps") => Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Contas com escopo so_apps não acessam destinos ou arquivos em nuvem (PS-A4).",
            false,
        )),
        None | Some(_) => Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Conta sem escopo autorizado para destinos ou arquivos em nuvem (PS-A4).",
            false,
        )),
    }
}

async fn listar_destinos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    uri: Uri,
) -> Response {
    responder(
        async {
            let (ator, nucleo) = exigir_humano(&srv, &ident)?;
            exigir_escopo_completo_nuvem(&srv, &ator.pessoa).await?;
            let q = query_mapa(&uri);
            let area_param = q.get("area").map(String::as_str).filter(|s| !s.is_empty());
            let lista = if let Some(a) = area_param {
                let (_a, area_id) =
                    crate::arquivos::autorizar_area_versoes(&srv, &ident, a, false).await?;
                nucleo
                    .nuvem_arquivos
                    .listar_destinos(Some(&area_id))
                    .await
                    .map_err(recusa_para_erro)?
            } else {
                let todos = nucleo
                    .nuvem_arquivos
                    .listar_destinos(None)
                    .await
                    .map_err(recusa_para_erro)?;
                if ator.admin() {
                    todos
                } else {
                    todos
                        .into_iter()
                        .filter(|d| {
                            d.area_id
                                .as_deref()
                                .is_none_or(|a| nucleo.areas_srv.eh_membro_sync(&ator.pessoa, a))
                        })
                        .collect()
                }
            };
            let destinos: Vec<Value> = lista.iter().map(DestinoNuvem::visao_publica).collect();
            Ok(axum::Json(json!({ "ok": true, "destinos": destinos })).into_response())
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoSalvarDestino {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    area_id: Option<String>,
    nome: String,
    provedor: String,
    config: Value,
    cofre_ref: String,
    #[serde(default)]
    somente_leitura: bool,
    #[serde(default = "bool_true")]
    ativo: bool,
    #[serde(default)]
    desafio_id: Option<String>,
}

const fn bool_true() -> bool {
    true
}

async fn salvar_destino(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(
        async {
            exigir_acao(&cab)?;
            let chave = exigir_chave_idempotencia(&cab)?;
            let (ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
            exigir_escopo_completo_nuvem(&srv, &ator.pessoa).await?;
            let ent: CorpoSalvarDestino = json_corpo(&corpo)?;
            let dest_id = match ent.id {
                Some(s) if !s.trim().is_empty() => s,
                _ => gerar_id_opaco("dst").map_err(recusa_para_erro)?,
            };
            if let Some(ref a) = ent.area_id
                && !validar_area_id(a)
            {
                return Err(ErroApi::invalido("area_id inválido."));
            }
            let provedor = ProvedorNuvem::parse(&ent.provedor).map_err(recusa_para_erro)?;
            let cfg_str = serde_json::to_string(&ent.config)
                .map_err(|_| ErroApi::invalido("config JSON inválido."))?;
            let config = ConfigDestino::de_json(provedor, &cfg_str).map_err(recusa_para_erro)?;
            let resumo = util::sha256_hex(&corpo);
            let alvo = json!({
                "nome": ent.nome,
                "provedor": provedor.as_str(),
                "area_id": ent.area_id,
                "somente_leitura": ent.somente_leitura,
            });
            let srv_r: &Srv = &srv;
            let pessoa = ator.pessoa.clone();
            com_idempotencia(
                srv_r,
                &pessoa,
                "POST",
                "/api/v1/nuvem/destinos",
                &chave,
                &resumo,
                || async move {
                    exigir_nivel3(
                        srv_r,
                        nucleo,
                        &ator,
                        &cred,
                        ACAO_N3_DESTINO_SALVAR,
                        &alvo,
                        ent.desafio_id.as_deref(),
                    )
                    .await?;
                    let salvo = nucleo
                        .nuvem_arquivos
                        .salvar_destino(
                            &EntradaDestinoNuvem {
                                id: dest_id,
                                area_id: ent.area_id,
                                nome: ent.nome,
                                config,
                                cofre_ref: ent.cofre_ref,
                                somente_leitura: ent.somente_leitura,
                                ativo: ent.ativo,
                                criado_por: ator.pessoa,
                            },
                            crate::nucleo::agora_ms(),
                        )
                        .await
                        .map_err(recusa_para_erro)?;
                    Ok((
                        StatusCode::CREATED,
                        axum::Json(json!({ "ok": true, "destino": salvo.visao_publica() })),
                    )
                        .into_response())
                },
            )
            .await
        }
        .await,
    )
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct CorpoDesafioOpcional {
    #[serde(default)]
    desafio_id: Option<String>,
}

async fn remover_destino(
    State(srv): State<Arc<Srv>>,
    AxPath(id): AxPath<String>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(
        async {
            exigir_acao(&cab)?;
            let chave = exigir_chave_idempotencia(&cab)?;
            let (ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
            exigir_escopo_completo_nuvem(&srv, &ator.pessoa).await?;
            let ent: CorpoDesafioOpcional = if corpo.is_empty() {
                CorpoDesafioOpcional::default()
            } else {
                json_corpo(&corpo)?
            };
            let rota = format!("/api/v1/nuvem/destinos/{id}");
            let resumo = util::sha256_hex(&corpo);
            let alvo = json!({ "id": id });
            let srv_r: &Srv = &srv;
            let pessoa = ator.pessoa.clone();
            com_idempotencia(
                srv_r,
                &pessoa,
                "DELETE",
                &rota,
                &chave,
                &resumo,
                || async move {
                    exigir_nivel3(
                        srv_r,
                        nucleo,
                        &ator,
                        &cred,
                        ACAO_N3_DESTINO_REMOVER,
                        &alvo,
                        ent.desafio_id.as_deref(),
                    )
                    .await?;
                    nucleo
                        .nuvem_arquivos
                        .remover_destino(&id)
                        .await
                        .map_err(recusa_para_erro)?;
                    Ok(axum::Json(json!({ "ok": true, "removido": id })).into_response())
                },
            )
            .await
        }
        .await,
    )
}

async fn testar_destino_rota(
    State(srv): State<Arc<Srv>>,
    AxPath(id): AxPath<String>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
) -> Response {
    responder(
        async {
            exigir_acao(&cab)?;
            let (ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
            exigir_escopo_completo_nuvem(&srv, &ator.pessoa).await?;
            let dest = nucleo
                .nuvem_arquivos
                .obter_destino(&id)
                .await
                .map_err(recusa_para_erro)?
                .ok_or_else(|| {
                    ErroApi::novo(
                        404,
                        "recurso.nao_encontrado",
                        "Destino não encontrado.",
                        false,
                    )
                })?;
            let cred = abrir_credencial_destino(nucleo, &ator.pessoa, ator.admin(), &dest).await?;
            let transporte = ClienteHttpsSsrf::novo();
            testar_destino(
                &nucleo.nuvem_arquivos,
                &dest,
                &cred,
                &transporte,
                crate::nucleo::agora_ms(),
            )
            .await
            .map_err(recusa_para_erro)?;
            Ok(axum::Json(json!({ "ok": true, "destino": id })).into_response())
        }
        .await,
    )
}

async fn listar_vinculos(
    State(srv): State<Arc<Srv>>,
    AxPath(area): AxPath<String>,
    Extension(ident): Extension<Identidade>,
    uri: Uri,
) -> Response {
    responder(
        async {
            let (_ator, area_id) =
                crate::arquivos::autorizar_area_versoes(&srv, &ident, &area, false).await?;
            let nucleo = exigir_nucleo(&srv)?;
            let q = query_mapa(&uri);
            let origem = q
                .get("origem")
                .filter(|s| !s.is_empty())
                .map(|s| OrigemVinculo::parse(s))
                .transpose()
                .map_err(recusa_para_erro)?;
            let termo = q.get("q").map(String::as_str).unwrap_or("");
            let destino_id = q
                .get("destino_id")
                .map(String::as_str)
                .filter(|s| !s.is_empty());
            let limite = q
                .get("limite")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(200);
            let lista = nucleo
                .nuvem_arquivos
                .buscar_vinculos(origem, &area_id, termo, destino_id, limite)
                .await
                .map_err(recusa_para_erro)?;
            let uso = nucleo
                .nuvem_arquivos
                .uso_nuvem_area(&area_id, origem)
                .await
                .map_err(recusa_para_erro)?;
            let itens: Vec<Value> = lista
                .into_iter()
                .map(|(v, selo)| {
                    json!({
                        "id": v.id,
                        "origem": v.origem.as_str(),
                        "area_id": v.area_id,
                        "caminho_rel": v.caminho_rel,
                        "drive_arquivo_id": v.drive_arquivo_id,
                        "destino_id": v.destino_id,
                        "destino_nome": selo.destino_nome,
                        "provedor": selo.provedor.as_str(),
                        "chave_remota": v.chave_remota,
                        "tamanho_bytes": v.tamanho_bytes,
                        "mime_seguro": v.mime_seguro,
                        "estado": v.estado_local.as_str(),
                        "estado_local": v.estado_local.as_str(),
                        "sincronizado_em": v.sincronizado_em,
                        "ultimo_sync_em": v.sincronizado_em,
                        "ultimo_erro": v.ultimo_erro,
                    })
                })
                .collect();
            Ok(axum::Json(json!({ "ok": true, "vinculos": itens, "uso": uso })).into_response())
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoEnviar {
    destino_id: String,
    #[serde(default = "origem_area")]
    origem: String,
    #[serde(default)]
    caminho: Option<String>,
    #[serde(default)]
    drive_arquivo_id: Option<i64>,
    #[serde(default)]
    liberar_local: bool,
}

fn origem_area() -> String {
    "area".to_owned()
}

async fn enviar_ou_arquivar(
    State(srv): State<Arc<Srv>>,
    AxPath(area): AxPath<String>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(
        async {
            exigir_acao(&cab)?;
            let chave = exigir_chave_idempotencia(&cab)?;
            let (ator, area_id) =
                crate::arquivos::autorizar_area_versoes(&srv, &ident, &area, true).await?;
            let nucleo = exigir_nucleo(&srv)?;
            let ent: CorpoEnviar = json_corpo(&corpo)?;
            let origem = OrigemVinculo::parse(&ent.origem).map_err(recusa_para_erro)?;
            let rota = format!("/api/v1/areas/{area_id}/nuvem/enviar");
            let resumo = util::sha256_hex(&corpo);
            let srv_r: &Srv = &srv;
            let pessoa = ator.pessoa.clone();
            let eh_admin = ator.admin();
            com_idempotencia(
                srv_r,
                &pessoa,
                "POST",
                &rota,
                &chave,
                &resumo,
                || async move {
                    let dest = nucleo
                        .nuvem_arquivos
                        .obter_destino(&ent.destino_id)
                        .await
                        .map_err(recusa_para_erro)?
                        .ok_or_else(|| {
                            ErroApi::novo(
                                404,
                                "recurso.nao_encontrado",
                                "Destino não encontrado.",
                                false,
                            )
                        })?;
                    if let Some(ref d_area) = dest.area_id
                        && d_area != &area_id
                    {
                        return Err(ErroApi::novo(
                            403,
                            "acesso.proibido",
                            "Destino pertence a outra área.",
                            false,
                        ));
                    }
                    if !dest.ativo {
                        return Err(ErroApi::novo(
                            409,
                            "recurso.conflito",
                            "Destino de nuvem está desativado.",
                            false,
                        ));
                    }
                    if dest.somente_leitura {
                        return Err(ErroApi::novo(
                            403,
                            "acesso.proibido",
                            "Destino de nuvem está em modo somente leitura.",
                            false,
                        ));
                    }

                    let (caminho_rel, raiz_conf, drive_id) = match origem {
                        OrigemVinculo::Area => {
                            let cam = validar_caminho_relativo(
                                ent.caminho.as_deref().unwrap_or(""),
                                false,
                            )
                            .map_err(recusa_para_erro)?;
                            if crate::arquivos::classificar_sensivel(&cam)
                                != crate::arquivos::NivelSensivel::Normal
                            {
                                return Err(ErroApi::novo(
                                    403,
                                    "acesso.proibido",
                                    "Arquivo sensível/trancado não pode ser sincronizado com a nuvem (PS-A6).",
                                    false,
                                ));
                            }
                            if crate::arquivos::eh_execucao_automatica(&cam) && !eh_admin {
                                return Err(ErroApi::novo(
                                    403,
                                    "acesso.proibido",
                                    "Arquivo de execução automática exige administrador (PS-A7).",
                                    false,
                                ));
                            }
                            let raiz = raiz_area(nucleo, &area_id).await?;
                            (cam, raiz, None)
                        }
                        OrigemVinculo::Drive => {
                            let did = ent.drive_arquivo_id.ok_or_else(|| {
                                ErroApi::invalido("drive_arquivo_id obrigatório para origem drive.")
                            })?;
                            let papel_conta = if eh_admin {
                                PapelConta::Administrador
                            } else {
                                PapelConta::Membro
                            };
                            let chamador = ChamadorArea::Conta {
                                pessoa: ator.pessoa.clone(),
                                papel_conta,
                            };
                            let det = nucleo
                                .drive
                                .detalhe_na_area(&chamador, &ator.pessoa, did)
                                .await
                                .map_err(recusa_para_erro)?;
                            let area_arq = nucleo
                                .drive
                                .area_do_arquivo(did)
                                .await
                                .map_err(recusa_para_erro)?;
                            let area_efetiva = area_arq
                                .as_deref()
                                .unwrap_or(nucleo.areas_srv.area_padrao());
                            if area_efetiva != area_id {
                                return Err(ErroApi::novo(
                                    403,
                                    "acesso.proibido",
                                    "Arquivo do Drive pertence a outra área.",
                                    false,
                                ));
                            }
                            let cam = validar_caminho_relativo(&det.arquivo.caminho, false)
                                .map_err(recusa_para_erro)?;
                            (cam, nucleo.drive.raiz().to_path_buf(), Some(did))
                        }
                    };

                    // Abre credencial e lê prefixo confinado (1 KiB) ANTES de criar o trabalho
                    // rodando, evitando trabalhos presos em rodando em caso de erro de credencial
                    // ou symlink bloqueado.
                    let cred =
                        abrir_credencial_destino(nucleo, &ator.pessoa, eh_admin, &dest).await?;
                    let prefixo_arq = ler_prefixo_confinado(&raiz_conf, &caminho_rel, 1024)
                        .map_err(recusa_para_erro)?;
                    let nome = caminho_rel.rsplit('/').next().unwrap_or("arquivo");
                    let mime = crate::arquivos::mime_conteudo_seguro(nome, &prefixo_arq);

                    let tok_rod = gerar_id_opaco("rod").map_err(recusa_para_erro)?;
                    let agora_ms = crate::nucleo::agora_ms();
                    let trab = nucleo
                        .nuvem_arquivos
                        .criar_trabalho(
                            &EntradaTrabalhoNuvem {
                                tipo: if ent.liberar_local {
                                    TipoTrabalhoNuvem::Descarregar
                                } else {
                                    TipoTrabalhoNuvem::Enviar
                                },
                                area_id: area_id.clone(),
                                destino_id: dest.id.clone(),
                                origem,
                                caminho_rel: caminho_rel.clone(),
                                vinculo_id: None,
                                bytes_total: 0,
                                arquivos_total: 1,
                                pedido_por: ator.pessoa.clone(),
                            },
                            agora_ms,
                        )
                        .await
                        .map_err(recusa_para_erro)?;
                    let _ = nucleo
                        .nuvem_arquivos
                        .iniciar_trabalho_cas(&trab.id, &tok_rod, agora_ms)
                        .await;

                    let transporte = ClienteHttpsSsrf::novo();
                    let res = enviar_ou_descarregar(
                        &nucleo.nuvem_arquivos,
                        &dest,
                        &cred,
                        &transporte,
                        &PedidoEnvioLocal {
                            origem,
                            area_id: &area_id,
                            caminho_rel: &caminho_rel,
                            raiz_confinamento: &raiz_conf,
                            drive_arquivo_id: drive_id,
                            drive_versao: None,
                            mime_seguro: mime,
                            miniatura_chave: None,
                            liberar_local: ent.liberar_local,
                            agora_ms,
                        },
                    )
                    .await;

                    let fim_ms = crate::nucleo::agora_ms();
                    match res {
                        Ok(vinc) => {
                            let _ = nucleo
                                .nuvem_arquivos
                                .finalizar_trabalho(
                                    &trab.id,
                                    &tok_rod,
                                    EstadoTrabalhoNuvem::Concluido,
                                    vinc.tamanho_bytes,
                                    1,
                                    None,
                                    fim_ms,
                                )
                                .await;
                            Ok(axum::Json(json!({
                                "ok": true,
                                "trabalho_id": trab.id,
                                "vinculo": vinc,
                            }))
                            .into_response())
                        }
                        Err(e) => {
                            let _ = nucleo
                                .nuvem_arquivos
                                .finalizar_trabalho(
                                    &trab.id,
                                    &tok_rod,
                                    EstadoTrabalhoNuvem::Erro,
                                    0,
                                    0,
                                    Some(&e.mensagem),
                                    fim_ms,
                                )
                                .await;
                            Err(recusa_para_erro(e))
                        }
                    }
                },
            )
            .await
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoTrazer {
    #[serde(default)]
    vinculo_id: Option<String>,
    #[serde(default)]
    origem: Option<String>,
    #[serde(default)]
    caminho: Option<String>,
    #[serde(default)]
    drive_arquivo_id: Option<i64>,
}

async fn trazer_arquivo_rota(
    State(srv): State<Arc<Srv>>,
    AxPath(area): AxPath<String>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(
        async {
            exigir_acao(&cab)?;
            let (ator, area_id) =
                crate::arquivos::autorizar_area_versoes(&srv, &ident, &area, true).await?;
            let nucleo = exigir_nucleo(&srv)?;
            let ent: CorpoTrazer = json_corpo(&corpo)?;

            let vinculo = if let Some(ref vid) = ent.vinculo_id {
                nucleo
                    .nuvem_arquivos
                    .obter_vinculo(vid)
                    .await
                    .map_err(recusa_para_erro)?
            } else if let Some(did) = ent.drive_arquivo_id {
                nucleo
                    .nuvem_arquivos
                    .obter_vinculo_drive(did, None)
                    .await
                    .map_err(recusa_para_erro)?
            } else {
                let cam = validar_caminho_relativo(ent.caminho.as_deref().unwrap_or(""), false)
                    .map_err(recusa_para_erro)?;
                nucleo
                    .nuvem_arquivos
                    .obter_vinculo_area(&area_id, &cam)
                    .await
                    .map_err(recusa_para_erro)?
            }
            .filter(|v| v.area_id == area_id)
            .ok_or_else(|| {
                ErroApi::novo(
                    404,
                    "recurso.nao_encontrado",
                    "Vínculo de nuvem não encontrado.",
                    false,
                )
            })?;

            let _ = ent.origem;
            let dest = nucleo
                .nuvem_arquivos
                .obter_destino(&vinculo.destino_id)
                .await
                .map_err(recusa_para_erro)?
                .ok_or_else(|| {
                    ErroApi::novo(
                        404,
                        "recurso.nao_encontrado",
                        "Destino do vínculo ausente.",
                        false,
                    )
                })?;
            if !dest.ativo {
                return Err(ErroApi::novo(
                    409,
                    "recurso.conflito",
                    "Destino de nuvem está desativado.",
                    false,
                ));
            }
            let raiz_conf = match vinculo.origem {
                OrigemVinculo::Area => {
                    if crate::arquivos::classificar_sensivel(&vinculo.caminho_rel)
                        != crate::arquivos::NivelSensivel::Normal
                    {
                        return Err(ErroApi::novo(
                            403,
                            "acesso.proibido",
                            "Caminho sensível/trancado não pode ser hidratado via nuvem (PS-A6).",
                            false,
                        ));
                    }
                    if crate::arquivos::eh_execucao_automatica(&vinculo.caminho_rel)
                        && !ator.admin()
                    {
                        return Err(ErroApi::novo(
                            403,
                            "acesso.proibido",
                            "Arquivo de execução automática exige administrador (PS-A7).",
                            false,
                        ));
                    }
                    raiz_area(nucleo, &area_id).await?
                }
                OrigemVinculo::Drive => nucleo.drive.raiz().to_path_buf(),
            };
            let cred = abrir_credencial_destino(nucleo, &ator.pessoa, ator.admin(), &dest).await?;
            let transporte = ClienteHttpsSsrf::novo();
            let hidratado = trazer_para_disco(
                &nucleo.nuvem_arquivos,
                &dest,
                &vinculo,
                &cred,
                &transporte,
                &raiz_conf,
                crate::nucleo::agora_ms(),
            )
            .await
            .map_err(recusa_para_erro)?;
            Ok(axum::Json(json!({ "ok": true, "vinculo": hidratado })).into_response())
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoIndexar {
    destino_id: String,
    #[serde(default)]
    prefixo: String,
    #[serde(default = "limite_indexar_padrao")]
    limite: usize,
}

const fn limite_indexar_padrao() -> usize {
    5_000
}

async fn indexar_remoto_rota(
    State(srv): State<Arc<Srv>>,
    AxPath(area): AxPath<String>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(
        async {
            exigir_acao(&cab)?;
            let (ator, area_id) =
                crate::arquivos::autorizar_area_versoes(&srv, &ident, &area, true).await?;
            let nucleo = exigir_nucleo(&srv)?;
            let ent: CorpoIndexar = json_corpo(&corpo)?;
            let dest = nucleo
                .nuvem_arquivos
                .obter_destino(&ent.destino_id)
                .await
                .map_err(recusa_para_erro)?
                .ok_or_else(|| {
                    ErroApi::novo(
                        404,
                        "recurso.nao_encontrado",
                        "Destino não encontrado.",
                        false,
                    )
                })?;
            if let Some(ref d_area) = dest.area_id
                && d_area != &area_id
            {
                return Err(ErroApi::novo(
                    403,
                    "acesso.proibido",
                    "Destino pertence a outra área.",
                    false,
                ));
            }
            if !dest.ativo {
                return Err(ErroApi::novo(
                    409,
                    "recurso.conflito",
                    "Destino de nuvem está desativado.",
                    false,
                ));
            }
            let raiz = raiz_area(nucleo, &area_id).await?;
            let cred = abrir_credencial_destino(nucleo, &ator.pessoa, ator.admin(), &dest).await?;
            let transporte = ClienteHttpsSsrf::novo();
            let resumo = indexar_remoto(
                &nucleo.nuvem_arquivos,
                &dest,
                &cred,
                &transporte,
                &area_id,
                Some(&raiz),
                &ent.prefixo,
                ent.limite,
                crate::nucleo::agora_ms(),
            )
            .await
            .map_err(recusa_para_erro)?;
            Ok(axum::Json(json!({ "ok": true, "resumo": resumo })).into_response())
        }
        .await,
    )
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct CorpoRemoverVinculo {
    #[serde(default)]
    apagar_remoto: Option<bool>,
    #[serde(default)]
    desafio_id: Option<String>,
}

async fn remover_vinculo_rota(
    State(srv): State<Arc<Srv>>,
    AxPath((area, id)): AxPath<(String, String)>,
    Extension(ident): Extension<Identidade>,
    Extension(cred_req): Extension<Credencial>,
    cab: HeaderMap,
    uri: Uri,
    corpo: Bytes,
) -> Response {
    responder(
        async {
            exigir_acao(&cab)?;
            let (ator, area_id) =
                crate::arquivos::autorizar_area_versoes(&srv, &ident, &area, true).await?;
            let nucleo = exigir_nucleo(&srv)?;
            let q = query_mapa(&uri);
            let ent: CorpoRemoverVinculo = if corpo.is_empty() {
                CorpoRemoverVinculo::default()
            } else {
                json_corpo(&corpo)?
            };
            let apagar_rem = ent.apagar_remoto.unwrap_or(false)
                || q.get("apagar_remoto")
                    .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            let vinc = nucleo
                .nuvem_arquivos
                .obter_vinculo(&id)
                .await
                .map_err(recusa_para_erro)?
                .filter(|v| v.area_id == area_id)
                .ok_or_else(|| {
                    ErroApi::novo(
                        404,
                        "recurso.nao_encontrado",
                        "Vínculo não encontrado.",
                        false,
                    )
                })?;

            if apagar_rem {
                let (ator_adm, _n) = exigir_admin_pessoa(&srv, &ident)?;
                let alvo = json!({ "area": area_id, "vinculo_id": id, "apagar_remoto": true });
                exigir_nivel3(
                    &srv,
                    nucleo,
                    &ator_adm,
                    &cred_req,
                    ACAO_N3_APAGAR_REMOTO,
                    &alvo,
                    ent.desafio_id.as_deref(),
                )
                .await?;
                let dest = nucleo
                    .nuvem_arquivos
                    .obter_destino(&vinc.destino_id)
                    .await
                    .map_err(recusa_para_erro)?
                    .ok_or_else(|| {
                        ErroApi::novo(404, "recurso.nao_encontrado", "Destino ausente.", false)
                    })?;
                if !dest.ativo {
                    return Err(ErroApi::novo(
                        409,
                        "recurso.conflito",
                        "Destino de nuvem está desativado.",
                        false,
                    ));
                }
                if dest.somente_leitura {
                    return Err(ErroApi::novo(
                        403,
                        "acesso.proibido",
                        "Destino está em modo somente leitura; remoção remota recusada.",
                        false,
                    ));
                }
                let cred_prov =
                    abrir_credencial_destino(nucleo, &ator.pessoa, ator.admin(), &dest).await?;
                let transporte = ClienteHttpsSsrf::novo();
                apagar_no_remoto(
                    &nucleo.nuvem_arquivos,
                    &dest,
                    &vinc,
                    &cred_prov,
                    &transporte,
                )
                .await
                .map_err(recusa_para_erro)?;
            } else {
                nucleo
                    .nuvem_arquivos
                    .remover_vinculo(&id)
                    .await
                    .map_err(recusa_para_erro)?;
            }
            Ok(
                axum::Json(json!({ "ok": true, "removido": id, "apagado_no_remoto": apagar_rem }))
                    .into_response(),
            )
        }
        .await,
    )
}

async fn listar_politicas(
    State(srv): State<Arc<Srv>>,
    AxPath(area): AxPath<String>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    responder(
        async {
            let (_ator, area_id) =
                crate::arquivos::autorizar_area_versoes(&srv, &ident, &area, false).await?;
            let nucleo = exigir_nucleo(&srv)?;
            let lista = nucleo
                .nuvem_arquivos
                .listar_politicas(Some(&area_id))
                .await
                .map_err(recusa_para_erro)?;
            Ok(axum::Json(json!({ "ok": true, "politicas": lista })).into_response())
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPolitica {
    #[serde(default)]
    id: Option<String>,
    #[serde(default = "origem_area")]
    origem: String,
    #[serde(default)]
    prefixo_caminho: String,
    destino_id: String,
    modo: String,
    #[serde(default = "dias_padrao")]
    dias_inativo: i64,
    #[serde(default)]
    tamanho_min_bytes: u64,
    #[serde(default)]
    habilitada: bool,
    #[serde(default)]
    pausada: bool,
    #[serde(default)]
    desafio_id: Option<String>,
}

const fn dias_padrao() -> i64 {
    7
}

async fn salvar_politica(
    State(srv): State<Arc<Srv>>,
    AxPath(area): AxPath<String>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(
        async {
            exigir_acao(&cab)?;
            let chave = exigir_chave_idempotencia(&cab)?;
            let (ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
            let (_a, area_id) =
                crate::arquivos::autorizar_area_versoes(&srv, &ident, &area, true).await?;
            let ent: CorpoPolitica = json_corpo(&corpo)?;
            let origem = OrigemVinculo::parse(&ent.origem).map_err(recusa_para_erro)?;
            let modo = ModoPolitica::parse(&ent.modo).map_err(recusa_para_erro)?;
            let dest = nucleo
                .nuvem_arquivos
                .obter_destino(&ent.destino_id)
                .await
                .map_err(recusa_para_erro)?
                .ok_or_else(|| {
                    ErroApi::novo(
                        404,
                        "recurso.nao_encontrado",
                        "Destino não encontrado.",
                        false,
                    )
                })?;
            if let Some(ref d_area) = dest.area_id
                && d_area != &area_id
            {
                return Err(ErroApi::novo(
                    403,
                    "acesso.proibido",
                    "Destino pertence a outra área.",
                    false,
                ));
            }
            if ent.habilitada && !ent.pausada {
                if !dest.ativo {
                    return Err(ErroApi::novo(
                        409,
                        "recurso.conflito",
                        "Destino de nuvem está desativado.",
                        false,
                    ));
                }
                if dest.somente_leitura {
                    return Err(ErroApi::novo(
                        403,
                        "acesso.proibido",
                        "Destino de nuvem está em modo somente leitura.",
                        false,
                    ));
                }
            }
            let rota = format!("/api/v1/areas/{area_id}/nuvem/politicas");
            let resumo = util::sha256_hex(&corpo);
            let alvo = json!({
                "area": area_id,
                "prefixo_caminho": ent.prefixo_caminho,
                "destino_id": ent.destino_id,
                "modo": modo.as_str(),
                "habilitada": ent.habilitada,
            });
            let srv_r: &Srv = &srv;
            let pessoa = ator.pessoa.clone();
            com_idempotencia(
                srv_r,
                &pessoa,
                "POST",
                &rota,
                &chave,
                &resumo,
                || async move {
                    exigir_nivel3(
                        srv_r,
                        nucleo,
                        &ator,
                        &cred,
                        ACAO_N3_POLITICA_SALVAR,
                        &alvo,
                        ent.desafio_id.as_deref(),
                    )
                    .await?;
                    let pol = nucleo
                        .nuvem_arquivos
                        .salvar_politica(
                            &EntradaPoliticaNuvem {
                                id: ent.id,
                                area_id,
                                origem,
                                prefixo_caminho: ent.prefixo_caminho,
                                destino_id: ent.destino_id,
                                modo,
                                dias_inativo: ent.dias_inativo,
                                tamanho_min_bytes: ent.tamanho_min_bytes,
                                habilitada: ent.habilitada,
                                pausada: ent.pausada,
                                criado_por: ator.pessoa,
                            },
                            crate::nucleo::agora_ms(),
                        )
                        .await
                        .map_err(recusa_para_erro)?;
                    Ok((
                        StatusCode::CREATED,
                        axum::Json(json!({ "ok": true, "politica": pol })),
                    )
                        .into_response())
                },
            )
            .await
        }
        .await,
    )
}

async fn remover_politica(
    State(srv): State<Arc<Srv>>,
    AxPath((area, id)): AxPath<(String, String)>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(
        async {
            exigir_acao(&cab)?;
            let chave = exigir_chave_idempotencia(&cab)?;
            let (ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
            let (_a, area_id) =
                crate::arquivos::autorizar_area_versoes(&srv, &ident, &area, true).await?;
            let ent: CorpoDesafioOpcional = if corpo.is_empty() {
                CorpoDesafioOpcional::default()
            } else {
                json_corpo(&corpo)?
            };
            let rota = format!("/api/v1/areas/{area_id}/nuvem/politicas/{id}");
            let resumo = util::sha256_hex(&corpo);
            let alvo = json!({ "area": area_id, "id": id });
            let srv_r: &Srv = &srv;
            let pessoa = ator.pessoa.clone();
            com_idempotencia(
                srv_r,
                &pessoa,
                "DELETE",
                &rota,
                &chave,
                &resumo,
                || async move {
                    exigir_nivel3(
                        srv_r,
                        nucleo,
                        &ator,
                        &cred,
                        ACAO_N3_POLITICA_REMOVER,
                        &alvo,
                        ent.desafio_id.as_deref(),
                    )
                    .await?;
                    nucleo
                        .nuvem_arquivos
                        .remover_politica(&area_id, &id)
                        .await
                        .map_err(recusa_para_erro)?;
                    Ok(axum::Json(json!({ "ok": true, "removido": id })).into_response())
                },
            )
            .await
        }
        .await,
    )
}

async fn listar_trabalhos(
    State(srv): State<Arc<Srv>>,
    AxPath(area): AxPath<String>,
    Extension(ident): Extension<Identidade>,
    uri: Uri,
) -> Response {
    responder(
        async {
            let (_h, nucleo) = exigir_humano(&srv, &ident)?;
            let (_ator, area_id) =
                crate::arquivos::autorizar_area_versoes(&srv, &ident, &area, false).await?;
            let q = query_mapa(&uri);
            let limite = q
                .get("limite")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(50);
            let lista = nucleo
                .nuvem_arquivos
                .listar_trabalhos(&area_id, limite)
                .await
                .map_err(recusa_para_erro)?;
            Ok(axum::Json(json!({ "ok": true, "trabalhos": lista })).into_response())
        }
        .await,
    )
}

fn mime_estatico_conhecido(m: &str) -> &'static str {
    match m {
        "video/mp4" => "video/mp4",
        "video/webm" => "video/webm",
        "video/quicktime" => "video/quicktime",
        "audio/mpeg" => "audio/mpeg",
        "audio/wav" => "audio/wav",
        "audio/ogg" => "audio/ogg",
        "audio/mp4" => "audio/mp4",
        "image/png" => "image/png",
        "image/jpeg" => "image/jpeg",
        "image/webp" => "image/webp",
        "image/gif" => "image/gif",
        "application/pdf" => "application/pdf",
        "text/markdown" => "text/markdown; charset=utf-8",
        "text/plain" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Calcula `Content-Range` coerente com o `Content-Length` efetivamente devolvido (`len > 0`),
/// preferindo `cr_remoto` quando casa com `bytes {ini}-{fim_real}/` (evita divergência quando
/// um objeto remoto encurta externamente).
fn calcular_content_range_efetivo(
    ini: u64,
    len: usize,
    tamanho_total_remoto: u64,
    cr_remoto: Option<&str>,
) -> String {
    let fim_real = ini.saturating_add(len as u64).saturating_sub(1);
    let total_real = tamanho_total_remoto.max(fim_real.saturating_add(1));
    let esperado_prefixo = format!("bytes {ini}-{fim_real}/");
    match cr_remoto {
        Some(cr_rem) if cr_rem.starts_with(&esperado_prefixo) => cr_rem.to_owned(),
        _ => format!("bytes {ini}-{fim_real}/{total_real}"),
    }
}

#[cfg(test)]
mod testes_nuvem_rotas {
    use super::calcular_content_range_efetivo;

    #[test]
    fn content_range_encurtado_acompanha_content_length_real() {
        // Objeto encurtou externamente de 1000 para 400 bytes: 206 deve refletir 0-399/400.
        assert_eq!(
            calcular_content_range_efetivo(0, 400, 400, Some("bytes 0-399/400")),
            "bytes 0-399/400"
        );
        // Mesmo sem header Content-Range remoto (ex.: resposta 200 fatiada), recompõe coerente.
        assert_eq!(
            calcular_content_range_efetivo(100, 300, 400, None),
            "bytes 100-399/400"
        );
        // Se remoto mentir faixa incompatível com len, prevalece o tamanho entregue.
        assert_eq!(
            calcular_content_range_efetivo(0, 400, 400, Some("bytes 0-999/1000")),
            "bytes 0-399/400"
        );
    }

    #[test]
    fn faixa_texto_nuvem_rejeita_latin1_1mib_em_tempo_linear_com_415() {
        // 1 MiB Latin-1 sem NUL (0xE9 = 'é' inválido em UTF-8) deve falhar em O(n) com 415.
        let mut latin1 = vec![b'a'; 1024 * 1024];
        latin1[0] = 0xE9;
        let t0 = std::time::Instant::now();
        let res = crate::arquivos::recortar_faixa_texto(&latin1, 0, latin1.len() as u64);
        assert!(
            t0.elapsed().as_millis() < 500,
            "recorte UTF-8 precisa ser linear O(n)"
        );
        assert!(res.is_err(), "Latin-1 inválido não pode retornar 200 OK");
        if let Err(r) = res {
            assert_eq!(crate::arquivos::erro_faixa_texto(&r).status, 415);
        }

        // Sequência truncada no fim de faixa parcial corta limpo sem erro.
        let mut parcial = b"linha1\nola ".to_vec();
        parcial.push(0xC3); // 1º byte de 'é' cortado no fim do bloco
        let ok = crate::arquivos::recortar_faixa_texto(&parcial, 0, 100);
        assert!(
            ok.is_ok(),
            "UTF-8 válido com recorte de linha deveria passar"
        );
        if let Ok(f) = ok {
            assert_eq!(f.conteudo, "linha1\n");
            assert_eq!(f.fim, 7);
            assert!(f.tem_mais);
        }
    }
}
