//! Leitura e download de arquivos da área a partir de um nó remoto (`area.arquivo_ler`).
//!
//! Quando uma sessão roda em um nó diferente da VPS (ex.: PC desktop ou notebook) e cria ou edita
//! um arquivo antes do push/sync para a VPS, `/api/v1/areas/{area}/arquivos/{texto,conteudo}`
//! pode ler o arquivo diretamente do nó autorizado e ligado à área em `nos_areas`:
//!
//! - Com `?no=<no_id>`: valida que a pessoa pode usar o nó (`pode_usar_no`) e que o nó está ligado
//!   à área em `nos_areas`; se a raiz do nó difere do disco local da VPS e o nó está conectado e
//!   anuncia `area.arquivo_ler`, tenta o nó primeiro (devolvendo a versão viva da sessão) e cai no
//!   disco local da VPS se o nó estiver offline, antigo ou sem o arquivo.
//! - Sem `?no=`: só entra como fallback depois de o disco local da VPS e a nuvem responderem 404,
//!   consultando nós conectados, autorizados para a pessoa e ligados à área em `nos_areas`.
//!
//! Segurança (falha fechada):
//! - `autorizar_arquivos` e `conferir_sensivel_leitura` (PS-A4 / PS-A6) já rodaram antes;
//! - o servidor nunca confia em raiz vinda do cliente: usa exclusivamente `nos_areas.raiz_no`;
//! - o nó revalida `politica.pastas_permitidas`, travessia sem symlinks, `O_NOFOLLOW` e PS-A6;
//! - leituras remotas sempre saem com `somente_leitura: true` e respeitam tetos de texto (4 MiB),
//!   download total (100 MiB) e streams simultâneos (PS-A11).

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use motor_contrato::contrato as ct;
use serde_json::json;
use sqlx::Row;

use crate::api::{ErroApi, pode_usar_no};
use crate::arquivos::{
    self, FaixaResultado, MAX_TEXTO_BYTES, TETO_STREAMS_GLOBAL, TETO_STREAMS_PESSOA,
    analisar_range, casa_if_none_match, content_disposition_anexo, eh_execucao_automatica,
    erro_429, erro_faixa_texto, erro_parametros_faixa_texto, if_range_permite,
    ler_parametros_faixa_texto, mime_conteudo_seguro, mime_dica_extensao, recortar_faixa_texto,
    tem_anomalia_unicode,
};
use crate::autenticacao::Ator;
use crate::banco::NOS;
use crate::canal::No;
use crate::comandos::{self, Resultado};
use crate::seguranca::Vaga;
use crate::{Srv, util};

const PRAZO_FATIA: Duration = Duration::from_secs(20);
const MAX_NOS_FALLBACK: usize = 4;

#[derive(Debug, Clone)]
pub(crate) struct CandidatoNo {
    pub no_id: String,
    pub raiz_no: String,
}

#[derive(Debug)]
pub(crate) enum AlvoNoExplicito {
    /// O nó informado aponta para a mesma raiz local da VPS: usar o disco local direto.
    LocalVps,
    /// O nó está offline ou ainda não anuncia `area.arquivo_ler`: cair para o disco local da VPS.
    IndisponivelFallbackVps,
    /// Nó remoto elegível: tentar primeiro e cair no disco local da VPS se não encontrado.
    PreferirNo(CandidatoNo),
}

struct FatiaNo {
    tamanho: u64,
    modificado_ms: Option<i64>,
    etag: String,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FaixaTextoQuery<'a> {
    pub inicio: Option<&'a str>,
    pub limite: Option<&'a str>,
    pub etag: Option<&'a str>,
}

enum ErroLeituraNo {
    NaoEncontrado,
    SemSuporte,
    Indisponivel,
    Definitivo(Box<ErroApi>),
}

fn no_id_valido(no: &str) -> bool {
    !no.is_empty()
        && no.len() <= 128
        && !no.contains("..")
        && no
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn normalizar_raiz(s: &str) -> String {
    let t = s.trim().trim_end_matches('/');
    t.to_owned()
}

fn mesma_raiz(raiz_no: &str, raiz_vps: &Path) -> bool {
    let rn = normalizar_raiz(raiz_no);
    if rn.is_empty() {
        return false;
    }
    let rv = normalizar_raiz(&raiz_vps.to_string_lossy());
    if rn == rv {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(raiz_vps) {
        let rc = normalizar_raiz(&canon.to_string_lossy());
        if rn == rc {
            return true;
        }
    }
    false
}

fn recursos_anunciam_arquivo_ler(no: &No) -> bool {
    no.ultimo_no_estado
        .as_ref()
        .and_then(|e| e["recursos"].as_array())
        .is_some_and(|r| r.iter().any(|x| x == ct::RECURSO_ARQUIVO_LER))
}

fn hora_iso_de_ms(ms: Option<i64>) -> Option<String> {
    let ms = ms?;
    let nanos = i128::from(ms) * 1_000_000;
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()
        .map(util::hora_de)
}

/// Valida e resolve um `?no=<no_id>` explícito contra `NOS` (`pode_usar_no`) e `nos_areas`.
#[allow(clippy::result_large_err)]
pub(crate) async fn resolver_no_explicito(
    srv: &Srv,
    ator: &Ator,
    area_id: &str,
    raiz_vps: &Path,
    no_id: &str,
) -> Result<AlvoNoExplicito, ErroApi> {
    let no_id = no_id.trim();
    if !no_id_valido(no_id) {
        return Err(ErroApi::invalido("Identificador de nó inválido."));
    }
    let no_reg = srv
        .banco
        .ler::<No>(NOS, no_id)
        .map_err(|e| ErroApi::interno(&format!("ler nó {no_id}: {e}")))?
        .ok_or_else(|| {
            ErroApi::novo(
                403,
                "acesso.proibido",
                "Sem permissão para acessar arquivos neste nó.",
                false,
            )
        })?;
    if !pode_usar_no(ator, &no_reg) {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Sem permissão para acessar arquivos neste nó.",
            false,
        ));
    }
    let raiz_no = crate::distribuicao_abertura::raiz_no_da_area(srv, no_id, area_id)
        .await
        .map_err(|e| ErroApi::interno(&e))?
        .ok_or_else(|| {
            ErroApi::novo(
                403,
                "acesso.proibido",
                "Este nó não está ligado à área informada.",
                false,
            )
        })?;
    if mesma_raiz(&raiz_no, raiz_vps) {
        return Ok(AlvoNoExplicito::LocalVps);
    }
    if !srv.conectado(no_id) || !recursos_anunciam_arquivo_ler(&no_reg) {
        return Ok(AlvoNoExplicito::IndisponivelFallbackVps);
    }
    Ok(AlvoNoExplicito::PreferirNo(CandidatoNo {
        no_id: no_id.to_owned(),
        raiz_no,
    }))
}

/// Lista nós remotos elegíveis para fallback automático quando o arquivo não está na VPS.
async fn listar_nos_fallback(
    srv: &Srv,
    ator: &Ator,
    area_id: &str,
    raiz_vps: &Path,
) -> Vec<CandidatoNo> {
    let Ok(rows) = sqlx::query(
        "SELECT no_id, raiz_no FROM nos_areas WHERE area_id = ?1 \
         ORDER BY atualizado_em DESC, no_id ASC LIMIT 16",
    )
    .bind(area_id)
    .fetch_all(srv.banco.pool_nucleo())
    .await
    else {
        return Vec::new();
    };
    let mut vistos = HashSet::new();
    let mut out = Vec::new();
    for r in rows {
        let no_id: String = r.try_get("no_id").unwrap_or_default();
        let raiz_no: String = r.try_get("raiz_no").unwrap_or_default();
        if no_id.is_empty()
            || raiz_no.is_empty()
            || !vistos.insert(no_id.clone())
            || mesma_raiz(&raiz_no, raiz_vps)
            || !srv.conectado(&no_id)
        {
            continue;
        }
        let Ok(Some(no_reg)) = srv.banco.ler::<No>(NOS, &no_id) else {
            continue;
        };
        if !pode_usar_no(ator, &no_reg) || !recursos_anunciam_arquivo_ler(&no_reg) {
            continue;
        }
        out.push(CandidatoNo { no_id, raiz_no });
        if out.len() >= MAX_NOS_FALLBACK {
            break;
        }
    }
    out
}

async fn ler_fatia_no(
    srv: &Arc<Srv>,
    cand: &CandidatoNo,
    cam: &str,
    inicio: u64,
    limite: usize,
) -> Result<FatiaNo, ErroLeituraNo> {
    let lim = limite.min(ct::ARQUIVO_LER_MAX_FATIA_BYTES);
    let dados = json!({
        "raiz": cand.raiz_no,
        "caminho": cam,
        "inicio": inicio,
        "limite": lim,
    });
    let res = match comandos::encaminhar(
        srv,
        &cand.no_id,
        ct::RECURSO_ARQUIVO_LER,
        dados,
        None,
        PRAZO_FATIA,
    )
    .await
    {
        Ok(r) => r,
        Err(_) => return Err(ErroLeituraNo::Indisponivel),
    };
    match res {
        Resultado::Resposta(v) if v["ok"] == true => {
            let r = &v["resultado"];
            let Some(tamanho) = r["tamanho"].as_u64() else {
                return Err(ErroLeituraNo::Indisponivel);
            };
            if tamanho > ct::ARQUIVO_LER_MAX_TOTAL_BYTES {
                return Err(ErroLeituraNo::Definitivo(Box::new(ErroApi::novo(
                    413,
                    "arquivo.grande_demais",
                    "Arquivo ultrapassa o limite permitido para leitura remota.",
                    false,
                ))));
            }
            let Some(etag) = r["etag"].as_str().filter(|s| !s.is_empty()) else {
                return Err(ErroLeituraNo::Indisponivel);
            };
            let b64 = r["dados_b64"].as_str().unwrap_or("");
            let Ok(bytes) = URL_SAFE_NO_PAD.decode(b64) else {
                return Err(ErroLeituraNo::Indisponivel);
            };
            if bytes.len() > lim {
                return Err(ErroLeituraNo::Indisponivel);
            }
            Ok(FatiaNo {
                tamanho,
                modificado_ms: r["modificado_ms"].as_i64(),
                etag: etag.to_owned(),
                bytes,
            })
        }
        Resultado::Resposta(v) => {
            let cod = v["erro"]["codigo"].as_str().unwrap_or("");
            let msg = v["erro"]["mensagem"]
                .as_str()
                .unwrap_or("Falha ao ler arquivo no nó remoto.");
            if cod == ct::NO_ARQUIVO_NAO_ENCONTRADO.codigo {
                Err(ErroLeituraNo::NaoEncontrado)
            } else if cod == ct::COMANDO_DESCONHECIDO.codigo {
                Err(ErroLeituraNo::SemSuporte)
            } else if cod == ct::NO_ARQUIVO_TRANCADO.codigo {
                Err(ErroLeituraNo::Definitivo(Box::new(ErroApi::novo(
                    403,
                    "arquivo.trancado",
                    msg,
                    false,
                ))))
            } else if cod == ct::NO_ARQUIVO_LINK_NAO_SEGUIDO.codigo {
                Err(ErroLeituraNo::Definitivo(Box::new(ErroApi::novo(
                    403,
                    "arquivo.link_nao_seguido",
                    msg,
                    false,
                ))))
            } else if cod == ct::NO_ARQUIVO_FORA_DA_AREA.codigo || cod == ct::POLITICA_PASTA.codigo
            {
                Err(ErroLeituraNo::Definitivo(Box::new(ErroApi::novo(
                    403,
                    "arquivo.fora_da_area",
                    msg,
                    false,
                ))))
            } else if cod == ct::NO_ARQUIVO_GRANDE_DEMAIS.codigo {
                Err(ErroLeituraNo::Definitivo(Box::new(ErroApi::novo(
                    413,
                    "arquivo.grande_demais",
                    msg,
                    false,
                ))))
            } else if cod == ct::NO_ARQUIVO_FORA_DO_ALCANCE.codigo {
                Err(ErroLeituraNo::Definitivo(Box::new(ErroApi::novo(
                    416,
                    "arquivo.fora_do_alcance",
                    msg,
                    false,
                ))))
            } else {
                Err(ErroLeituraNo::Indisponivel)
            }
        }
        Resultado::EmAndamento { .. } => Err(ErroLeituraNo::Indisponivel),
    }
}

/// Lê `/arquivos/texto` diretamente de um nó candidato. Devolve `Ok(None)` quando o arquivo não
/// existe nesse nó ou o nó não está disponível/não suporta o comando (permitindo fallback).
#[allow(clippy::result_large_err)]
pub(crate) async fn ler_texto_de_no(
    srv: &Arc<Srv>,
    cand: &CandidatoNo,
    cam: &str,
    faixa_q: FaixaTextoQuery<'_>,
) -> Result<Option<Response>, ErroApi> {
    let faixa = ler_parametros_faixa_texto(faixa_q.inicio, faixa_q.limite)
        .map_err(|()| erro_parametros_faixa_texto())?;

    if let Some((inicio, limite)) = faixa {
        let lim_ef = limite.min(ct::ARQUIVO_LER_MAX_FATIA_BYTES);
        let fatia = match ler_fatia_no(srv, cand, cam, inicio, lim_ef).await {
            Ok(f) => f,
            Err(
                ErroLeituraNo::NaoEncontrado
                | ErroLeituraNo::SemSuporte
                | ErroLeituraNo::Indisponivel,
            ) => return Ok(None),
            Err(ErroLeituraNo::Definitivo(e)) => {
                if e.codigo == "arquivo.fora_do_alcance" {
                    return Err(erro_faixa_texto(&arquivos::RecusaFaixaTexto::ForaDoArquivo));
                }
                return Err(*e);
            }
        };
        if faixa_q.etag.is_some_and(|e| e != fatia.etag) {
            return Err(ErroApi::novo(
                409,
                "arquivo.mudou",
                "O arquivo mudou desde a primeira faixa; recarregue do começo.",
                false,
            ));
        }
        let f = recortar_faixa_texto(&fatia.bytes, inicio, fatia.tamanho)
            .map_err(|r| erro_faixa_texto(&r))?;
        let anomalia = tem_anomalia_unicode(cam, false) || tem_anomalia_unicode(&f.conteudo, true);
        return Ok(Some(
            (
                StatusCode::OK,
                axum::Json(json!({
                    "ok": true,
                    "caminho": cam,
                    "tamanho": fatia.tamanho,
                    "modificado_em": hora_iso_de_ms(fatia.modificado_ms),
                    "etag": fatia.etag,
                    "mime": mime_dica_extensao(cam),
                    "conteudo": f.conteudo,
                    "inicio": f.inicio,
                    "fim": f.fim,
                    "total": fatia.tamanho,
                    "tem_mais": f.tem_mais,
                    "linha_cortada": f.linha_cortada,
                    "anomalia_unicode": anomalia,
                    "somente_leitura": true,
                    "execucao_automatica": eh_execucao_automatica(cam),
                    "origem_no": cand.no_id,
                })),
            )
                .into_response(),
        ));
    }

    // Leitura integral de texto (até MAX_TEXTO_BYTES = 4 MiB, em fatias de 1 MiB).
    let f0 = match ler_fatia_no(srv, cand, cam, 0, ct::ARQUIVO_LER_MAX_FATIA_BYTES).await {
        Ok(f) => f,
        Err(
            ErroLeituraNo::NaoEncontrado | ErroLeituraNo::SemSuporte | ErroLeituraNo::Indisponivel,
        ) => return Ok(None),
        Err(ErroLeituraNo::Definitivo(e)) => return Err(*e),
    };
    if f0.tamanho > MAX_TEXTO_BYTES as u64 {
        return Err(ErroApi::novo(
            413,
            "arquivo.grande_demais",
            "Arquivo ultrapassa o limite de 4 MiB para leitura de texto.",
            false,
        ));
    }
    let total = usize::try_from(f0.tamanho).unwrap_or(MAX_TEXTO_BYTES + 1);
    if total > MAX_TEXTO_BYTES {
        return Err(ErroApi::novo(
            413,
            "arquivo.grande_demais",
            "Arquivo ultrapassa o limite de 4 MiB para leitura de texto.",
            false,
        ));
    }
    let etag = f0.etag;
    let mod_iso = hora_iso_de_ms(f0.modificado_ms);
    let mut bytes = Vec::with_capacity(total);
    bytes.extend_from_slice(&f0.bytes);

    let mut passos = 0usize;
    while bytes.len() < total {
        passos += 1;
        if passos > 8 {
            return Err(ErroApi::interno("Leitura de texto do nó excedeu passos."));
        }
        let pedir = (total - bytes.len()).min(ct::ARQUIVO_LER_MAX_FATIA_BYTES);
        let prox = match ler_fatia_no(srv, cand, cam, bytes.len() as u64, pedir).await {
            Ok(f) => f,
            Err(ErroLeituraNo::Definitivo(e)) => return Err(*e),
            Err(_) => {
                return Err(ErroApi::novo(
                    503,
                    "no_desconectado",
                    "O nó remoto desconectou durante a leitura do arquivo.",
                    true,
                ));
            }
        };
        if prox.etag != etag {
            return Err(ErroApi::novo(
                409,
                "arquivo.mudou",
                "O arquivo mudou durante a leitura no nó remoto; tente novamente.",
                true,
            ));
        }
        if prox.bytes.is_empty() {
            break;
        }
        bytes.extend_from_slice(&prox.bytes);
    }

    if bytes.len() > MAX_TEXTO_BYTES {
        return Err(ErroApi::novo(
            413,
            "arquivo.grande_demais",
            "Arquivo ultrapassa o limite de 4 MiB para leitura de texto.",
            false,
        ));
    }
    if bytes.contains(&0) {
        return Err(ErroApi::novo(
            415,
            "arquivo.binario",
            "Arquivo binário não legível como texto UTF-8.",
            false,
        ));
    }
    let conteudo = String::from_utf8(bytes).map_err(|_| {
        ErroApi::novo(
            415,
            "arquivo.binario",
            "Arquivo não é texto UTF-8 válido.",
            false,
        )
    })?;
    let anomalia = tem_anomalia_unicode(cam, false) || tem_anomalia_unicode(&conteudo, true);
    let exec_auto = eh_execucao_automatica(cam);
    let mime = mime_dica_extensao(cam);

    Ok(Some(
        (
            StatusCode::OK,
            axum::Json(json!({
                "ok": true,
                "caminho": cam,
                "tamanho": conteudo.len(),
                "modificado_em": mod_iso,
                "etag": etag,
                "mime": mime,
                "conteudo": conteudo,
                "anomalia_unicode": anomalia,
                "somente_leitura": true,
                "execucao_automatica": exec_auto,
                "origem_no": cand.no_id,
            })),
        )
            .into_response(),
    ))
}

/// Fallback automático de `/arquivos/texto` em nós remotos ligados à área.
#[allow(clippy::result_large_err)]
pub(crate) async fn ler_texto_fallback(
    srv: &Arc<Srv>,
    ator: &Ator,
    area_id: &str,
    raiz_vps: &Path,
    cam: &str,
    faixa_q: FaixaTextoQuery<'_>,
) -> Result<Option<Response>, ErroApi> {
    let cands = listar_nos_fallback(srv, ator, area_id, raiz_vps).await;
    for cand in &cands {
        if let Some(resp) = ler_texto_de_no(srv, cand, cam, faixa_q).await? {
            return Ok(Some(resp));
        }
    }
    Ok(None)
}

struct EstadoStreamNo {
    srv: Arc<Srv>,
    cand: CandidatoNo,
    cam: String,
    etag: String,
    pos: u64,
    restante: u64,
    primeiro: Option<Vec<u8>>,
    _vaga_pessoa: Vaga,
    _vaga_global: Vaga,
}

/// Serve `GET`/`HEAD /arquivos/conteudo` diretamente de um nó candidato, com `ETag`, `Range`,
/// `If-None-Match`, `Content-Disposition: attachment`, MIME seguro por magic bytes e vagas PS-A11.
#[allow(clippy::result_large_err)]
pub(crate) async fn servir_conteudo_de_no(
    srv: &Arc<Srv>,
    pessoa: &str,
    cand: &CandidatoNo,
    cam: &str,
    cabecalhos: &HeaderMap,
    somente_cabeca: bool,
) -> Result<Option<Response>, ErroApi> {
    let lim_ini = if somente_cabeca {
        1024
    } else {
        ct::ARQUIVO_LER_MAX_FATIA_BYTES
    };
    let f0 = match ler_fatia_no(srv, cand, cam, 0, lim_ini).await {
        Ok(f) => f,
        Err(
            ErroLeituraNo::NaoEncontrado | ErroLeituraNo::SemSuporte | ErroLeituraNo::Indisponivel,
        ) => return Ok(None),
        Err(ErroLeituraNo::Definitivo(e)) => return Err(*e),
    };

    let total = f0.tamanho;
    let etag = f0.etag;
    let nome = cam.rsplit('/').next().unwrap_or("arquivo");
    let sniff_len = f0.bytes.len().min(1024);
    let mime = mime_conteudo_seguro(nome, &f0.bytes[..sniff_len]);

    let aplicar_base = |h: &mut HeaderMap| {
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
        h.insert(header::CONTENT_DISPOSITION, content_disposition_anexo(nome));
        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        if let Ok(v) = HeaderValue::from_str(&etag) {
            h.insert(header::ETAG, v);
        }
    };

    if casa_if_none_match(cabecalhos, &etag) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        aplicar_base(resp.headers_mut());
        return Ok(Some(resp));
    }

    let range_cab = cabecalhos.get(header::RANGE).and_then(|v| v.to_str().ok());
    let (status, ini, len, content_range) = if let Some(rc) = range_cab
        && if_range_permite(cabecalhos, &etag)
    {
        match analisar_range(rc, total) {
            FaixaResultado::Insatisfazivel => {
                let mut resp = Response::new(Body::empty());
                *resp.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                aplicar_base(resp.headers_mut());
                if let Ok(v) = HeaderValue::from_str(&format!("bytes */{total}")) {
                    resp.headers_mut().insert(header::CONTENT_RANGE, v);
                }
                return Ok(Some(resp));
            }
            FaixaResultado::Parcial { ini, fim } => (
                StatusCode::PARTIAL_CONTENT,
                ini,
                fim - ini + 1,
                Some(format!("bytes {ini}-{fim}/{total}")),
            ),
            FaixaResultado::Ignorar => (StatusCode::OK, 0, total, None),
        }
    } else {
        (StatusCode::OK, 0, total, None)
    };

    if somente_cabeca {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = status;
        aplicar_base(resp.headers_mut());
        if let Some(cr) = content_range
            && let Ok(v) = HeaderValue::from_str(&cr)
        {
            resp.headers_mut().insert(header::CONTENT_RANGE, v);
        }
        if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
            resp.headers_mut().insert(header::CONTENT_LENGTH, v);
        }
        return Ok(Some(resp));
    }

    // PS-A11: respeita o mesmo teto de streams simultâneos do disco local.
    let chave_pessoa = format!("p:{pessoa}");
    let Some(vaga_pessoa) = srv
        .streams_arquivos
        .pegar(&chave_pessoa, TETO_STREAMS_PESSOA)
    else {
        return Ok(Some(erro_429(
            "Limite de streams simultâneos por pessoa atingido.",
            5,
        )));
    };
    let Some(vaga_global) = srv
        .streams_arquivos
        .pegar("__global__", TETO_STREAMS_GLOBAL)
    else {
        return Ok(Some(erro_429(
            "Limite global de streams de arquivos atingido.",
            5,
        )));
    };

    let f0_len = f0.bytes.len() as u64;
    let body = if len == 0 {
        drop((vaga_pessoa, vaga_global));
        Body::empty()
    } else if ini.saturating_add(len) <= f0_len {
        let a = usize::try_from(ini).unwrap_or(0);
        let b = usize::try_from(ini.saturating_add(len)).unwrap_or(f0.bytes.len());
        let fatia = f0.bytes[a..b].to_vec();
        drop((vaga_pessoa, vaga_global));
        Body::from(fatia)
    } else {
        let (primeiro, pos, restante) = if ini < f0_len {
            let a = usize::try_from(ini).unwrap_or(0);
            let ped = f0.bytes[a..].to_vec();
            let ja = ped.len() as u64;
            (Some(ped), ini.saturating_add(ja), len.saturating_sub(ja))
        } else {
            (None, ini, len)
        };
        let estado = EstadoStreamNo {
            srv: Arc::clone(srv),
            cand: cand.clone(),
            cam: cam.to_owned(),
            etag: etag.clone(),
            pos,
            restante,
            primeiro,
            _vaga_pessoa: vaga_pessoa,
            _vaga_global: vaga_global,
        };
        let stream = futures_util::stream::unfold(estado, |mut st| async move {
            if let Some(ped) = st.primeiro.take() {
                return Some((Ok::<Bytes, std::io::Error>(Bytes::from(ped)), st));
            }
            if st.restante == 0 {
                return None;
            }
            let pedir = usize::try_from(st.restante.min(ct::ARQUIVO_LER_MAX_FATIA_BYTES as u64))
                .unwrap_or(0);
            if pedir == 0 {
                return None;
            }
            match ler_fatia_no(&st.srv, &st.cand, &st.cam, st.pos, pedir).await {
                Ok(f) if f.etag != st.etag => Some((
                    Err(std::io::Error::other(
                        "arquivo alterado durante download remoto",
                    )),
                    EstadoStreamNo { restante: 0, ..st },
                )),
                Ok(f) if f.bytes.is_empty() => None,
                Ok(f) => {
                    let n = (f.bytes.len() as u64).min(st.restante);
                    let ped = if (n as usize) < f.bytes.len() {
                        f.bytes[..(n as usize)].to_vec()
                    } else {
                        f.bytes
                    };
                    st.pos = st.pos.saturating_add(n);
                    st.restante = st.restante.saturating_sub(n);
                    Some((Ok(Bytes::from(ped)), st))
                }
                Err(_) => Some((
                    Err(std::io::Error::other(
                        "falha ao ler fatia do arquivo no nó remoto",
                    )),
                    EstadoStreamNo { restante: 0, ..st },
                )),
            }
        });
        Body::from_stream(stream)
    };

    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    aplicar_base(resp.headers_mut());
    if let Some(cr) = content_range
        && let Ok(v) = HeaderValue::from_str(&cr)
    {
        resp.headers_mut().insert(header::CONTENT_RANGE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, v);
    }
    Ok(Some(resp))
}

/// Fallback automático de `/arquivos/conteudo` em nós remotos ligados à área.
#[allow(clippy::result_large_err)]
pub(crate) async fn servir_conteudo_fallback(
    srv: &Arc<Srv>,
    ator: &Ator,
    area_id: &str,
    raiz_vps: &Path,
    cam: &str,
    cabecalhos: &HeaderMap,
    somente_cabeca: bool,
) -> Result<Option<Response>, ErroApi> {
    let cands = listar_nos_fallback(srv, ator, area_id, raiz_vps).await;
    for cand in &cands {
        if let Some(resp) =
            servir_conteudo_de_no(srv, &ator.pessoa, cand, cam, cabecalhos, somente_cabeca).await?
        {
            return Ok(Some(resp));
        }
    }
    Ok(None)
}
