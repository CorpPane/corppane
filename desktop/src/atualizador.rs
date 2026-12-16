//! Atualizador da casca (`D-25`, `P11`, `TD-10`, `R1-DSK-11`; `D2-C`).
//!
//! O Velopack procura, baixa e confere o SHA-256 do próprio feed; **antes** de qualquer
//! aplicação, o pacote inteiro passa pela barreira de `nucleo-atualizacao`: assinatura Minisign
//! contra as 2 chaves fixadas abaixo, comentário confiável com produto, canal e SHA-256 do pacote,
//! e `versao_seq` estritamente acima da instalada e da maior já vista. Aprovado, o pacote fica
//! pendente e é aplicado quando a pessoa sai pelo menu (nada reinicia à força).
//!
//! Fecha por padrão: sem as 2 chaves públicas fixadas ou sem `CORPPANE_VERSAO_SEQ` no build, o
//! atualizador nem procura. A lógica testável mora em `nucleo_atualizacao` (`barreira`,
//! `desktop`); aqui só a ligação.
//!
//! Pendências declaradas: a checagem do `VerifiedAndReputablePolicyState` (Smart App Control)
//! pede uma chamada Win32 nova, que não entra sem aprovação de `unsafe`; a volta em `<= 30 s` com
//! sonda de saúde fica com o Velopack (instalação atômica) até haver sonda na casca.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use nucleo_atualizacao::{
    CanalAtualizacao, ChavesPublicasPinadas, DecisaoPacote, EsperadoPacote, EstadoLocalAtualizacao,
    MAX_PACOTE_BYTES, Recusa, VerificadorMinisign, aprovar_pacote, chave_pinada_de_linha_minisign,
    url_minisig_do_pacote, versao_seq_de_build,
};
use tauri::{AppHandle, Manager, Runtime};
use velopack::sources::HttpSource;
use velopack::{UpdateCheck, UpdateInfo, UpdateManager, UpdateOptions};

/// Produto no comentário confiável do `.minisig` das releases da casca.
pub const PRODUTO: &str = "corppane-desktop";
/// Canal desta build.
pub const CANAL: CanalAtualizacao = CanalAtualizacao::Estavel;
/// Feed do Velopack (pacotes e `.minisig` lado a lado).
pub const FEED: &str = "https://corppane.exemplo.com/desktop/atualizacoes";
/// Chaves públicas Minisign fixadas (2ª linha do `.pub`). **Ainda não existem**: geradas fora
/// desta máquina, entram aqui por commit revisado. Enquanto `None`, não há atualização.
const CHAVE_PRIMARIA: Option<&str> = None;
const CHAVE_ROTACAO: Option<&str> = None;
/// `versao_seq` desta build, gravada pela release (`CORPPANE_VERSAO_SEQ`).
const VERSAO_SEQ_BUILD: Option<&str> = option_env!("CORPPANE_VERSAO_SEQ");

/// Primeira procura depois de subir e intervalo entre procuras.
const ESPERA_INICIAL: Duration = Duration::from_secs(120);
const INTERVALO: Duration = Duration::from_secs(6 * 3600);
const ARQUIVO_ESTADO: &str = "atualizacao.json";

/// Atualização aprovada pela barreira, aplicada na saída pelo menu.
pub struct Pendente(Mutex<Option<UpdateInfo>>);

fn chaves() -> Result<ChavesPublicasPinadas, Recusa> {
    let (Some(p), Some(r)) = (CHAVE_PRIMARIA, CHAVE_ROTACAO) else {
        return Err(Recusa::nova(
            503,
            "atualizacao.nao_configurada: chaves Minisign ainda não fixadas",
        ));
    };
    ChavesPublicasPinadas::novas(
        chave_pinada_de_linha_minisign(p)?,
        chave_pinada_de_linha_minisign(r)?,
    )
}

fn caminho_estado<R: Runtime>(app: &AppHandle<R>) -> Result<PathBuf, Recusa> {
    app.path()
        .app_config_dir()
        .map(|d| d.join(ARQUIVO_ESTADO))
        .map_err(|e| Recusa::erro_interno(format!("atualizacao.estado_invalido: {e}")))
}

fn erro_velopack(e: velopack::Error) -> Recusa {
    Recusa::indisponivel(format!("atualizacao.feed_indisponivel: {e}"))
}

/// Uma procura completa. `Ok(Some(versao))` quando um pacote novo foi aprovado e ficou pendente.
fn procurar<R: Runtime>(app: &AppHandle<R>) -> Result<Option<String>, Recusa> {
    let chaves = chaves()?;
    let instalada = versao_seq_de_build(VERSAO_SEQ_BUILD)?;
    let caminho = caminho_estado(app)?;
    let mut estado = EstadoLocalAtualizacao::carregar(&caminho, instalada)?;

    let opcoes = UpdateOptions {
        AllowVersionDowngrade: false,
        ExplicitChannel: None,
        MaximumDeltasBeforeFallback: -1,
    };
    let um =
        UpdateManager::new(HttpSource::new(FEED), Some(opcoes), None).map_err(erro_velopack)?;
    let UpdateCheck::UpdateAvailable(info) = um.check_for_updates().map_err(erro_velopack)? else {
        return Ok(None);
    };
    if info.IsDowngrade {
        return Err(Recusa::conflito(
            "atualizacao.downgrade_recusado: o feed ofereceu versão menor ou lateral",
        ));
    }
    let arquivo = info.TargetFullRelease.FileName.clone();
    let url_assinatura = url_minisig_do_pacote(FEED, &arquivo)?;
    um.download_updates(&info, None).map_err(erro_velopack)?;

    let pacote_caminho = velopack::locator::auto_locate_app_manifest(
        velopack::locator::LocationContext::FromCurrentExe,
    )
    .map_err(erro_velopack)?
    .get_packages_dir()
    .join(&arquivo);
    let tamanho = std::fs::metadata(&pacote_caminho)
        .map_err(|e| Recusa::erro_interno(format!("atualizacao.pacote_ausente: {e}")))?
        .len();
    if tamanho > MAX_PACOTE_BYTES {
        let _ = std::fs::remove_file(&pacote_caminho);
        return Err(Recusa::nova(
            413,
            "atualizacao.tamanho_excedido: pacote excede 64 MiB",
        ));
    }
    let pacote = std::fs::read(&pacote_caminho).map_err(|e| {
        let _ = std::fs::remove_file(&pacote_caminho);
        Recusa::erro_interno(format!("atualizacao.pacote_ausente: {e}"))
    })?;
    let assinatura = velopack::download::download_url_as_string(&url_assinatura).map_err(|e| {
        let _ = std::fs::remove_file(&pacote_caminho);
        erro_velopack(e)
    })?;

    let esperado = EsperadoPacote {
        produto: PRODUTO,
        canal: CANAL,
        versao_seq_instalada: instalada,
        maior_versao_seq_vista: estado.maior_versao_seq_vista,
    };
    match aprovar_pacote(
        &pacote,
        &assinatura,
        &chaves,
        &VerificadorMinisign::novo(),
        &esperado,
    ) {
        Ok(DecisaoPacote::Instalar(aprovado)) => {
            estado.registrar_aprovada(aprovado.versao_seq);
            estado.salvar_atomico(&caminho)?;
            if let Some(p) = app.try_state::<Pendente>()
                && let Ok(mut g) = p.0.lock()
            {
                *g = Some(info);
            }
            Ok(Some(aprovado.versao))
        }
        Ok(DecisaoPacote::JaInstalado) => Ok(None),
        Err(recusa) => {
            // Pacote recusado não fica no disco para ser aplicado por engano.
            let _ = std::fs::remove_file(&pacote_caminho);
            Err(recusa)
        }
    }
}

/// Liga o atualizador: guarda o estado de pendência e procura em segundo plano.
pub fn iniciar<R: Runtime>(app: &AppHandle<R>) {
    app.manage(Pendente(Mutex::new(None)));
    if chaves().is_err() || versao_seq_de_build(VERSAO_SEQ_BUILD).is_err() {
        // Fecha por padrão: sem chave fixada ou sem versao_seq, não procura nada.
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(ESPERA_INICIAL);
        loop {
            match procurar(&app) {
                Ok(Some(versao)) => {
                    crate::janela::definir_texto_bandeja(
                        &app,
                        &format!("CorpPane: versão {versao} pronta; aplica ao sair pelo menu"),
                    );
                }
                Ok(None) => {}
                Err(recusa) => eprintln!("CorpPane: atualização recusada: {recusa}"),
            }
            std::thread::sleep(INTERVALO);
        }
    });
}

/// Na saída pelo menu: com pacote aprovado pendente, entrega ao Velopack para aplicar depois que
/// o processo sair (sem reiniciar).
pub fn aplicar_pendente_ao_sair<R: Runtime>(app: &AppHandle<R>) {
    let Some(p) = app.try_state::<Pendente>() else {
        return;
    };
    let Some(info) = p.0.lock().ok().and_then(|mut g| g.take()) else {
        return;
    };
    let Ok(um) = UpdateManager::new(HttpSource::new(FEED), None, None) else {
        return;
    };
    if let Err(e) = um.wait_exit_then_apply_updates(&info, true, false, Vec::<String>::new()) {
        eprintln!("CorpPane: não consegui agendar a atualização: {e}");
    }
}
