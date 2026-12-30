#![forbid(unsafe_code)]

//! Núcleo puro em Rust do App Desktop (`D2-A` — `CADERNO-TELA-N5` v1.3.4 `D-1..D-26` +
//! `CADERNO-9` v1.2.6 `CM-8..14`, `CM-18`, `CM-19.2`, `CM-21`, `CM-22.4`, `CM-27..31`,
//! `CM-36..46`).
//!
//! 100% compilável e testável no Linux VPS sem dependências de Tauri/`wry`/Win32,
//! mantendo `#![forbid(unsafe_code)]` e zero `unwrap`/`expect`/`panic!`/`row.get(`.
//!
//! Crate próprio e portável desde o `D2-C` fatia 2: compila também em
//! `x86_64-pc-windows-msvc`, sem `std::os::unix` fora de `cfg(unix)` e sem depender de
//! `nucleo-subir`, `nucleo-fundacao`, `nucleo-agenda`, `nucleo-arquivos-eventos` nem
//! `nucleo-navegadores` (o que ele usava desses mora copiado em [`base`]; o `Recusa` é o
//! verdadeiro, do crate portável `nucleo-recusa`). O
//! `nucleo-redesenho` reexporta tudo em `nucleo_redesenho::desktop_core`, e a casca
//! `desktop/` depende deste crate direto.

use std::error::Error;
use std::fmt;

use crate::base::{Recusa, hex_aleatorio};
use crate::base::{codificar_base64url_sem_padding, codificar_hex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod atalhos;
pub mod bandeja_estado;
pub mod base;
pub mod dnd_opaco;
pub mod endereco_portal;
pub mod fechamento_m4;
pub mod fila_offline;
pub mod guarda_a4;
pub mod guarda_partida;
pub mod midia_proxy;
pub mod pareamento_nivel3;
pub mod politica_docker;
pub mod seguranca_url;
pub mod sessao_cliente;

pub use atalhos::{
    ATALHO_GLOBAL_CAIXA, ATALHO_GLOBAL_POR_TI, AcaoAtalho, AtalhoTeclado, FocoAtivoJanela,
    MapaAtalhosDesktop, Modificadores, TeclaAtalho, TeclaMortaAbnt2, deve_suprimir_atalhos_janela,
    parsear_e_validar_atalho, validar_atalho, validar_atalho_global,
};
pub use bandeja_estado::{
    AcaoFecharSemRisco, AcaoMenuBandeja, CorPontoBandeja, DecisaoFechamento, EstadoAutosaveDesktop,
    EstadoBandeja, EstadoConexaoBase, GeometriaJanela, ItemMenuBandeja, ModoSincronizacaoRetomada,
    OpcaoDialogoFechamento, PlanoRetomadaPosSuspensao, ResumoAbaAutosave, RetanguloMonitor,
    RiscoFechamento, TopologiaDesktop, avaliar_fechamento, carregar_autosave,
    planejar_retomada_pos_suspensao, salvar_autosave_atomico, validar_geometria_contra_monitores,
};
pub use dnd_opaco::{
    ArquivoSoltoJs, CaminhoExplorerAutorizado, ChunkUpload, ClienteUploadDesktop, DestinoUpload,
    MAX_ARQUIVOS_DND, MAX_BYTES_ARQUIVO_DND, MAX_CHUNK_UPLOAD_BYTES, NomeArquivoSanitizado,
    RegistroDndOpaco, ResultadoUploadArquivo, SessaoUploadCriada, sanitizar_nome_arquivo_m73,
    validar_caminho_abrir_explorer,
};
pub use endereco_portal::{
    ARQUIVO_ENDERECO_PORTAL, CAMPO_PORTAL, DecisaoJanelaNovaTela, DecisaoTela,
    MAX_ENDERECO_GUARDADO_BYTES, MotivoEnderecoPortal, PAGINA_CONFIGURAR, PAGINA_CONFIGURAR_ERRO,
    ROTA_SALVAR_ENDERECO, carregar_endereco_portal, decidir_janela_nova_tela,
    decidir_navegacao_tela, e_origem_tela_local, mesma_origem_portal, normalizar_endereco_portal,
    salvar_endereco_portal, url_tela_local,
};
pub use fechamento_m4::{
    AlertaNuvemM4, ArtefatosLegadoM4, EstadoFechamentoM4, MaquinaFechamentoM4, RelatorioSondaToken,
    RespostaSondaToken, SondaTokenLegado, TokenLegadoEncontrado, detectar_alerta_nuvem,
};
pub use fila_offline::{
    EstadoItemFila, FilaOfflineDesktop, ItemFilaDescriptografado, MAX_IDADE_FILA_OFFLINE_S,
    NivelOperacaoOffline, PedidoEnfileirarOffline, RelatorioDrenagemFila, ResultadoEnvioItem,
    TipoItemFilaOffline, TransportadorFilaOffline,
};
pub use guarda_a4::{
    CursorPublico, MetadadosA4Validados, OrigemEntrada, RastreadorEntregaA4, RebaixamentoOrigem,
    formatar_cursor_publico, parsear_cursor_publico, preparar_metadados_a4,
    preparar_metadados_a4_obrigatorio, rebaixar_origem, satisfaz_prova_2_passos,
    tentar_alterar_origem,
};
pub use guarda_partida::{
    ENV_WEBVIEW2_ARGS, OrigemViolacaoPartida, PermissaoPartida, ViolacaoPartida,
    verificar_guarda_partida, verificar_guarda_partida_os, verificar_guarda_partida_processo,
};
pub use midia_proxy::{
    CACHE_CONTROL_NO_STORE, CORP_SAME_ORIGIN, CSP_CONTEUDO, CSP_PREVIA, ClasseMidia, MetodoMidia,
    REFERRER_POLICY_NO_REFERRER, RequisicaoMidiaLocal, RequisicaoMidiaValidada, RespostaMidiaBruta,
    RespostaMidiaSegura, X_CONTENT_TYPE_OPTIONS_NOSNIFF, X_DNS_PREFETCH_CONTROL_OFF,
    normalizar_resposta_midia, preparar_requisicao_midia, validar_etag_forte, validar_rota_midia,
};
pub use pareamento_nivel3::{
    CodigoCurtoPareamento, ConfirmacaoNivel3Concluida, DOMINIO_CODIGO_CURTO,
    DOMINIO_COMMIT_SERVIDOR, DOMINIO_COMPROMISSO_PAREAMENTO, DOMINIO_HASH_ITEM_LOTE_A5,
    DOMINIO_PROVA_POSSE, DOMINIO_SAS_PAREAMENTO, ItemLoteNivel3, METODO_NIVEL3_APARELHO,
    PLATAFORMAS_PAREAMENTO, ParametrosSasPareamento, PedidoConfirmacaoNivel3Js,
    PedidoPareamentoCodigoCurto, PoliticaFalhaLote, RelatorioExecucaoLote, ResultadoItemLote,
    ResultadoPareamentoResgate, ResumoDesafioNivel3Servidor, VerificadorAssinaturaServidor,
    VerificadorEd25519Servidor, calcular_compromisso_pareamento, calcular_hash_codigo_curto,
    calcular_hash_item_lote_canonico, calcular_hash_lote_ordenado, confirmar_nivel3,
    derivar_sas_4_digitos, executar_lote_nivel3_pos_confirmacao, executar_pareamento_commit_reveal,
    montar_mensagem_commit_servidor, montar_mensagem_prova_posse, motivo_servidor_nivel3,
    prazo_efetivo_nivel3,
};
pub use politica_docker::{
    DOCKER_RUN_CARGO_JOBS_TETO_PADRAO, DOCKER_RUN_CPUS_TETO_PADRAO, DOCKER_RUN_MEMORIA_MIN_MIB,
    DOCKER_RUN_MEMORIA_TETO_PADRAO_MIB, ResultadoBlindagemDocker, TetosDockerNo,
    blindar_comando_docker_run, blindar_processamento_docker, comando_usa_docker_run,
    parsear_cpus_docker, parsear_memoria_docker_bytes,
};
pub use seguranca_url::{
    DecisaoJanelaNovaFilha, DecisaoNavegacao, LancadorUsoUnico, MotivoBloqueioUrl,
    PoliticaUrlDesktop, RascunhoInterceptado, RespostaLancadorHtml, UrlSeguraValidada,
    extrair_rascunho_url_portal, interceptar_janela_nova_filha, validar_abrir_externo,
    validar_navegacao_filha_app, validar_navegacao_filha_app_com_lancador,
    validar_navegacao_filha_externa, validar_navegacao_principal, validar_url_estrita_w2,
};
pub use sessao_cliente::{
    AlgoritmoChave, AssinadorChaveAparelho, ClienteHttpDesktop, CofreCredenciaisDesktop,
    CredenciaisSessao, EscopoAparelho, EstadoSessaoJs, FutDesktopCore, GerenciadorSessaoDesktop,
    JANELA_GRACA_REFRESH_S, LimpadorCacheDesktop, METADE_ORDEM_P256, ORDEM_P256,
    PayloadDpopInspecionado, RelogioDesktop, RequisicaoApiDesktop, RequisicaoHttpDesktop,
    RespostaHttpDesktop, assinar_nivel3_para_servidor, assinar_para_servidor,
    assinatura_aparelho_para_servidor, calcular_ath, construir_prova_dpop,
    eh_cabecalho_extra_permitido_api, eh_erro_aparelho_revogado, inspecionar_payload_dpop,
    montar_mensagem_nivel3_aparelho, s_baixo_p256, validar_cabecalhos_extras_api,
    validar_metodo_api_desktop, validar_rota_api_desktop,
};

/// Erro tipado estruturado do núcleo Desktop (`D2-A`), compatível com `S-44` e com [`Recusa`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ErroDesktop {
    pub status: u16,
    pub codigo: String,
    pub mensagem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regra: Option<String>,
}

impl ErroDesktop {
    pub fn nova(
        status: u16,
        codigo: impl Into<String>,
        mensagem: impl Into<String>,
        regra: Option<&str>,
    ) -> Self {
        Self {
            status,
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            regra: regra.map(str::to_owned),
        }
    }

    pub fn entrada_invalida(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(400, codigo, mensagem, None)
    }

    pub fn nao_autenticado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(401, codigo, mensagem, None)
    }

    pub fn proibido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(403, codigo, mensagem, None)
    }

    pub fn nao_encontrado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(404, codigo, mensagem, None)
    }

    pub fn metodo_nao_permitido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(405, codigo, mensagem, None)
    }

    pub fn conflito(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(409, codigo, mensagem, None)
    }

    pub fn payload_grande(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(413, codigo, mensagem, None)
    }

    pub fn erro_interno(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(500, codigo, mensagem, None)
    }

    pub fn indisponivel(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(503, codigo, mensagem, None)
    }

    pub fn com_regra(mut self, regra: impl Into<String>) -> Self {
        self.regra = Some(regra.into());
        self
    }

    pub fn para_recusa(&self) -> Recusa {
        Recusa::nova(self.status, format!("{}: {}", self.codigo, self.mensagem))
    }
}

impl fmt::Display for ErroDesktop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{} {}] {}", self.status, self.codigo, self.mensagem)
    }
}

impl Error for ErroDesktop {}

impl From<ErroDesktop> for Recusa {
    fn from(erro: ErroDesktop) -> Self {
        erro.para_recusa()
    }
}

/// Gera `n_bytes` aleatórios CSPRNG a partir de `getrandom` via `nucleo-arquivos-eventos`.
pub(crate) fn bytes_aleatorios(n_bytes: usize) -> Result<Vec<u8>, ErroDesktop> {
    let hex = hex_aleatorio(n_bytes).map_err(|e| {
        ErroDesktop::erro_interno(
            "desktop.entropia_indisponivel",
            format!("Falha ao gerar bytes CSPRNG: {e}"),
        )
    })?;
    decodificar_hex_estrito(&hex).ok_or_else(|| {
        ErroDesktop::erro_interno(
            "desktop.entropia_invalida",
            "Falha ao decodificar entropia hexadecimal gerada pelo sistema.",
        )
    })
}

/// Gera identificador opaco CSPRNG com 192 bits de entropia (32 caracteres base64url, >= 22 chars / >= 128 bits).
pub(crate) fn gerar_id_opaco_128bits() -> Result<String, ErroDesktop> {
    let bytes = bytes_aleatorios(24)?;
    Ok(codificar_base64url_sem_padding(&bytes))
}

/// Gera UUID v4 (RFC 4122) usando CSPRNG do sistema operacional.
pub(crate) fn gerar_uuid_v4() -> Result<String, ErroDesktop> {
    let mut b = bytes_aleatorios(16)?;
    if b.len() != 16 {
        return Err(ErroDesktop::erro_interno(
            "desktop.entropia_invalida",
            "Tamanho inesperado ao gerar UUID v4.",
        ));
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

pub(crate) fn decodificar_hex_estrito(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pares, resto) = bytes.as_chunks::<2>();
    if !resto.is_empty() {
        return None;
    }
    for &[hi, lo] in pares {
        let a = nibble_hex(hi)?;
        let b = nibble_hex(lo)?;
        out.push((a << 4) | b);
    }
    Some(out)
}

fn nibble_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Base64 padrão (RFC 4648 §4) com padding `=`, usado em hashes CSP (`'sha256-...'`).
pub(crate) fn codificar_base64_padrao(dados: &[u8]) -> String {
    const ALF: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(dados.len().div_ceil(3) * 4);
    let (chunks, resto) = dados.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        out.push(ALF[(b0 >> 2) as usize] as char);
        out.push(ALF[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(ALF[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        out.push(ALF[(b2 & 0x3f) as usize] as char);
    }
    match resto {
        [b0] => {
            out.push(ALF[(b0 >> 2) as usize] as char);
            out.push(ALF[((b0 & 0x03) << 4) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [b0, b1] => {
            out.push(ALF[(b0 >> 2) as usize] as char);
            out.push(ALF[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            out.push(ALF[((b1 & 0x0f) << 2) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Verifica se um identificador opaco tem ao menos 128 bits em base64url/alfanumérico (`22..=128` chars).
pub(crate) fn eh_id_opaco_128bits(id: &str) -> bool {
    let bytes = id.as_bytes();
    (22..=128).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Verifica se uma string contém qualquer controle C0 (`<= 0x1F`), DEL (`0x7F`) ou C1 (`0x80..=0x9F`).
pub(crate) fn tem_controle_c0_c1(texto: &str) -> bool {
    texto.chars().any(|c| {
        let u = c as u32;
        u <= 0x1f || (0x7f..=0x9f).contains(&u)
    })
}

/// Calcula HMAC-SHA256 (RFC 2104) sobre `mensagem` com `chave`, devolvendo 64 caracteres hex minúsculos.
pub(crate) fn hmac_sha256_hex(chave: &[u8], mensagem: &[u8]) -> String {
    const BLOCO: usize = 64;
    let mut k_pad = [0u8; BLOCO];
    if chave.len() > BLOCO {
        let digest = Sha256::digest(chave);
        k_pad[..digest.len()].copy_from_slice(&digest);
    } else {
        k_pad[..chave.len()].copy_from_slice(chave);
    }

    let mut ipad = [0x36u8; BLOCO];
    let mut opad = [0x5cu8; BLOCO];
    for i in 0..BLOCO {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(mensagem);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let out = outer.finalize();

    k_pad.fill(0);
    ipad.fill(0);
    opad.fill(0);

    codificar_hex(&out)
}
