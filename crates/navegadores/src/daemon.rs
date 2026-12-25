#![forbid(unsafe_code)]

//! Daemon UDS `0660` e cliente tipado `ClienteDaemonNavegador` (`PS-N1`, `C7-07.3`).
//!
//! Expõe exclusivamente a lista fechada dos 20 comandos de [`ComandoUdsNavegador`] sobre um
//! Unix Domain Socket criado de forma segura com modo `0660` (bind em nome temporário privado +
//! `chmod 0660` + `rename` atômico, sem janela de permissão aberta e sem `unsafe`).
//!
//! Qualquer tentativa de enviar métodos CDP crus (`Network.*`, `Storage.*`, `Target.*`,
//! `Browser.*`, `Runtime.*`, etc.) é recusada imediatamente com `403 navegador.cdp_cru_proibido`
//! antes mesmo de alcançar o motor CDP.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::c7::politica_cdp::{
    AlvoElementoPagina, ComandoUdsNavegador, ConfigPerfilNavegador, ContextoValidacaoR12,
    EventoEntradaCdp, ModoControle, OpcoesLerPagina, ParametrosScreencast, SuperficieSessao,
    TipoPerfil, validar_comando_uds, validar_url_navegador_r12,
};
use crate::c7::{ERRO_ENTRADA_INVALIDA, ErroC7};
use crate::cdp_pipe::{EventoAbaCdp, GerenciadorCdpPipe, InfoAbaCdp, ResumoPerfilCdp};
use crate::cliente_unico::{
    ERRO_CLIENTE_JA_REGISTRADO, ERRO_CLIENTE_NAO_REGISTRADO, EstadoClienteUnico,
    EventoClienteUnico, HandshakeAceito, MAX_LINHA_HANDSHAKE_BYTES, ModoHandshake,
    PedidoHandshakeUds, RegistroClienteUnico, SegredoClienteUds, TIMEOUT_HANDSHAKE_S, erro_tomado,
};
use crate::cookies_util::CookieSanitizado;

pub const MAX_LINHA_UDS_BYTES: usize = 16 * 1024 * 1024;
pub const TIMEOUT_UDS_PADRAO_S: u64 = 35;
pub const INTERVALO_VARREDURA_OCIOSOS_PADRAO_S: u64 = 30;
pub const ERRO_UDS_TRANSPORTE: &str = "navegador.uds_transporte";

/// Requisição JSON-RPC tipada enviada sobre o UDS (`snake_case`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RequisicaoUds {
    pub id: u64,
    pub comando: String,
    #[serde(default)]
    pub parametros: Value,
}

/// Resposta JSON tipada retornada pelo daemon UDS (`snake_case`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RespostaUds {
    pub id: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dados: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub erro: Option<ErroC7>,
}

impl RespostaUds {
    pub fn sucesso(id: u64, dados: Value) -> Self {
        Self {
            id,
            ok: true,
            dados: Some(dados),
            erro: None,
        }
    }

    pub fn falha(id: u64, erro: ErroC7) -> Self {
        Self {
            id,
            ok: false,
            dados: None,
            erro: Some(erro),
        }
    }
}

/// Configuração do servidor daemon UDS (`PS-N1`).
#[derive(Debug, Clone)]
pub struct ConfigDaemonNavegador {
    pub caminho_socket: PathBuf,
    pub intervalo_varredura_ociosos: Duration,
    /// Cliente único ([`crate::cliente_unico`]): toda conexão começa com o aperto de mão e só o
    /// primeiro segredo registrado nesta vida do daemon é aceito. Desligado por padrão.
    pub cliente_unico: bool,
}

impl ConfigDaemonNavegador {
    pub fn novo(caminho_socket: PathBuf) -> Self {
        Self {
            caminho_socket,
            intervalo_varredura_ociosos: Duration::from_secs(INTERVALO_VARREDURA_OCIOSOS_PADRAO_S),
            cliente_unico: false,
        }
    }

    pub fn com_cliente_unico(mut self, ligado: bool) -> Self {
        self.cliente_unico = ligado;
        self
    }
}

/// Servidor ativo do daemon UDS `nucleo-navegador` (`0660`).
pub struct ServidorDaemonNavegador {
    caminho_socket: PathBuf,
    gerenciador: Arc<GerenciadorCdpPipe>,
    desligar_tx: watch::Sender<bool>,
    tarefa_accept: JoinHandle<()>,
    tarefa_ociosos: JoinHandle<()>,
    registro: Option<Arc<RegistroClienteUnico>>,
}

impl ServidorDaemonNavegador {
    /// Inicia o servidor UDS com criação segura `0660` e varredura periódica de perfis ociosos.
    pub async fn iniciar(
        config: ConfigDaemonNavegador,
        gerenciador: Arc<GerenciadorCdpPipe>,
    ) -> Result<Self, ErroC7> {
        let registro = if config.cliente_unico {
            Some(Arc::new(RegistroClienteUnico::novo()?))
        } else {
            None
        };
        let listener = vincular_uds_seguro_0660(&config.caminho_socket)?;
        let registro_accept = registro.clone();
        let (desligar_tx, mut desligar_rx_accept) = watch::channel(false);
        let mut desligar_rx_ociosos = desligar_tx.subscribe();

        let ger_accept = Arc::clone(&gerenciador);
        let tarefa_accept = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = desligar_rx_accept.changed() => {
                        if *desligar_rx_accept.borrow() {
                            break;
                        }
                    }
                    aceito = listener.accept() => {
                        let Ok((stream, _addr)) = aceito else {
                            continue;
                        };
                        let ger_cl = Arc::clone(&ger_accept);
                        let reg_cl = registro_accept.clone();
                        tokio::spawn(async move {
                            tratar_conexao_uds(stream, ger_cl, reg_cl).await;
                        });
                    }
                }
            }
        });

        let ger_ociosos = Arc::clone(&gerenciador);
        let intervalo = config
            .intervalo_varredura_ociosos
            .max(Duration::from_secs(1));
        let tarefa_ociosos = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(intervalo);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = desligar_rx_ociosos.changed() => {
                        if *desligar_rx_ociosos.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let _ = ger_ociosos.varrer_perfis_ociosos().await;
                    }
                }
            }
        });

        Ok(Self {
            caminho_socket: config.caminho_socket,
            gerenciador,
            desligar_tx,
            tarefa_accept,
            tarefa_ociosos,
            registro,
        })
    }

    pub fn caminho_socket(&self) -> &Path {
        &self.caminho_socket
    }

    /// Instância desta vida do daemon quando o cliente único está ligado.
    pub fn instancia_cliente_unico(&self) -> Option<&str> {
        self.registro
            .as_deref()
            .map(RegistroClienteUnico::instancia)
    }

    /// `true` quando o cliente único está ligado e alguém já se registrou.
    pub fn cliente_unico_tem_dono(&self) -> bool {
        self.registro
            .as_deref()
            .is_some_and(RegistroClienteUnico::tem_dono)
    }

    pub fn gerenciador(&self) -> Arc<GerenciadorCdpPipe> {
        Arc::clone(&self.gerenciador)
    }

    /// Encerra o servidor UDS, todos os perfis Chrome abertos e remove o arquivo do socket.
    pub async fn encerrar(self) {
        let _ = self.desligar_tx.send(true);
        let _ = self.tarefa_accept.await;
        let _ = self.tarefa_ociosos.await;
        self.gerenciador.encerrar_todos().await;
        let _ = std::fs::remove_file(&self.caminho_socket);
    }
}

/// Cria e vincula um Unix Domain Socket de forma segura com modo `0660`, sem janela de permissão
/// aberta (bind em arquivo temporário aleatório → `chmod 0660` → `rename` atômico) e recusando
/// symlinks no caminho destino (`PS-N1`).
pub fn vincular_uds_seguro_0660(caminho: &Path) -> Result<UnixListener, ErroC7> {
    let Some(pai) = caminho.parent() else {
        return Err(ErroC7::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Caminho do socket UDS inválido (sem diretório pai).",
        )
        .com_regra("PS-N1"));
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};

        let mut dir_builder = std::fs::DirBuilder::new();
        dir_builder.recursive(true).mode(0o750);
        dir_builder.create(pai).map_err(|e| {
            ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                format!("Falha ao preparar pasta do socket UDS: {e}"),
            )
            .com_regra("PS-N1")
        })?;

        if let Ok(meta) = std::fs::symlink_metadata(caminho) {
            if meta.file_type().is_symlink() {
                return Err(ErroC7::proibido(
                    ERRO_UDS_TRANSPORTE,
                    "Caminho do socket UDS não pode ser link simbólico.",
                )
                .com_regra("PS-N1"));
            }
            if !meta.file_type().is_socket() {
                return Err(ErroC7::conflito(
                    ERRO_UDS_TRANSPORTE,
                    "Já existe um arquivo não-socket no caminho do UDS.",
                )
                .com_regra("PS-N1"));
            }
        }

        let mut sufixo_bytes = [0u8; 8];
        getrandom::fill(&mut sufixo_bytes).map_err(|e| {
            ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                format!("Falha ao gerar entropia para nome temporário do UDS: {e}"),
            )
            .com_regra("PS-N1")
        })?;
        let mut hex = String::with_capacity(16);
        for b in sufixo_bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }

        let tmp_path = pai.join(format!(".nucleo-nav-{hex}.sock.tmp"));
        let listener = UnixListener::bind(&tmp_path).map_err(|e| {
            ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                format!("Falha ao vincular socket UDS temporário: {e}"),
            )
            .com_regra("PS-N1")
        })?;

        if let Err(e) = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o660))
        {
            drop(listener);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                format!("Falha ao aplicar permissão 0660 no socket UDS: {e}"),
            )
            .com_regra("PS-N1"));
        }

        if let Err(e) = std::fs::rename(&tmp_path, caminho) {
            drop(listener);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                format!("Falha ao publicar atomicamente o socket UDS: {e}"),
            )
            .com_regra("PS-N1"));
        }

        Ok(listener)
    }

    #[cfg(not(unix))]
    {
        let _ = pai;
        Err(ErroC7::indisponivel(
            ERRO_UDS_TRANSPORTE,
            "Unix Domain Socket requer plataforma Unix.",
        )
        .com_regra("PS-N1"))
    }
}

async fn ler_linha_limitada<R: AsyncRead + Unpin>(
    leitor: &mut BufReader<R>,
    max_bytes: usize,
) -> Result<Option<String>, ErroC7> {
    let mut buf = Vec::with_capacity(512);
    loop {
        let disponivel = leitor.fill_buf().await.map_err(|e| {
            ErroC7::indisponivel(ERRO_UDS_TRANSPORTE, format!("Erro de leitura UDS: {e}"))
                .com_regra("PS-N1")
        })?;
        if disponivel.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = disponivel.iter().position(|&b| b == b'\n') {
            let adicionar = pos;
            if buf.len().saturating_add(adicionar) > max_bytes {
                return Err(ErroC7::payload_grande(
                    "navegador.payload_excedido",
                    format!("Linha UDS excede o teto de {max_bytes} bytes."),
                )
                .com_regra("PS-N1"));
            }
            buf.extend_from_slice(&disponivel[..adicionar]);
            leitor.consume(pos + 1);
            break;
        }
        let n = disponivel.len();
        if buf.len().saturating_add(n) > max_bytes {
            return Err(ErroC7::payload_grande(
                "navegador.payload_excedido",
                format!("Linha UDS excede o teto de {max_bytes} bytes."),
            )
            .com_regra("PS-N1"));
        }
        buf.extend_from_slice(disponivel);
        leitor.consume(n);
    }

    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let texto = String::from_utf8(buf).map_err(|_| {
        ErroC7::entrada_invalida(ERRO_ENTRADA_INVALIDA, "Linha UDS não é UTF-8 válido.")
            .com_regra("PS-N1")
    })?;
    Ok(Some(texto))
}

async fn escrever_linha_json<W: AsyncWriteExt + Unpin, T: Serialize>(
    escritor: &mut W,
    valor: &T,
) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(valor)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    bytes.push(b'\n');
    escritor.write_all(&bytes).await?;
    escritor.flush().await
}

/// Aperto de mão do cliente único na conexão recém-aceita. `true` = segue para os comandos.
/// Aceita até duas linhas: `autenticar` recusado por falta de dono pode ser seguido de
/// `registrar` na mesma conexão. Qualquer outra recusa fecha a conexão e vai ao stderr com o
/// uid/pid do par (nunca o segredo).
async fn aperto_de_mao_daemon(
    registro: &RegistroClienteUnico,
    leitor: &mut BufReader<OwnedReadHalf>,
    escrita: &mut OwnedWriteHalf,
    par: &str,
) -> bool {
    for _ in 0..2 {
        let lido = tokio::time::timeout(
            Duration::from_secs(TIMEOUT_HANDSHAKE_S),
            ler_linha_limitada(leitor, MAX_LINHA_HANDSHAKE_BYTES),
        )
        .await;
        let linha = match lido {
            Ok(Ok(Some(l))) => zeroize::Zeroizing::new(l),
            Ok(Ok(None)) => return false,
            Ok(Err(_)) | Err(_) => {
                eprintln!("nucleo-navegador: aperto de mão ausente ou grande demais ({par})");
                return false;
            }
        };
        let Ok(pedido) = serde_json::from_str::<PedidoHandshakeUds>(linha.trim()) else {
            eprintln!("nucleo-navegador: conexão sem aperto de mão recusada ({par})");
            let erro = ErroC7::nao_autenticado(
                crate::cliente_unico::ERRO_AUTENTICACAO_UDS,
                "Conexão sem aperto de mão do cliente único.",
            )
            .com_regra("PS-N1");
            let _ = escrever_linha_json(escrita, &RespostaUds::falha(0, erro)).await;
            return false;
        };
        match registro.tratar(&pedido) {
            Ok(aceito) => {
                if aceito.registrou {
                    eprintln!(
                        "nucleo-navegador: cliente único registrado na instância {} ({par})",
                        aceito.instancia
                    );
                }
                let dados = serde_json::to_value(&aceito).unwrap_or_else(|_| json!({}));
                return escrever_linha_json(escrita, &RespostaUds::sucesso(0, dados))
                    .await
                    .is_ok();
            }
            Err(erro) => {
                let pode_registrar = erro.codigo == ERRO_CLIENTE_NAO_REGISTRADO
                    && pedido.handshake == ModoHandshake::Autenticar;
                if !pode_registrar {
                    eprintln!(
                        "nucleo-navegador: aperto de mão recusado ({}) ({par})",
                        erro.codigo
                    );
                }
                let escreveu = escrever_linha_json(escrita, &RespostaUds::falha(0, erro))
                    .await
                    .is_ok();
                if !pode_registrar || !escreveu {
                    return false;
                }
            }
        }
    }
    false
}

fn descrever_par(stream: &UnixStream) -> String {
    match stream.peer_cred() {
        Ok(c) => format!(
            "par uid={} gid={} pid={}",
            c.uid(),
            c.gid(),
            c.pid().map_or_else(|| "?".to_owned(), |p| p.to_string())
        ),
        Err(_) => "par desconhecido".to_owned(),
    }
}

async fn tratar_conexao_uds(
    stream: UnixStream,
    gerenciador: Arc<GerenciadorCdpPipe>,
    registro: Option<Arc<RegistroClienteUnico>>,
) {
    let par = descrever_par(&stream);
    let (leitura, mut escrita) = stream.into_split();
    let mut leitor = BufReader::new(leitura);
    if let Some(reg) = registro.as_deref()
        && !aperto_de_mao_daemon(reg, &mut leitor, &mut escrita, &par).await
    {
        return;
    }

    loop {
        let linha = match ler_linha_limitada(&mut leitor, MAX_LINHA_UDS_BYTES).await {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(erro) => {
                let _ = escrever_linha_json(&mut escrita, &RespostaUds::falha(0, erro)).await;
                break;
            }
        };

        if linha.trim().is_empty() {
            continue;
        }

        let req: RequisicaoUds = match serde_json::from_str(&linha) {
            Ok(r) => r,
            Err(e) => {
                let resp = RespostaUds::falha(
                    0,
                    ErroC7::entrada_invalida(
                        ERRO_ENTRADA_INVALIDA,
                        format!("Requisição UDS malformada: {e}"),
                    )
                    .com_regra("C7-07.3"),
                );
                let _ = escrever_linha_json(&mut escrita, &resp).await;
                continue;
            }
        };

        // 1. Validação fechada dos 20 comandos + rejeição imediata de qualquer método CDP cru (403).
        let comando = match validar_comando_uds(&req.comando) {
            Ok(c) => c,
            Err(erro) => {
                let _ = escrever_linha_json(&mut escrita, &RespostaUds::falha(req.id, erro)).await;
                continue;
            }
        };

        // 2. Caso especial de streaming contínuo de screencast sobre a conexão UDS dedicada.
        if comando == ComandoUdsNavegador::IniciarScreencast {
            let modo_fluxo = req
                .parametros
                .get("modo_fluxo")
                .and_then(Value::as_bool)
                .unwrap_or(true);

            match iniciar_screencast_de_params(&gerenciador, &req.parametros).await {
                Ok(mut assinatura) => {
                    let resp_ok = RespostaUds::sucesso(
                        req.id,
                        json!({
                            "assinante_id": assinatura.assinante_id,
                            "perfil_id": assinatura.perfil_id,
                            "aba_id": assinatura.aba_id,
                            "modo_fluxo": modo_fluxo,
                        }),
                    );
                    if escrever_linha_json(&mut escrita, &resp_ok).await.is_err() {
                        let _ = gerenciador
                            .parar_screencast(
                                &assinatura.perfil_id,
                                &assinatura.aba_id,
                                Some(assinatura.assinante_id),
                            )
                            .await;
                        break;
                    }

                    if modo_fluxo {
                        // Entrega quadros enquanto a conexão estiver aberta; ao cair o cliente
                        // ou encerrar o canal, remove imediatamente o assinante e chama
                        // `Page.stopScreencast` se for o último.
                        loop {
                            tokio::select! {
                                ev_opt = assinatura.receptor.recv() => {
                                    let Some(ev) = ev_opt else {
                                        break;
                                    };
                                    if escrever_linha_json(&mut escrita, &ev).await.is_err() {
                                        break;
                                    }
                                }
                                lido = ler_linha_limitada(&mut leitor, 64 * 1024) => {
                                    match lido {
                                        Ok(None) | Err(_) => break,
                                        Ok(Some(linha_ctrl)) => {
                                            // Permite ao cliente enviar `parar_screencast` na mesma conexão.
                                            let eh_parar = serde_json::from_str::<RequisicaoUds>(linha_ctrl.trim())
                                                .ok()
                                                .is_some_and(|r| r.comando.trim() == "parar_screencast");
                                            if eh_parar {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        let _ = gerenciador
                            .parar_screencast(
                                &assinatura.perfil_id,
                                &assinatura.aba_id,
                                Some(assinatura.assinante_id),
                            )
                            .await;
                        break;
                    }
                }
                Err(erro) => {
                    let _ =
                        escrever_linha_json(&mut escrita, &RespostaUds::falha(req.id, erro)).await;
                }
            }
            continue;
        }

        // 3. Despacho unário dos demais 19 comandos fechados.
        let resposta = despachar_comando_uds(&gerenciador, req.id, comando, req.parametros).await;
        if escrever_linha_json(&mut escrita, &resposta).await.is_err() {
            break;
        }
    }
}

fn campo_str<'a>(params: &'a Value, campo: &str) -> Result<&'a str, ErroC7> {
    params
        .get(campo)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                format!("Campo obrigatório \"{campo}\" ausente ou vazio."),
            )
            .com_regra("C7-07.3")
        })
}

/// Lê `params[campo]` como estrutura tipada (`deny_unknown_fields`); ausente ou `null` vira o padrão.
fn opcional_tipado<T: serde::de::DeserializeOwned + Default>(
    params: &Value,
    campo: &str,
) -> Result<T, ErroC7> {
    match params.get(campo) {
        None | Some(Value::Null) => Ok(T::default()),
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                format!("Campo \"{campo}\" inválido: {e}"),
            )
        }),
    }
}

async fn iniciar_screencast_de_params(
    gerenciador: &GerenciadorCdpPipe,
    params: &Value,
) -> Result<crate::cdp_pipe::AssinaturaAbaCdp, ErroC7> {
    let perfil_id = campo_str(params, "perfil_id")?;
    let aba_id = campo_str(params, "aba_id")?;
    let parametros: ParametrosScreencast = match params.get("parametros") {
        Some(v) if !v.is_null() => serde_json::from_value(v.clone()).map_err(|e| {
            ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                format!("ParametrosScreencast inválidos: {e}"),
            )
            .com_regra("C7-08.1")
        })?,
        _ => ParametrosScreencast::default(),
    };
    let superficie: SuperficieSessao = match params.get("superficie") {
        Some(v) if !v.is_null() => serde_json::from_value(v.clone()).map_err(|e| {
            ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                format!("SuperficieSessao inválida: {e}"),
            )
            .com_regra("C7-08.1")
        })?,
        _ => SuperficieSessao::Web,
    };

    gerenciador
        .iniciar_screencast(perfil_id, aba_id, parametros, superficie)
        .await
}

fn validar_url_r12_no_daemon(
    gerenciador: &GerenciadorCdpPipe,
    url: &str,
    permitir_about_blank: bool,
) -> Result<(), ErroC7> {
    let mut politica = gerenciador.config().politica_ssrf.clone();
    // Fase 2 (D6): zero exceção de loopback também na entrada do daemon.
    politica.excecoes_dev_local.clear();
    let _ = validar_url_navegador_r12(
        url,
        ContextoValidacaoR12 {
            tipo_perfil: TipoPerfil::PersistentePessoa,
            permitir_about_blank,
        },
        &politica,
    )?;
    Ok(())
}

async fn despachar_comando_uds(
    gerenciador: &Arc<GerenciadorCdpPipe>,
    id: u64,
    comando: ComandoUdsNavegador,
    params: Value,
) -> RespostaUds {
    let res: Result<Value, ErroC7> = match comando {
        ComandoUdsNavegador::AbrirPerfil => {
            match (
                campo_str(&params, "perfil_id"),
                params.get("config").cloned(),
            ) {
                (Ok(perfil_id), Some(cfg_val)) => {
                    match serde_json::from_value::<ConfigPerfilNavegador>(cfg_val) {
                        Ok(cfg) => gerenciador
                            .abrir_perfil(perfil_id, &cfg)
                            .await
                            .and_then(serializar_dados),
                        Err(e) => Err(ErroC7::entrada_invalida(
                            ERRO_ENTRADA_INVALIDA,
                            format!("config de perfil inválida: {e}"),
                        )),
                    }
                }
                (Err(e), _) => Err(e),
                (_, None) => Err(ErroC7::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "Campo obrigatório \"config\" ausente em abrir_perfil.",
                )),
            }
        }
        ComandoUdsNavegador::EncerrarPerfil => match campo_str(&params, "perfil_id") {
            Ok(perfil_id) => gerenciador
                .encerrar_perfil(perfil_id)
                .await
                .map(|()| json!({ "encerrado": true })),
            Err(e) => Err(e),
        },
        ComandoUdsNavegador::ListarAbas => match campo_str(&params, "perfil_id") {
            Ok(perfil_id) => gerenciador
                .listar_abas(perfil_id)
                .await
                .and_then(|abas| serializar_dados(json!({ "abas": abas }))),
            Err(e) => Err(e),
        },
        ComandoUdsNavegador::AbrirAba => match campo_str(&params, "perfil_id") {
            Ok(perfil_id) => {
                let url = params.get("url").and_then(Value::as_str);
                if let Some(u) = url
                    && !u.trim().is_empty()
                    && let Err(e) = validar_url_r12_no_daemon(gerenciador, u, true)
                {
                    return RespostaUds::falha(id, e);
                }
                let largura = params
                    .get("largura")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok());
                let altura = params
                    .get("altura")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok());
                let dpr = params.get("dpr").and_then(Value::as_f64);
                gerenciador
                    .abrir_aba(perfil_id, url, largura, altura, dpr)
                    .await
                    .and_then(serializar_dados)
            }
            Err(e) => Err(e),
        },
        ComandoUdsNavegador::FecharAba => {
            match (
                campo_str(&params, "perfil_id"),
                campo_str(&params, "aba_id"),
            ) {
                (Ok(perfil_id), Ok(aba_id)) => gerenciador
                    .fechar_aba(perfil_id, aba_id)
                    .await
                    .map(|()| json!({ "fechada": true })),
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        ComandoUdsNavegador::AtivarAba => {
            match (
                campo_str(&params, "perfil_id"),
                campo_str(&params, "aba_id"),
            ) {
                (Ok(perfil_id), Ok(aba_id)) => gerenciador
                    .ativar_aba(perfil_id, aba_id)
                    .await
                    .map(|()| json!({ "ativa": true })),
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        ComandoUdsNavegador::Navegar => match (
            campo_str(&params, "perfil_id"),
            campo_str(&params, "aba_id"),
            campo_str(&params, "url"),
        ) {
            (Ok(perfil_id), Ok(aba_id), Ok(url)) => {
                if let Err(e) = validar_url_r12_no_daemon(gerenciador, url, true) {
                    return RespostaUds::falha(id, e);
                }
                gerenciador
                    .navegar(perfil_id, aba_id, url)
                    .await
                    .map(|url_final| json!({ "url": url_final }))
            }
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => Err(e),
        },
        ComandoUdsNavegador::Voltar => {
            match (
                campo_str(&params, "perfil_id"),
                campo_str(&params, "aba_id"),
            ) {
                (Ok(perfil_id), Ok(aba_id)) => gerenciador
                    .voltar(perfil_id, aba_id)
                    .await
                    .map(|mudou| json!({ "mudou": mudou })),
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        ComandoUdsNavegador::Avancar => {
            match (
                campo_str(&params, "perfil_id"),
                campo_str(&params, "aba_id"),
            ) {
                (Ok(perfil_id), Ok(aba_id)) => gerenciador
                    .avancar(perfil_id, aba_id)
                    .await
                    .map(|mudou| json!({ "mudou": mudou })),
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        ComandoUdsNavegador::Recarregar => {
            match (
                campo_str(&params, "perfil_id"),
                campo_str(&params, "aba_id"),
            ) {
                (Ok(perfil_id), Ok(aba_id)) => {
                    let ignorar_cache = params
                        .get("ignorar_cache")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    gerenciador
                        .recarregar(perfil_id, aba_id, ignorar_cache)
                        .await
                        .map(|()| json!({ "recarregada": true }))
                }
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        ComandoUdsNavegador::Redimensionar => {
            match (
                campo_str(&params, "perfil_id"),
                campo_str(&params, "aba_id"),
                params
                    .get("largura")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok()),
                params
                    .get("altura")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok()),
            ) {
                (Ok(perfil_id), Ok(aba_id), Some(largura), Some(altura)) => {
                    let dpr = params.get("dpr").and_then(Value::as_f64);
                    gerenciador
                        .redimensionar(perfil_id, aba_id, largura, altura, dpr)
                        .await
                        .map(|(w, h, d)| json!({ "largura": w, "altura": h, "dpr": d }))
                }
                (Err(e), _, _, _) | (_, Err(e), _, _) => Err(e),
                _ => Err(ErroC7::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "Campos numéricos \"largura\" e \"altura\" são obrigatórios em redimensionar.",
                )),
            }
        }
        ComandoUdsNavegador::EnviarEntrada => {
            match (
                campo_str(&params, "perfil_id"),
                campo_str(&params, "aba_id"),
                params.get("eventos").cloned(),
            ) {
                (Ok(perfil_id), Ok(aba_id), Some(evs_val)) => {
                    let modo_opt: Option<ModoControle> = match params.get("modo_controle") {
                        Some(v) if !v.is_null() => match serde_json::from_value(v.clone()) {
                            Ok(m) => Some(m),
                            Err(e) => {
                                return RespostaUds::falha(
                                    id,
                                    ErroC7::entrada_invalida(
                                        ERRO_ENTRADA_INVALIDA,
                                        format!("modo_controle inválido: {e}"),
                                    ),
                                );
                            }
                        },
                        _ => None,
                    };
                    match serde_json::from_value::<Vec<EventoEntradaCdp>>(evs_val) {
                        Ok(eventos) => gerenciador
                            .enviar_entrada(perfil_id, aba_id, &eventos, modo_opt)
                            .await
                            .map(|qtd| json!({ "processados": qtd })),
                        Err(e) => Err(ErroC7::entrada_invalida(
                            ERRO_ENTRADA_INVALIDA,
                            format!("Lista de eventos de entrada inválida: {e}"),
                        )),
                    }
                }
                (Err(e), _, _) | (_, Err(e), _) => Err(e),
                (_, _, None) => Err(ErroC7::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "Campo obrigatório \"eventos\" ausente em enviar_entrada.",
                )),
            }
        }
        ComandoUdsNavegador::IniciarScreencast => Err(ErroC7::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "iniciar_screencast é tratado diretamente na camada de fluxo UDS.",
        )),
        ComandoUdsNavegador::PararScreencast => {
            match (
                campo_str(&params, "perfil_id"),
                campo_str(&params, "aba_id"),
            ) {
                (Ok(perfil_id), Ok(aba_id)) => {
                    let assinante_id = params.get("assinante_id").and_then(Value::as_u64);
                    gerenciador
                        .parar_screencast(perfil_id, aba_id, assinante_id)
                        .await
                        .map(|parou_cdp| json!({ "parou_cdp": parou_cdp }))
                }
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        ComandoUdsNavegador::Capturar => {
            match (
                campo_str(&params, "perfil_id"),
                campo_str(&params, "aba_id"),
            ) {
                (Ok(perfil_id), Ok(aba_id)) => {
                    let formato = params
                        .get("formato")
                        .and_then(Value::as_str)
                        .unwrap_or("png");
                    let pagina_inteira = params
                        .get("pagina_inteira")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    gerenciador
                        .capturar(perfil_id, aba_id, formato, pagina_inteira)
                        .await
                        .map(|(mime, dados_b64)| json!({ "mime": mime, "dados_b64": dados_b64 }))
                }
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        ComandoUdsNavegador::CopiarSelecao => {
            match (
                campo_str(&params, "perfil_id"),
                campo_str(&params, "aba_id"),
            ) {
                (Ok(perfil_id), Ok(aba_id)) => gerenciador
                    .copiar_selecao(perfil_id, aba_id)
                    .await
                    .map(|texto| json!({ "texto": texto })),
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        ComandoUdsNavegador::LerPagina => {
            match (
                campo_str(&params, "perfil_id"),
                campo_str(&params, "aba_id"),
            ) {
                (Ok(perfil_id), Ok(aba_id)) => {
                    match opcional_tipado::<OpcoesLerPagina>(&params, "opcoes") {
                        Ok(opcoes) => gerenciador.ler_pagina(perfil_id, aba_id, &opcoes).await,
                        Err(e) => Err(e),
                    }
                }
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        ComandoUdsNavegador::LocalizarElemento => {
            match (
                campo_str(&params, "perfil_id"),
                campo_str(&params, "aba_id"),
            ) {
                (Ok(perfil_id), Ok(aba_id)) => {
                    match opcional_tipado::<AlvoElementoPagina>(&params, "alvo") {
                        Ok(alvo) => {
                            gerenciador
                                .localizar_elemento(perfil_id, aba_id, &alvo)
                                .await
                        }
                        Err(e) => Err(e),
                    }
                }
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        ComandoUdsNavegador::FornecerUpload => match (
            campo_str(&params, "perfil_id"),
            campo_str(&params, "aba_id"),
            campo_str(&params, "pedido_id"),
            params.get("caminhos").cloned(),
        ) {
            (Ok(perfil_id), Ok(aba_id), Ok(pedido_id), Some(cams_val)) => {
                match serde_json::from_value::<Vec<PathBuf>>(cams_val) {
                    Ok(caminhos) => gerenciador
                        .fornecer_upload(perfil_id, aba_id, pedido_id, &caminhos)
                        .await
                        .map(|qtd| json!({ "arquivos_enviados": qtd })),
                    Err(e) => Err(ErroC7::entrada_invalida(
                        ERRO_ENTRADA_INVALIDA,
                        format!("Campo caminhos inválido em fornecer_upload: {e}"),
                    )),
                }
            }
            (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) => Err(e),
            (_, _, _, None) => Err(ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Campo obrigatório \"caminhos\" ausente em fornecer_upload.",
            )),
        },
        ComandoUdsNavegador::AplicarCookiesInterno => {
            match (
                campo_str(&params, "perfil_id"),
                params.get("cookies").cloned(),
            ) {
                (Ok(perfil_id), Some(cookies_val)) => {
                    match serde_json::from_value::<Vec<CookieSanitizado>>(cookies_val) {
                        Ok(cookies) => gerenciador
                            .aplicar_cookies_interno(perfil_id, &cookies)
                            .await
                            .map(|aplicados| json!({ "aplicados": aplicados })),
                        Err(e) => Err(ErroC7::entrada_invalida(
                            ERRO_ENTRADA_INVALIDA,
                            format!("Lista de cookies inválida: {e}"),
                        )),
                    }
                }
                (Err(e), _) => Err(e),
                (_, None) => Err(ErroC7::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "Campo obrigatório \"cookies\" ausente em aplicar_cookies_interno.",
                )),
            }
        }
    };

    match res {
        Ok(dados) => RespostaUds::sucesso(id, dados),
        Err(erro) => RespostaUds::falha(id, erro),
    }
}

fn serializar_dados<T: Serialize>(valor: T) -> Result<Value, ErroC7> {
    serde_json::to_value(valor).map_err(|e| {
        ErroC7::indisponivel(
            ERRO_UDS_TRANSPORTE,
            format!("Falha ao serializar resposta UDS: {e}"),
        )
    })
}

// ============================================================================================
// Cliente assíncrono `ClienteDaemonNavegador` pronto para o `servico` (Trilha 3C)
// ============================================================================================

/// Assinatura de fluxo UDS de screencast mantida pelo cliente. Ao encerrar ou descartar a
/// conexão, o daemon recebe EOF e chama `Page.stopScreencast` imediatamente ao cair o último.
pub struct AssinaturaUdsNavegador {
    pub assinante_id: u64,
    pub perfil_id: String,
    pub aba_id: String,
    pub receptor: mpsc::Receiver<EventoAbaCdp>,
    tarefa_leitura: JoinHandle<()>,
}

impl AssinaturaUdsNavegador {
    pub fn encerrar(self) {
        self.tarefa_leitura.abort();
    }
}

impl Drop for AssinaturaUdsNavegador {
    fn drop(&mut self) {
        self.tarefa_leitura.abort();
    }
}

/// Cliente tipado assíncrono para o daemon `nucleo-navegador` sobre Unix Domain Socket (`PS-N1`).
#[derive(Debug)]
pub struct ClienteDaemonNavegador {
    caminho_socket: PathBuf,
    timeout_padrao: Duration,
    prox_id: AtomicU64,
    /// Cliente único: segredo de sessão (só em memória) e o que se viu do registro.
    segredo: Option<SegredoClienteUds>,
    estado_unico: std::sync::Mutex<EstadoClienteUnico>,
}

impl ClienteDaemonNavegador {
    pub fn novo(caminho_socket: PathBuf) -> Self {
        Self {
            caminho_socket,
            timeout_padrao: Duration::from_secs(TIMEOUT_UDS_PADRAO_S),
            prox_id: AtomicU64::new(1),
            segredo: None,
            estado_unico: std::sync::Mutex::new(EstadoClienteUnico::default()),
        }
    }

    pub fn com_timeout(mut self, timeout: Duration) -> Self {
        self.timeout_padrao = timeout;
        self
    }

    /// Liga o cliente único: toda conexão faz o aperto de mão com este segredo.
    pub fn com_segredo(mut self, segredo: SegredoClienteUds) -> Self {
        self.segredo = Some(segredo);
        self
    }

    pub fn caminho_socket(&self) -> &Path {
        &self.caminho_socket
    }

    /// `true` quando o cliente único está ligado neste cliente.
    pub fn cliente_unico(&self) -> bool {
        self.segredo.is_some()
    }

    /// `true` depois que outro processo se registrou no daemon antes deste cliente.
    pub fn tomado(&self) -> bool {
        self.estado_unico.lock().map(|e| e.tomado).unwrap_or(true)
    }

    /// Instância do daemon vista no último aperto de mão aceito.
    pub fn instancia_daemon(&self) -> Option<String> {
        self.estado_unico
            .lock()
            .ok()
            .and_then(|e| e.instancia.clone())
    }

    /// Entrega (e esvazia) os eventos de registro acumulados, para o servico auditar.
    pub fn drenar_eventos_registro(&self) -> Vec<EventoClienteUnico> {
        self.estado_unico
            .lock()
            .map(|mut e| std::mem::take(&mut e.eventos))
            .unwrap_or_default()
    }

    /// Conferência periódica do servico: conecta, faz o aperto de mão (registrando de novo se o
    /// daemon reiniciou) e fecha. Sem cliente único, só confere que o socket atende.
    pub async fn conferir_registro(&self) -> Result<(), ErroC7> {
        self.conectar().await.map(|_| ())
    }

    async fn conectar(&self) -> Result<(BufReader<OwnedReadHalf>, OwnedWriteHalf), ErroC7> {
        if self.segredo.is_some() && self.tomado() {
            return Err(erro_tomado());
        }
        let stream = tokio::time::timeout(
            self.timeout_padrao,
            UnixStream::connect(&self.caminho_socket),
        )
        .await
        .map_err(|_| {
            ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                "Tempo esgotado ao conectar no socket UDS do daemon.",
            )
            .com_regra("PS-N1")
        })?
        .map_err(|e| {
            ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                format!("Falha ao conectar no socket UDS do daemon: {e}"),
            )
            .com_regra("PS-N1")
        })?;
        let (leitura, mut escrita) = stream.into_split();
        let mut leitor = BufReader::new(leitura);
        if let Some(segredo) = self.segredo.as_ref() {
            self.aperto_de_mao_cliente(segredo, &mut leitor, &mut escrita)
                .await?;
        }
        Ok((leitor, escrita))
    }

    async fn uma_volta_handshake(
        &self,
        modo: ModoHandshake,
        segredo: &SegredoClienteUds,
        leitor: &mut BufReader<OwnedReadHalf>,
        escrita: &mut OwnedWriteHalf,
    ) -> Result<RespostaUds, ErroC7> {
        let pedido = PedidoHandshakeUds::novo(modo, segredo);
        let mut bytes = zeroize::Zeroizing::new(serde_json::to_vec(&pedido).map_err(|e| {
            ErroC7::indisponivel(ERRO_UDS_TRANSPORTE, format!("Aperto de mão: {e}"))
        })?);
        drop(pedido);
        bytes.push(b'\n');
        escrita.write_all(&bytes).await.map_err(|e| {
            ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                format!("Falha ao enviar o aperto de mão UDS: {e}"),
            )
            .com_regra("PS-N1")
        })?;
        escrita.flush().await.map_err(|e| {
            ErroC7::indisponivel(ERRO_UDS_TRANSPORTE, format!("Aperto de mão UDS: {e}"))
        })?;
        let linha = tokio::time::timeout(
            self.timeout_padrao,
            ler_linha_limitada(leitor, MAX_LINHA_HANDSHAKE_BYTES),
        )
        .await
        .map_err(|_| {
            ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                "Tempo esgotado no aperto de mão do daemon UDS.",
            )
            .com_regra("PS-N1")
        })??
        .ok_or_else(|| {
            ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                "Daemon UDS fechou a conexão no aperto de mão.",
            )
            .com_regra("PS-N1")
        })?;
        serde_json::from_str::<RespostaUds>(&linha).map_err(|e| {
            ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                format!("Resposta inválida ao aperto de mão (daemon sem --cliente-unico?): {e}"),
            )
            .com_regra("PS-N1")
        })
    }

    fn anotar_aceito(&self, resp: RespostaUds) -> Result<(), ErroC7> {
        let aceito: HandshakeAceito = resp
            .dados
            .and_then(|d| serde_json::from_value(d).ok())
            .ok_or_else(|| {
                ErroC7::indisponivel(
                    ERRO_UDS_TRANSPORTE,
                    "Aperto de mão aceito sem instância do daemon.",
                )
                .com_regra("PS-N1")
            })?;
        if let Ok(mut e) = self.estado_unico.lock() {
            e.aceito(&aceito);
        }
        Ok(())
    }

    async fn aperto_de_mao_cliente(
        &self,
        segredo: &SegredoClienteUds,
        leitor: &mut BufReader<OwnedReadHalf>,
        escrita: &mut OwnedWriteHalf,
    ) -> Result<(), ErroC7> {
        let resp = self
            .uma_volta_handshake(ModoHandshake::Autenticar, segredo, leitor, escrita)
            .await?;
        if resp.ok {
            return self.anotar_aceito(resp);
        }
        let erro = resp.erro.unwrap_or_else(|| {
            ErroC7::indisponivel(ERRO_UDS_TRANSPORTE, "Aperto de mão recusado sem detalhe.")
        });
        if erro.codigo == ERRO_CLIENTE_JA_REGISTRADO {
            // Esta instância já tem outro dono (o intruso registrou antes): tomada.
            if let Ok(mut e) = self.estado_unico.lock() {
                e.tomou();
            }
            return Err(erro_tomado());
        }
        if erro.codigo != ERRO_CLIENTE_NAO_REGISTRADO {
            return Err(erro);
        }
        // Daemon sem dono (boot ou reinício): registra nesta mesma conexão.
        let resp = self
            .uma_volta_handshake(ModoHandshake::Registrar, segredo, leitor, escrita)
            .await?;
        if resp.ok {
            return self.anotar_aceito(resp);
        }
        let erro = resp.erro.unwrap_or_else(|| {
            ErroC7::indisponivel(ERRO_UDS_TRANSPORTE, "Registro recusado sem detalhe.")
        });
        if erro.codigo == ERRO_CLIENTE_JA_REGISTRADO {
            if let Ok(mut e) = self.estado_unico.lock() {
                e.tomou();
            }
            return Err(erro_tomado());
        }
        Err(erro)
    }

    /// Envia uma requisição arbitrária pelo UDS (usado internamente e em testes de rejeição de
    /// CDP cru para provar que o daemon recusa `Network.*`/`Runtime.*` na camada de transporte).
    pub async fn enviar_comando_bruto(
        &self,
        comando: &str,
        parametros: Value,
    ) -> Result<RespostaUds, ErroC7> {
        let (mut leitor, mut escrita) = self.conectar().await?;
        let id = self.prox_id.fetch_add(1, Ordering::Relaxed);
        let req = RequisicaoUds {
            id,
            comando: comando.to_owned(),
            parametros,
        };

        escrever_linha_json(&mut escrita, &req).await.map_err(|e| {
            ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                format!("Falha ao enviar requisição UDS: {e}"),
            )
            .com_regra("PS-N1")
        })?;

        let linha = tokio::time::timeout(
            self.timeout_padrao,
            ler_linha_limitada(&mut leitor, MAX_LINHA_UDS_BYTES),
        )
        .await
        .map_err(|_| {
            ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                "Tempo esgotado aguardando resposta do daemon UDS.",
            )
            .com_regra("PS-N1")
        })??
        .ok_or_else(|| {
            ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                "Daemon UDS encerrou a conexão sem responder.",
            )
            .com_regra("PS-N1")
        })?;

        serde_json::from_str::<RespostaUds>(&linha).map_err(|e| {
            ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                format!("Resposta JSON inválida do daemon UDS: {e}"),
            )
            .com_regra("PS-N1")
        })
    }

    async fn chamar_tipado(
        &self,
        comando: ComandoUdsNavegador,
        parametros: Value,
    ) -> Result<Value, ErroC7> {
        let resp = self
            .enviar_comando_bruto(comando.as_str(), parametros)
            .await?;
        if resp.ok {
            Ok(resp.dados.unwrap_or_else(|| json!({})))
        } else {
            Err(resp.erro.unwrap_or_else(|| {
                ErroC7::indisponivel(ERRO_UDS_TRANSPORTE, "Daemon UDS retornou erro sem detalhe.")
            }))
        }
    }

    pub async fn abrir_perfil(
        &self,
        perfil_id: &str,
        config: &ConfigPerfilNavegador,
    ) -> Result<ResumoPerfilCdp, ErroC7> {
        let dados = self
            .chamar_tipado(
                ComandoUdsNavegador::AbrirPerfil,
                json!({ "perfil_id": perfil_id, "config": config }),
            )
            .await?;
        serde_json::from_value(dados).map_err(erro_decodificacao_cliente)
    }

    pub async fn encerrar_perfil(&self, perfil_id: &str) -> Result<(), ErroC7> {
        let _ = self
            .chamar_tipado(
                ComandoUdsNavegador::EncerrarPerfil,
                json!({ "perfil_id": perfil_id }),
            )
            .await?;
        Ok(())
    }

    pub async fn listar_abas(&self, perfil_id: &str) -> Result<Vec<InfoAbaCdp>, ErroC7> {
        let dados = self
            .chamar_tipado(
                ComandoUdsNavegador::ListarAbas,
                json!({ "perfil_id": perfil_id }),
            )
            .await?;
        let abas_val = dados.get("abas").cloned().unwrap_or_else(|| json!([]));
        serde_json::from_value(abas_val).map_err(erro_decodificacao_cliente)
    }

    pub async fn abrir_aba(
        &self,
        perfil_id: &str,
        url: Option<&str>,
        largura: Option<u32>,
        altura: Option<u32>,
        dpr: Option<f64>,
    ) -> Result<InfoAbaCdp, ErroC7> {
        let dados = self
            .chamar_tipado(
                ComandoUdsNavegador::AbrirAba,
                json!({
                    "perfil_id": perfil_id,
                    "url": url,
                    "largura": largura,
                    "altura": altura,
                    "dpr": dpr,
                }),
            )
            .await?;
        serde_json::from_value(dados).map_err(erro_decodificacao_cliente)
    }

    pub async fn fechar_aba(&self, perfil_id: &str, aba_id: &str) -> Result<(), ErroC7> {
        let _ = self
            .chamar_tipado(
                ComandoUdsNavegador::FecharAba,
                json!({ "perfil_id": perfil_id, "aba_id": aba_id }),
            )
            .await?;
        Ok(())
    }

    pub async fn ativar_aba(&self, perfil_id: &str, aba_id: &str) -> Result<(), ErroC7> {
        let _ = self
            .chamar_tipado(
                ComandoUdsNavegador::AtivarAba,
                json!({ "perfil_id": perfil_id, "aba_id": aba_id }),
            )
            .await?;
        Ok(())
    }

    pub async fn navegar(
        &self,
        perfil_id: &str,
        aba_id: &str,
        url: &str,
    ) -> Result<String, ErroC7> {
        let dados = self
            .chamar_tipado(
                ComandoUdsNavegador::Navegar,
                json!({ "perfil_id": perfil_id, "aba_id": aba_id, "url": url }),
            )
            .await?;
        Ok(dados
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned())
    }

    pub async fn voltar(&self, perfil_id: &str, aba_id: &str) -> Result<bool, ErroC7> {
        let dados = self
            .chamar_tipado(
                ComandoUdsNavegador::Voltar,
                json!({ "perfil_id": perfil_id, "aba_id": aba_id }),
            )
            .await?;
        Ok(dados.get("mudou").and_then(Value::as_bool).unwrap_or(false))
    }

    pub async fn avancar(&self, perfil_id: &str, aba_id: &str) -> Result<bool, ErroC7> {
        let dados = self
            .chamar_tipado(
                ComandoUdsNavegador::Avancar,
                json!({ "perfil_id": perfil_id, "aba_id": aba_id }),
            )
            .await?;
        Ok(dados.get("mudou").and_then(Value::as_bool).unwrap_or(false))
    }

    pub async fn recarregar(
        &self,
        perfil_id: &str,
        aba_id: &str,
        ignorar_cache: bool,
    ) -> Result<(), ErroC7> {
        let _ = self
            .chamar_tipado(
                ComandoUdsNavegador::Recarregar,
                json!({
                    "perfil_id": perfil_id,
                    "aba_id": aba_id,
                    "ignorar_cache": ignorar_cache,
                }),
            )
            .await?;
        Ok(())
    }

    pub async fn redimensionar(
        &self,
        perfil_id: &str,
        aba_id: &str,
        largura: u32,
        altura: u32,
        dpr: Option<f64>,
    ) -> Result<(u32, u32, f64), ErroC7> {
        let dados = self
            .chamar_tipado(
                ComandoUdsNavegador::Redimensionar,
                json!({
                    "perfil_id": perfil_id,
                    "aba_id": aba_id,
                    "largura": largura,
                    "altura": altura,
                    "dpr": dpr,
                }),
            )
            .await?;
        let w = dados
            .get("largura")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(largura);
        let h = dados
            .get("altura")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(altura);
        let d = dados.get("dpr").and_then(Value::as_f64).unwrap_or(1.0);
        Ok((w, h, d))
    }

    pub async fn enviar_entrada(
        &self,
        perfil_id: &str,
        aba_id: &str,
        eventos: &[EventoEntradaCdp],
        modo_controle: Option<ModoControle>,
    ) -> Result<usize, ErroC7> {
        let dados = self
            .chamar_tipado(
                ComandoUdsNavegador::EnviarEntrada,
                json!({
                    "perfil_id": perfil_id,
                    "aba_id": aba_id,
                    "eventos": eventos,
                    "modo_controle": modo_controle,
                }),
            )
            .await?;
        let qtd = dados
            .get("processados")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);
        Ok(qtd)
    }

    /// Abre conexão UDS dedicada recebendo o fluxo de eventos/quadros do screencast da aba.
    pub async fn assinar_screencast(
        &self,
        perfil_id: &str,
        aba_id: &str,
        parametros: ParametrosScreencast,
        superficie: SuperficieSessao,
    ) -> Result<AssinaturaUdsNavegador, ErroC7> {
        let (mut leitor, mut escrita) = self.conectar().await?;
        let id = self.prox_id.fetch_add(1, Ordering::Relaxed);
        let req = RequisicaoUds {
            id,
            comando: ComandoUdsNavegador::IniciarScreencast.as_str().to_owned(),
            parametros: json!({
                "perfil_id": perfil_id,
                "aba_id": aba_id,
                "parametros": parametros,
                "superficie": superficie,
                "modo_fluxo": true,
            }),
        };

        escrever_linha_json(&mut escrita, &req).await.map_err(|e| {
            ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                format!("Falha ao enviar iniciar_screencast no UDS: {e}"),
            )
            .com_regra("PS-N1")
        })?;

        let primeira = ler_linha_limitada(&mut leitor, MAX_LINHA_UDS_BYTES)
            .await?
            .ok_or_else(|| {
                ErroC7::indisponivel(
                    ERRO_UDS_TRANSPORTE,
                    "Conexão UDS fechada antes de confirmar iniciar_screencast.",
                )
            })?;
        let resp: RespostaUds = serde_json::from_str(&primeira).map_err(|e| {
            ErroC7::indisponivel(
                ERRO_UDS_TRANSPORTE,
                format!("Resposta inválida de iniciar_screencast: {e}"),
            )
        })?;
        if !resp.ok {
            return Err(resp.erro.unwrap_or_else(|| {
                ErroC7::indisponivel(ERRO_UDS_TRANSPORTE, "Falha ao iniciar screencast.")
            }));
        }

        let assinante_id = resp
            .dados
            .as_ref()
            .and_then(|d| d.get("assinante_id"))
            .and_then(Value::as_u64)
            .unwrap_or(0);

        let (tx, rx) = mpsc::channel(8);
        let tarefa_leitura = tokio::spawn(async move {
            let _manter_escrita = escrita;
            while let Ok(Some(linha)) = ler_linha_limitada(&mut leitor, MAX_LINHA_UDS_BYTES).await {
                if linha.trim().is_empty() {
                    continue;
                }
                if let Ok(ev) = serde_json::from_str::<EventoAbaCdp>(&linha)
                    && tx.send(ev).await.is_err()
                {
                    break;
                }
            }
        });

        Ok(AssinaturaUdsNavegador {
            assinante_id,
            perfil_id: perfil_id.to_owned(),
            aba_id: aba_id.to_owned(),
            receptor: rx,
            tarefa_leitura,
        })
    }

    pub async fn parar_screencast(
        &self,
        perfil_id: &str,
        aba_id: &str,
        assinante_id: Option<u64>,
    ) -> Result<bool, ErroC7> {
        let dados = self
            .chamar_tipado(
                ComandoUdsNavegador::PararScreencast,
                json!({
                    "perfil_id": perfil_id,
                    "aba_id": aba_id,
                    "assinante_id": assinante_id,
                }),
            )
            .await?;
        Ok(dados
            .get("parou_cdp")
            .and_then(Value::as_bool)
            .unwrap_or(false))
    }

    pub async fn capturar(
        &self,
        perfil_id: &str,
        aba_id: &str,
        formato: &str,
        pagina_inteira: bool,
    ) -> Result<(String, String), ErroC7> {
        let dados = self
            .chamar_tipado(
                ComandoUdsNavegador::Capturar,
                json!({
                    "perfil_id": perfil_id,
                    "aba_id": aba_id,
                    "formato": formato,
                    "pagina_inteira": pagina_inteira,
                }),
            )
            .await?;
        let mime = dados
            .get("mime")
            .and_then(Value::as_str)
            .unwrap_or("image/png")
            .to_owned();
        let b64 = dados
            .get("dados_b64")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        Ok((mime, b64))
    }

    pub async fn copiar_selecao(&self, perfil_id: &str, aba_id: &str) -> Result<String, ErroC7> {
        let dados = self
            .chamar_tipado(
                ComandoUdsNavegador::CopiarSelecao,
                json!({ "perfil_id": perfil_id, "aba_id": aba_id }),
            )
            .await?;
        Ok(dados
            .get("texto")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned())
    }

    /// `ler_pagina` (`C7-08.4`): texto visível, links, campos e botões da aba, com `ref` por item.
    pub async fn ler_pagina(
        &self,
        perfil_id: &str,
        aba_id: &str,
        opcoes: &OpcoesLerPagina,
    ) -> Result<Value, ErroC7> {
        self.chamar_tipado(
            ComandoUdsNavegador::LerPagina,
            json!({ "perfil_id": perfil_id, "aba_id": aba_id, "opcoes": opcoes }),
        )
        .await
    }

    /// `localizar_elemento` (`C7-08.4`): centro do elemento na janela, depois de rolar até ele.
    pub async fn localizar_elemento(
        &self,
        perfil_id: &str,
        aba_id: &str,
        alvo: &AlvoElementoPagina,
    ) -> Result<Value, ErroC7> {
        self.chamar_tipado(
            ComandoUdsNavegador::LocalizarElemento,
            json!({ "perfil_id": perfil_id, "aba_id": aba_id, "alvo": alvo }),
        )
        .await
    }

    pub async fn fornecer_upload(
        &self,
        perfil_id: &str,
        aba_id: &str,
        pedido_id: &str,
        caminhos: &[PathBuf],
    ) -> Result<usize, ErroC7> {
        let dados = self
            .chamar_tipado(
                ComandoUdsNavegador::FornecerUpload,
                json!({
                    "perfil_id": perfil_id,
                    "aba_id": aba_id,
                    "pedido_id": pedido_id,
                    "caminhos": caminhos,
                }),
            )
            .await?;
        let qtd = dados
            .get("arquivos_enviados")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);
        Ok(qtd)
    }

    pub async fn aplicar_cookies_interno(
        &self,
        perfil_id: &str,
        cookies: &[CookieSanitizado],
    ) -> Result<usize, ErroC7> {
        let dados = self
            .chamar_tipado(
                ComandoUdsNavegador::AplicarCookiesInterno,
                json!({
                    "perfil_id": perfil_id,
                    "cookies": cookies,
                }),
            )
            .await?;
        let qtd = dados
            .get("aplicados")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);
        Ok(qtd)
    }
}

fn erro_decodificacao_cliente(e: serde_json::Error) -> ErroC7 {
    ErroC7::indisponivel(
        ERRO_UDS_TRANSPORTE,
        format!("Falha ao decodificar resposta tipada do daemon UDS: {e}"),
    )
}
