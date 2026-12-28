//! Os 4 transportes fechados (`C13-07`) sobre `russh` com a host key de cada salto conferida
//! antes de `ssh-userauth` (`C13-12`, `C13-13`).
//!
//! - `direto`: resolve uma vez pela guarda (`C13-09`), conecta no `SocketAddr` aprovado e roda
//!   `connect_stream` sobre o `TcpStream`;
//! - `cloudflared_access`: binário pinado conferido (dono, modo e ancestrais), `argv` fixo de 4
//!   argumentos sem shell, ambiente limpo, `stderr` drenado e descartado, processo morto ao cair;
//! - `proxy_jump`: até 2 saltos já cadastrados e pinados; cada salto autentica com a própria
//!   chave e abre `direct-tcpip` para o IP literal validado localmente; a chave do destino nunca
//!   passa pelo bastion (a criptografia é fim a fim dentro do canal);
//! - `no_ponte`: `501 servidor.transporte_indisponivel_no_contrato` até o `EP13-02`.
//!
//! `ForwardAgent`, `-R`, X11 e `ProxyCommand` arbitrário não existem aqui: o cliente nunca pede
//! `auth-agent-req`, `tcpip-forward` nem `x11-req`, e não há caminho para comando local livre.

use std::fmt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nucleo_fundacao::recusa::Recusa;
use russh::client::{self, Handle};
use russh::keys::PublicKeyOrCertificate;
use russh::{Channel, ChannelMsg, Disconnect};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use zeroize::Zeroizing;

use crate::cripto::{self, ChaveObservada, HostKeyPinada};
use crate::dominio::modelo::{EstadoServidor, ModoTransporte};
use crate::dominio::ssrf_e_transporte::{
    SaltoProxyJump, montar_argv_cloudflared, montar_env_cloudflared,
    parsear_cf_access_service_token, validar_binario_cloudflared_caminho_opcoes,
    validar_cadeia_proxy_jump,
};
use crate::ssrf_ssh::{
    PoliticaDestino, ResolvedorDns, resolver_destino_direto, resolver_destino_salto,
};

/// Caminho padrão do `cloudflared` pinado (`C13-07.2`).
pub const CAMINHO_CLOUDFLARED_PADRAO: &str = "/usr/local/bin/cloudflared";
/// Teto do `stderr` do `cloudflared` guardado em memória antes de descartar (`C13-07.2`).
pub const TETO_STDERR_CLOUDFLARED: usize = 16 * 1024;

/// Fonte da chave privada no Cofre HKDF (`C13-14`): devolve o material decifrado só durante o
/// aperto de mão; o buffer zera ao cair.
pub trait CofreChaves: Send + Sync {
    fn abrir(&self, chave_cofre_id: &str) -> Result<Zeroizing<Vec<u8>>, Recusa>;
}

/// `cloudflared` pinado na configuração estática.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudflaredPinado {
    pub caminho: PathBuf,
    /// Em produção `true` (binário e ancestrais de `root`); só o harness de teste desliga.
    pub exigir_dono_root: bool,
}

impl Default for CloudflaredPinado {
    fn default() -> Self {
        Self {
            caminho: PathBuf::from(CAMINHO_CLOUDFLARED_PADRAO),
            exigir_dono_root: true,
        }
    }
}

/// Prazos e keepalive do transporte (`C13-08.3`).
#[derive(Debug, Clone)]
pub struct ConfigTransporte {
    /// Conexão + aperto de mão em `direto`/`no_ponte` (`15 s`).
    pub prazo_direto: Duration,
    /// Conexão + aperto de mão em `cloudflared_access`/`proxy_jump` (`25 s`).
    pub prazo_salto: Duration,
    /// Keepalive SSH (`20 s`) e respostas perdidas toleradas (`3`).
    pub keepalive: Duration,
    pub keepalive_max: usize,
    pub cloudflared: CloudflaredPinado,
    /// `EP13-02` (rev 8 do contrato de fio) ativa na instalação. Nesta fatia sempre `false`.
    pub ponte_tcp_disponivel: bool,
}

impl Default for ConfigTransporte {
    fn default() -> Self {
        Self {
            prazo_direto: Duration::from_secs(15),
            prazo_salto: Duration::from_secs(25),
            keepalive: Duration::from_secs(20),
            keepalive_max: 3,
            cloudflared: CloudflaredPinado::default(),
            ponte_tcp_disponivel: false,
        }
    }
}

/// Um servidor da rota como está gravado em `servidores_ssh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinoSsh {
    pub servidor_id: String,
    pub slug: String,
    pub transporte: ModoTransporte,
    pub host: String,
    pub porta: u16,
    pub hostname_access: Option<String>,
    pub cf_access_token_cofre_id: Option<String>,
    pub cf_access_token_rotacionado_em: i64,
    pub usuario_remoto: String,
    pub chave_cofre_id: String,
    pub chave_rotacionado_em: i64,
    pub politica: PoliticaDestino,
    pub estado: EstadoServidor,
    pub host_key: Option<HostKeyPinada>,
    pub bastion_id: Option<String>,
    pub no_ponte_id: Option<String>,
}

/// Destino e saltos `proxy_jump`: `saltos[0]` é o bastion direto do destino e o último é o
/// salto que conecta por `direto` ou `cloudflared_access`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rota {
    pub destino: DestinoSsh,
    pub saltos: Vec<DestinoSsh>,
}

impl Rota {
    pub fn direta(destino: DestinoSsh) -> Self {
        Self {
            destino,
            saltos: Vec::new(),
        }
    }

    /// `servidor_id` do destino e de todos os saltos (para a derrubada transitiva).
    pub fn servidores(&self) -> Vec<String> {
        let mut ids = vec![self.destino.servidor_id.clone()];
        ids.extend(self.saltos.iter().map(|s| s.servidor_id.clone()));
        ids
    }

    /// Confere transporte, estado e encadeamento de toda a rota antes de abrir rede
    /// (`C13-07.3`, `C13-12.2`) e devolve a assinatura da cadeia para a chave do pool.
    /// `exigir_pin_destino == false` só na sonda de host key (`testar-chave`/`confirmar-chave`).
    pub fn validar(
        &self,
        config: &ConfigTransporte,
        exigir_pin_destino: bool,
    ) -> Result<String, ErroSsh> {
        let todos = std::iter::once(&self.destino).chain(self.saltos.iter());
        for s in todos.clone() {
            if s.transporte == ModoTransporte::NoPonte && !config.ponte_tcp_disponivel {
                return Err(ErroSsh::de(
                    Recusa::nova(501, "servidor.transporte_indisponivel_no_contrato"),
                    &s.servidor_id,
                ));
            }
            if s.transporte != ModoTransporte::CloudflaredAccess
                && s.cf_access_token_cofre_id.is_some()
            {
                return Err(ErroSsh::de(
                    Recusa::entrada_invalida("servidor.cf_access_token_so_cloudflared"),
                    &s.servidor_id,
                ));
            }
        }
        for s in self.saltos.iter() {
            estado_operavel(s, true)?;
        }
        estado_operavel(&self.destino, exigir_pin_destino)?;

        let cadeia = match self.destino.transporte {
            ModoTransporte::ProxyJump => {
                let Some(primeiro) = self.saltos.first() else {
                    return Err(ErroSsh::de(
                        Recusa::conflito("servidor.salto_invalido"),
                        &self.destino.servidor_id,
                    ));
                };
                if self.destino.bastion_id.as_deref() != Some(primeiro.servidor_id.as_str()) {
                    return Err(ErroSsh::de(
                        Recusa::conflito("servidor.salto_invalido"),
                        &self.destino.servidor_id,
                    ));
                }
                for s in &self.saltos {
                    let coerente = match s.bastion_id {
                        Some(_) => s.transporte == ModoTransporte::ProxyJump,
                        None => matches!(
                            s.transporte,
                            ModoTransporte::Direto | ModoTransporte::CloudflaredAccess
                        ),
                    };
                    if !coerente {
                        return Err(ErroSsh::de(
                            Recusa::conflito("servidor.salto_invalido"),
                            &s.servidor_id,
                        ));
                    }
                }
                let saltos: Vec<SaltoProxyJump> = self
                    .saltos
                    .iter()
                    .map(|s| SaltoProxyJump {
                        servidor_id: s.servidor_id.clone(),
                        bastion_id: s.bastion_id.clone(),
                        estado_conexao: s.estado,
                        host_key_sha256: s.host_key.as_ref().map(|h| h.sha256.clone()),
                        chave_cofre_id: s.chave_cofre_id.clone(),
                    })
                    .collect();
                validar_cadeia_proxy_jump(&self.destino.servidor_id, &saltos)
                    .map_err(|r| ErroSsh::de(r, &self.destino.servidor_id))?
            }
            _ => {
                if !self.saltos.is_empty() || self.destino.bastion_id.is_some() {
                    return Err(ErroSsh::de(
                        Recusa::conflito("servidor.salto_invalido"),
                        &self.destino.servidor_id,
                    ));
                }
                String::new()
            }
        };
        let saltos_cf: String = self
            .saltos
            .iter()
            .map(|s| {
                format!(
                    "{}:{}",
                    s.cf_access_token_cofre_id.as_deref().unwrap_or(""),
                    s.cf_access_token_rotacionado_em
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let d = &self.destino;
        Ok(format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}",
            d.transporte.as_str(),
            d.host,
            d.porta,
            d.hostname_access.as_deref().unwrap_or(""),
            d.cf_access_token_cofre_id.as_deref().unwrap_or(""),
            d.cf_access_token_rotacionado_em,
            d.no_ponte_id.as_deref().unwrap_or(""),
            cadeia,
            saltos_cf
        ))
    }
}

fn estado_operavel(s: &DestinoSsh, exigir_pin: bool) -> Result<(), ErroSsh> {
    let codigo = match s.estado {
        EstadoServidor::Pausado => Some("servidor.pausado"),
        EstadoServidor::ChaveAlterada if exigir_pin => Some("servidor.chave_alterada"),
        EstadoServidor::AguardandoHostKey if exigir_pin => Some("servidor.aguardando_host_key"),
        _ if exigir_pin && s.host_key.is_none() => Some("servidor.aguardando_host_key"),
        _ => None,
    };
    match codigo {
        Some(c) => Err(ErroSsh::de(Recusa::conflito(c), &s.servidor_id)),
        None => Ok(()),
    }
}

/// Divergência de host key detectada antes de `ssh-userauth` (`C13-13.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DivergenciaHostKey {
    pub servidor_id: String,
    pub anterior: HostKeyPinada,
    pub observada: ChaveObservada,
}

/// Falha do transporte: a `Recusa` (`status` + código `S-44`) e, quando houver, o servidor da
/// rota em que falhou, um detalhe sanitizado e a divergência de host key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErroSsh {
    pub recusa: Recusa,
    pub servidor_id: Option<String>,
    pub detalhe: Option<String>,
    pub divergencia: Option<Box<DivergenciaHostKey>>,
}

impl ErroSsh {
    pub fn de(recusa: Recusa, servidor_id: &str) -> Self {
        Self {
            recusa,
            servidor_id: Some(servidor_id.to_owned()),
            detalhe: None,
            divergencia: None,
        }
    }

    fn com_detalhe(mut self, detalhe: &str) -> Self {
        self.detalhe = Some(detalhe.to_owned());
        self
    }

    pub fn codigo(&self) -> &str {
        &self.recusa.mensagem
    }

    pub fn status(&self) -> u16 {
        self.recusa.status
    }

    /// Falhas que encerram sem retentativa automática (`C13-08.4`).
    pub fn eh_parada_dura(&self) -> bool {
        matches!(
            self.codigo(),
            "servidor.chave_alterada" | "servidor.auth_rejeitada" | "servidor.algoritmo_inseguro"
        )
    }
}

impl From<Recusa> for ErroSsh {
    fn from(recusa: Recusa) -> Self {
        Self {
            recusa,
            servidor_id: None,
            detalhe: None,
            divergencia: None,
        }
    }
}

impl fmt::Display for ErroSsh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.recusa.mensagem)?;
        if let Some(d) = &self.detalhe {
            write!(f, " ({d})")?;
        }
        Ok(())
    }
}

impl std::error::Error for ErroSsh {}

#[derive(Debug, Clone)]
enum Observacao {
    Chave(ChaveObservada),
    Certificado,
}

/// `check_server_key` do cliente: guarda o que viu e só aceita se o algoritmo estiver na lista
/// fechada e (com pin) se algoritmo e impressão baterem em tempo constante. Recusar aqui aborta
/// antes de qualquer `ssh-userauth`: nenhum nome de usuário nem assinatura sai.
pub struct VerificadorHostKey {
    esperado: Option<HostKeyPinada>,
    observada: Arc<Mutex<Option<Observacao>>>,
}

impl client::Handler for VerificadorHostKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        chave: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let (observacao, aceita) = match chave {
            PublicKeyOrCertificate::Certificate(_) => (Observacao::Certificado, false),
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                let obs = cripto::observar_chave(key);
                let algoritmo_ok = cripto::algoritmo_aceito(&key.algorithm());
                let pin_ok = self
                    .esperado
                    .as_ref()
                    .is_none_or(|pin| cripto::confere_pin(pin, &obs));
                (Observacao::Chave(obs), algoritmo_ok && pin_ok)
            }
        };
        if let Ok(mut g) = self.observada.lock() {
            *g = Some(observacao);
        }
        Ok(aceita)
    }
}

/// Handle SSH já autenticado.
pub type HandleSsh = Handle<VerificadorHostKey>;

/// Conexão SSH autenticada (destino), com os saltos e o `cloudflared` mantidos vivos.
pub struct SessaoSsh {
    handle: HandleSsh,
    /// Host key apresentada pelo destino nesta conexão.
    pub host_key: ChaveObservada,
    saltos: Vec<HandleSsh>,
    processo: tokio::sync::Mutex<Option<Child>>,
    pub conectada_em: Instant,
    pub rtt_aperto_ms: u64,
}

impl fmt::Debug for SessaoSsh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessaoSsh")
            .field("host_key", &self.host_key)
            .field("saltos", &self.saltos.len())
            .finish_non_exhaustive()
    }
}

impl SessaoSsh {
    pub fn handle(&self) -> &HandleSsh {
        &self.handle
    }

    pub fn fechada(&self) -> bool {
        self.handle.is_closed()
    }

    /// Abre um canal de sessão (exec, shell ou subsistema).
    pub async fn canal_sessao(&self) -> Result<Channel<client::Msg>, ErroSsh> {
        self.handle
            .channel_open_session()
            .await
            .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.canal_recusado")))
    }

    /// Abre `direct-tcpip` para um IP literal já validado pelo chamador.
    pub async fn canal_tcpip(
        &self,
        ip_literal: &str,
        porta: u16,
    ) -> Result<Channel<client::Msg>, ErroSsh> {
        self.handle
            .channel_open_direct_tcpip(ip_literal, u32::from(porta), "127.0.0.1", 0)
            .await
            .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.canal_recusado")))
    }

    /// Fecha o destino, os saltos (de dentro para fora) e o `cloudflared`, em até `prazo`.
    pub async fn encerrar(&self, prazo: Duration) {
        let fechar = async {
            let _ = self
                .handle
                .disconnect(Disconnect::ByApplication, "", "pt-BR")
                .await;
            for s in &self.saltos {
                let _ = s.disconnect(Disconnect::ByApplication, "", "pt-BR").await;
            }
        };
        let _ = tokio::time::timeout(prazo, fechar).await;
        let mut processo = self.processo.lock().await;
        if let Some(filho) = processo.as_mut() {
            let _ = filho.start_kill();
            let _ = tokio::time::timeout(Duration::from_millis(500), filho.wait()).await;
        }
        *processo = None;
    }
}

/// Resultado de `testar-chave` / da sonda de `confirmar-chave` (`C13-12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SondaHostKey {
    pub chave: ChaveObservada,
    pub rtt_ms: u64,
}

/// Conector SSH: transporte, guarda SSRF e Cofre injetados.
pub struct Conector {
    pub config: ConfigTransporte,
    resolvedor: Arc<dyn ResolvedorDns>,
    cofre: Arc<dyn CofreChaves>,
}

impl fmt::Debug for Conector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Conector")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Fluxo de bytes sobre o qual o `russh` faz o aperto de mão.
trait Fluxo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static> Fluxo for T {}

impl Conector {
    pub fn novo(
        config: ConfigTransporte,
        resolvedor: Arc<dyn ResolvedorDns>,
        cofre: Arc<dyn CofreChaves>,
    ) -> Self {
        Self {
            config,
            resolvedor,
            cofre,
        }
    }

    fn config_russh(&self) -> Arc<client::Config> {
        Arc::new(client::Config {
            preferred: cripto::preferencias_cliente(),
            keepalive_interval: Some(self.config.keepalive),
            keepalive_max: self.config.keepalive_max,
            nodelay: true,
            ..Default::default()
        })
    }

    fn prazo(&self, transporte: ModoTransporte) -> Duration {
        match transporte {
            ModoTransporte::Direto | ModoTransporte::NoPonte => self.config.prazo_direto,
            ModoTransporte::CloudflaredAccess | ModoTransporte::ProxyJump => {
                self.config.prazo_salto
            }
        }
    }

    /// Só o aperto de mão de transporte, sem credencial (`testar-chave`, `confirmar-chave`):
    /// os saltos precisam estar pinados e autenticam normalmente; o destino não recebe nenhum
    /// `ssh-userauth`.
    pub async fn sondar_host_key(&self, rota: &Rota) -> Result<SondaHostKey, ErroSsh> {
        rota.validar(&self.config, false)?;
        let inicio = Instant::now();
        let (fluxo, saltos, processo) = self.abrir_fluxo(rota).await?;
        let prazo = self.prazo(rota.destino.transporte);
        let resultado = aperto_de_mao(
            self.config_russh(),
            fluxo,
            &rota.destino.servidor_id,
            None,
            prazo,
        )
        .await;
        let rtt_ms = u64::try_from(inicio.elapsed().as_millis()).unwrap_or(u64::MAX);
        let fim = async {
            for s in &saltos {
                let _ = s.disconnect(Disconnect::ByApplication, "", "pt-BR").await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(2), fim).await;
        drop(processo);
        let (handle, chave) = resultado?;
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            handle.disconnect(Disconnect::ByApplication, "", "pt-BR"),
        )
        .await;
        Ok(SondaHostKey { chave, rtt_ms })
    }

    /// Conecta e autentica a rota inteira, conferindo o pin de cada salto e do destino.
    pub async fn conectar(&self, rota: &Rota) -> Result<SessaoSsh, ErroSsh> {
        rota.validar(&self.config, true)?;
        let inicio = Instant::now();
        let (fluxo, saltos, processo) = self.abrir_fluxo(rota).await?;
        let prazo = self.prazo(rota.destino.transporte);
        let (mut handle, host_key) = aperto_de_mao(
            self.config_russh(),
            fluxo,
            &rota.destino.servidor_id,
            rota.destino.host_key.clone(),
            prazo,
        )
        .await?;
        let rtt_aperto_ms = u64::try_from(inicio.elapsed().as_millis()).unwrap_or(u64::MAX);
        tokio::time::timeout(prazo, self.autenticar(&mut handle, &rota.destino))
            .await
            .map_err(|_| {
                ErroSsh::de(
                    Recusa::nova(504, "servidor.timeout_conexao"),
                    &rota.destino.servidor_id,
                )
            })??;
        Ok(SessaoSsh {
            handle,
            host_key,
            saltos,
            processo: tokio::sync::Mutex::new(processo),
            conectada_em: Instant::now(),
            rtt_aperto_ms,
        })
    }

    async fn autenticar(
        &self,
        handle: &mut HandleSsh,
        destino: &DestinoSsh,
    ) -> Result<(), ErroSsh> {
        let chave = {
            let material = self
                .cofre
                .abrir(&destino.chave_cofre_id)
                .map_err(|r| ErroSsh::de(r, &destino.servidor_id))?;
            cripto::ler_chave_privada(&material, None)
                .map_err(|r| ErroSsh::de(r, &destino.servidor_id))?
        };
        let resultado = handle
            .authenticate_publickey(
                destino.usuario_remoto.clone(),
                cripto::para_autenticacao(chave),
            )
            .await;
        match resultado {
            Ok(r) if r.success() => Ok(()),
            Ok(_) => Err(ErroSsh::de(
                Recusa::nova(502, "servidor.auth_rejeitada"),
                &destino.servidor_id,
            )),
            Err(e) => Err(mapear_erro_russh(&e, &destino.servidor_id)),
        }
    }

    /// Abre o fluxo de bytes até o destino: TCP, `cloudflared` ou canal pelos saltos.
    async fn abrir_fluxo(
        &self,
        rota: &Rota,
    ) -> Result<(Box<dyn FluxoDyn>, Vec<HandleSsh>, Option<Child>), ErroSsh> {
        if rota.saltos.is_empty() {
            let (fluxo, processo) = self.fluxo_primeiro_salto(&rota.destino).await?;
            return Ok((fluxo, Vec::new(), processo));
        }
        // Do salto de fora (o último) para dentro: cada um autentica com a própria chave.
        let mut handles: Vec<HandleSsh> = Vec::with_capacity(rota.saltos.len());
        let mut processo = None;
        for salto in rota.saltos.iter().rev() {
            let fluxo: Box<dyn FluxoDyn> = match handles.last() {
                Some(h) => self.fluxo_por_salto(h, salto).await?,
                None => {
                    let (f, p) = self.fluxo_primeiro_salto(salto).await?;
                    processo = p;
                    f
                }
            };
            let (mut h, _) = aperto_de_mao(
                self.config_russh(),
                fluxo,
                &salto.servidor_id,
                salto.host_key.clone(),
                self.config.prazo_salto,
            )
            .await?;
            tokio::time::timeout(self.config.prazo_salto, self.autenticar(&mut h, salto))
                .await
                .map_err(|_| {
                    ErroSsh::de(
                        Recusa::nova(504, "servidor.timeout_conexao"),
                        &salto.servidor_id,
                    )
                })??;
            handles.push(h);
        }
        let Some(ultimo) = handles.last() else {
            return Err(ErroSsh::de(
                Recusa::conflito("servidor.salto_invalido"),
                &rota.destino.servidor_id,
            ));
        };
        let fluxo = self.fluxo_por_salto(ultimo, &rota.destino).await?;
        Ok((fluxo, handles, processo))
    }

    async fn fluxo_primeiro_salto(
        &self,
        s: &DestinoSsh,
    ) -> Result<(Box<dyn FluxoDyn>, Option<Child>), ErroSsh> {
        match s.transporte {
            ModoTransporte::Direto => {
                let alvo =
                    resolver_destino_direto(self.resolvedor.as_ref(), &s.host, s.porta, s.politica)
                        .await
                        .map_err(|r| ErroSsh::de(r, &s.servidor_id))?;
                let tcp = tokio::time::timeout(self.config.prazo_direto, TcpStream::connect(alvo))
                    .await
                    .map_err(|_| {
                        ErroSsh::de(
                            Recusa::nova(504, "servidor.timeout_conexao"),
                            &s.servidor_id,
                        )
                    })?
                    .map_err(|_| {
                        ErroSsh::de(Recusa::nova(502, "servidor.conexao_falhou"), &s.servidor_id)
                    })?;
                let _ = tcp.set_nodelay(true);
                Ok((Box::new(tcp), None))
            }
            ModoTransporte::CloudflaredAccess => {
                let (fluxo, filho) = self.abrir_cloudflared(s)?;
                Ok((fluxo, Some(filho)))
            }
            ModoTransporte::NoPonte => Err(ErroSsh::de(
                Recusa::nova(501, "servidor.transporte_indisponivel_no_contrato"),
                &s.servidor_id,
            )),
            ModoTransporte::ProxyJump => Err(ErroSsh::de(
                Recusa::conflito("servidor.salto_invalido"),
                &s.servidor_id,
            )),
        }
    }

    async fn fluxo_por_salto(
        &self,
        bastion: &HandleSsh,
        alvo: &DestinoSsh,
    ) -> Result<Box<dyn FluxoDyn>, ErroSsh> {
        crate::dominio::modelo::validar_porta(alvo.porta)
            .map_err(|r| ErroSsh::de(r, &alvo.servidor_id))?;
        let host = resolver_destino_salto(self.resolvedor.as_ref(), &alvo.host, alvo.politica)
            .await
            .map_err(|r| ErroSsh::de(r, &alvo.servidor_id))?;
        let canal = bastion
            .channel_open_direct_tcpip(host, u32::from(alvo.porta), "127.0.0.1", 0)
            .await
            .map_err(|_| {
                ErroSsh::de(
                    Recusa::nova(502, "servidor.salto_recusou_canal"),
                    &alvo.servidor_id,
                )
            })?;
        Ok(Box::new(canal.into_stream()))
    }

    fn abrir_cloudflared(&self, s: &DestinoSsh) -> Result<(Box<dyn FluxoDyn>, Child), ErroSsh> {
        let pin = &self.config.cloudflared;
        validar_binario_cloudflared_caminho_opcoes(&pin.caminho, pin.exigir_dono_root)
            .map_err(|r| ErroSsh::de(r, &s.servidor_id))?;
        let hostname = s.hostname_access.as_deref().unwrap_or(&s.host);
        let argv = montar_argv_cloudflared(hostname).map_err(|r| ErroSsh::de(r, &s.servidor_id))?;
        let token = if let Some(ref cf_id) = s.cf_access_token_cofre_id {
            let material = self
                .cofre
                .abrir(cf_id)
                .map_err(|r| ErroSsh::de(r, &s.servidor_id))?;
            let parsed = parsear_cf_access_service_token(&material)
                .map_err(|r| ErroSsh::de(r, &s.servidor_id))?;
            drop(material);
            Some(parsed)
        } else {
            None
        };
        let mut cmd = Command::new(&pin.caminho);
        cmd.args(&argv)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .process_group(0);
        for (chave, valor) in montar_env_cloudflared(token.as_ref()) {
            cmd.env(chave, valor.as_str());
        }
        drop(token);
        let mut filho = cmd.spawn().map_err(|_| {
            ErroSsh::de(
                Recusa::nova(502, "servidor.cloudflared_falhou"),
                &s.servidor_id,
            )
        })?;
        let (Some(entrada), Some(saida)) = (filho.stdin.take(), filho.stdout.take()) else {
            return Err(ErroSsh::de(
                Recusa::nova(502, "servidor.cloudflared_falhou"),
                &s.servidor_id,
            ));
        };
        if let Some(mut erro) = filho.stderr.take() {
            // Drena o `stderr` em buffer limitado e descarta (nunca vai para log nem resposta).
            tokio::spawn(async move {
                let mut guardado = Vec::with_capacity(1024);
                let mut buf = [0u8; 4096];
                loop {
                    match erro.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let cabe = TETO_STDERR_CLOUDFLARED.saturating_sub(guardado.len());
                            guardado.extend_from_slice(&buf[..n.min(cabe)]);
                        }
                    }
                }
                drop(guardado);
            });
        }
        Ok((Box::new(tokio::io::join(saida, entrada)), filho))
    }
}

/// Objeto de fluxo apagado (`TcpStream`, canal SSH ou `stdio` do `cloudflared`).
pub trait FluxoDyn: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: Fluxo> FluxoDyn for T {}

async fn aperto_de_mao(
    config: Arc<client::Config>,
    fluxo: Box<dyn FluxoDyn>,
    servidor_id: &str,
    esperado: Option<HostKeyPinada>,
    prazo: Duration,
) -> Result<(HandleSsh, ChaveObservada), ErroSsh> {
    let observada = Arc::new(Mutex::new(None));
    let verificador = VerificadorHostKey {
        esperado: esperado.clone(),
        observada: Arc::clone(&observada),
    };
    let resultado =
        tokio::time::timeout(prazo, client::connect_stream(config, fluxo, verificador)).await;
    let vista = observada.lock().ok().and_then(|g| g.clone());
    match resultado {
        Err(_) => Err(ErroSsh::de(
            Recusa::nova(504, "servidor.timeout_conexao"),
            servidor_id,
        )),
        Ok(Err(e)) => Err(classificar_falha(&e, servidor_id, esperado, vista)),
        Ok(Ok(handle)) => match vista {
            Some(Observacao::Chave(c)) => Ok((handle, c)),
            _ => Err(ErroSsh::de(
                Recusa::nova(502, "servidor.handshake_falhou"),
                servidor_id,
            )),
        },
    }
}

fn classificar_falha(
    e: &russh::Error,
    servidor_id: &str,
    esperado: Option<HostKeyPinada>,
    vista: Option<Observacao>,
) -> ErroSsh {
    match vista {
        Some(Observacao::Certificado) => {
            return ErroSsh::de(
                Recusa::nova(422, "servidor.algoritmo_inseguro"),
                servidor_id,
            )
            .com_detalhe("certificado");
        }
        Some(Observacao::Chave(c)) if matches!(e, russh::Error::UnknownKey) => {
            if let Some(pin) = esperado
                && !cripto::confere_pin(&pin, &c)
            {
                let mut erro =
                    ErroSsh::de(Recusa::conflito("servidor.chave_alterada"), servidor_id);
                erro.divergencia = Some(Box::new(DivergenciaHostKey {
                    servidor_id: servidor_id.to_owned(),
                    anterior: pin,
                    observada: c,
                }));
                return erro;
            }
            return ErroSsh::de(
                Recusa::nova(422, "servidor.algoritmo_inseguro"),
                servidor_id,
            )
            .com_detalhe("host_key");
        }
        _ => {}
    }
    mapear_erro_russh(e, servidor_id)
}

fn mapear_erro_russh(e: &russh::Error, servidor_id: &str) -> ErroSsh {
    use russh::Error as E;
    let (status, codigo, detalhe) = match e {
        E::NoCommonAlgo { kind, .. } => (
            422,
            "servidor.algoritmo_inseguro",
            format!("{kind:?}").to_lowercase(),
        ),
        E::StrictKeyExchangeViolation { .. } => {
            (422, "servidor.algoritmo_inseguro", "kex_strict".to_owned())
        }
        E::UnknownAlgo => (
            422,
            "servidor.algoritmo_inseguro",
            "desconhecido".to_owned(),
        ),
        E::Elapsed(_) | E::ConnectionTimeout => (504, "servidor.timeout_conexao", String::new()),
        E::KeepaliveTimeout | E::InactivityTimeout => {
            (502, "servidor.conexao_morta", String::new())
        }
        E::IO(_) | E::Disconnect | E::HUP => (502, "servidor.conexao_falhou", String::new()),
        E::UnknownKey => (422, "servidor.algoritmo_inseguro", "host_key".to_owned()),
        _ => (502, "servidor.handshake_falhou", String::new()),
    };
    let erro = ErroSsh::de(Recusa::nova(status, codigo), servidor_id);
    if detalhe.is_empty() {
        erro
    } else {
        erro.com_detalhe(&detalhe)
    }
}

/// Executa um comando fixo (sem texto de terceiro) num canal e devolve código e `stdout` até
/// `teto` bytes. Uso interno de [`crate::sonda`] e [`crate::tarefas`].
pub(crate) async fn exec_fixo(
    sessao: &SessaoSsh,
    comando: &str,
    teto: usize,
    prazo: Duration,
) -> Result<(Option<u32>, Vec<u8>), ErroSsh> {
    let mut canal = sessao.canal_sessao().await?;
    canal
        .exec(true, comando)
        .await
        .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.canal_recusado")))?;
    let coleta = async {
        let mut saida = Vec::new();
        let mut codigo = None;
        while let Some(msg) = canal.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    let cabe = teto.saturating_sub(saida.len());
                    saida.extend_from_slice(&data[..data.len().min(cabe)]);
                }
                ChannelMsg::ExitStatus { exit_status } => codigo = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        (codigo, saida)
    };
    tokio::time::timeout(prazo, coleta)
        .await
        .map_err(|_| ErroSsh::from(Recusa::nova(504, "servidor.timeout_comando")))
}
