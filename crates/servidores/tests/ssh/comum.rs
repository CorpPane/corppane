//! Peças comuns: Cofre em memória, DNS fixo, destinos e o cenário mock + conector + pool.

use std::collections::{HashMap, VecDeque};
use std::error::Error;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nucleo_fundacao::recusa::Recusa;
use nucleo_servidores::cripto::{self, HostKeyPinada};
use nucleo_servidores::dominio::modelo::{EstadoServidor, ModoTransporte};
use nucleo_servidores::pool::{LimitesPool, Pool};
use nucleo_servidores::ssrf_ssh::{FuturoResolucao, PoliticaDestino, ResolvedorDns};
use nucleo_servidores::transporte::{
    CofreChaves, Conector, ConfigTransporte, DestinoSsh, ErroSsh, Rota,
};
use zeroize::Zeroizing;

use super::mock::MockSsh;

pub type Res = Result<(), Box<dyn Error>>;
pub type R<T> = Result<T, Box<dyn Error>>;

/// Id da chave de cliente no Cofre falso.
pub const CHAVE: &str = "chv_teste";

/// Cofre HKDF falso: guarda o PEM em memória e conta as aberturas (credencial "saindo").
#[derive(Default)]
pub struct CofreMem {
    chaves: Mutex<HashMap<String, Zeroizing<Vec<u8>>>>,
    pub aberturas: AtomicUsize,
}

impl CofreMem {
    pub fn guardar(&self, id: &str, pem: &[u8]) {
        if let Ok(mut c) = self.chaves.lock() {
            c.insert(id.to_owned(), Zeroizing::new(pem.to_vec()));
        }
    }

    pub fn aberturas(&self) -> usize {
        self.aberturas.load(Ordering::SeqCst)
    }
}

impl CofreChaves for CofreMem {
    fn abrir(&self, id: &str) -> Result<Zeroizing<Vec<u8>>, Recusa> {
        self.aberturas.fetch_add(1, Ordering::SeqCst);
        self.chaves
            .lock()
            .ok()
            .and_then(|c| c.get(id).cloned())
            .ok_or_else(|| Recusa::nao_encontrado("cofre.chave_inexistente"))
    }
}

/// DNS fixo: cada nome devolve a próxima resposta da fila (a última se repete).
#[derive(Default)]
pub struct ResolvedorFixo {
    respostas: Mutex<HashMap<String, VecDeque<Vec<IpAddr>>>>,
    pub consultas: AtomicUsize,
}

impl ResolvedorFixo {
    pub fn responder(&self, nome: &str, respostas: Vec<Vec<IpAddr>>) {
        if let Ok(mut r) = self.respostas.lock() {
            r.insert(nome.to_owned(), respostas.into());
        }
    }
}

impl ResolvedorDns for ResolvedorFixo {
    fn resolver<'a>(&'a self, host: &'a str) -> FuturoResolucao<'a> {
        self.consultas.fetch_add(1, Ordering::SeqCst);
        let resposta = self.respostas.lock().ok().and_then(|mut r| {
            let fila = r.get_mut(host)?;
            if fila.len() > 1 {
                fila.pop_front()
            } else {
                fila.front().cloned()
            }
        });
        Box::pin(async move {
            resposta.ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "nxdomain"))
        })
    }
}

pub fn pin_de(publica: &ssh_key::PublicKey) -> HostKeyPinada {
    let o = cripto::observar_chave(publica);
    HostKeyPinada {
        algoritmo: o.algoritmo,
        sha256: o.impressao_sha256,
    }
}

/// Política do harness: loopback liberado só aqui (`C13` §12).
pub fn politica_harness() -> PoliticaDestino {
    PoliticaDestino {
        permitir_destino_privado: true,
        permitir_loopback: true,
    }
}

pub fn destino(id: &str, host: &str, porta: u16, pin: Option<HostKeyPinada>) -> DestinoSsh {
    DestinoSsh {
        servidor_id: id.to_owned(),
        slug: id.replace('_', "-"),
        transporte: ModoTransporte::Direto,
        host: host.to_owned(),
        porta,
        hostname_access: None,
        cf_access_token_cofre_id: None,
        cf_access_token_rotacionado_em: 0,
        usuario_remoto: "orq".to_owned(),
        chave_cofre_id: CHAVE.to_owned(),
        chave_rotacionado_em: 0,
        politica: politica_harness(),
        estado: EstadoServidor::Online,
        host_key: pin,
        bastion_id: None,
        no_ponte_id: None,
    }
}

/// Destino `proxy_jump` atrás de `bastion`.
pub fn atras_de(mut d: DestinoSsh, bastion: &str) -> DestinoSsh {
    d.transporte = ModoTransporte::ProxyJump;
    d.bastion_id = Some(bastion.to_owned());
    d
}

pub fn config_teste() -> ConfigTransporte {
    ConfigTransporte {
        prazo_direto: Duration::from_secs(5),
        prazo_salto: Duration::from_secs(8),
        ..Default::default()
    }
}

pub fn falha<T>(r: Result<T, ErroSsh>) -> R<ErroSsh> {
    match r {
        Ok(_) => Err("esperava erro e veio sucesso".into()),
        Err(e) => Ok(e),
    }
}

pub fn falha_recusa<T>(r: Result<T, Recusa>) -> R<Recusa> {
    match r {
        Ok(_) => Err("esperava recusa e veio sucesso".into()),
        Err(e) => Ok(e),
    }
}

/// Espera `cond` virar verdade até `prazo` (testando a cada `20 ms`).
pub async fn ate<F: Fn() -> bool>(prazo: Duration, cond: F) -> bool {
    let fim = std::time::Instant::now() + prazo;
    while std::time::Instant::now() < fim {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cond()
}

/// Mock + Cofre com a chave de cliente autorizada + conector.
pub struct Cenario {
    pub home: tempfile::TempDir,
    pub mock: MockSsh,
    pub cofre: Arc<CofreMem>,
    pub resolvedor: Arc<ResolvedorFixo>,
    pub conector: Arc<Conector>,
    pub pin: HostKeyPinada,
}

impl Cenario {
    pub async fn novo() -> R<Self> {
        Self::com_config(config_teste()).await
    }

    pub async fn com_config(config: ConfigTransporte) -> R<Self> {
        let home = tempfile::tempdir()?;
        let mock = MockSsh::subir(std::fs::canonicalize(home.path())?).await?;
        let cofre = Arc::new(CofreMem::default());
        let par = cripto::gerar_par_ed25519("teste")?;
        cofre.guardar(CHAVE, par.privada_openssh.as_bytes());
        mock.autorizar(&ssh_key::PublicKey::from_openssh(&par.publica_openssh)?);
        let resolvedor = Arc::new(ResolvedorFixo::default());
        let conector = Arc::new(Conector::novo(
            config,
            Arc::clone(&resolvedor) as Arc<dyn ResolvedorDns>,
            Arc::clone(&cofre) as Arc<dyn CofreChaves>,
        ));
        let pin = pin_de(&mock.host_key_publica()?);
        Ok(Self {
            home,
            mock,
            cofre,
            resolvedor,
            conector,
            pin,
        })
    }

    pub fn home(&self) -> R<String> {
        Ok(std::fs::canonicalize(self.home.path())?
            .to_string_lossy()
            .into_owned())
    }

    pub fn destino(&self, id: &str) -> DestinoSsh {
        destino(id, "127.0.0.1", self.mock.porta, Some(self.pin.clone()))
    }

    pub fn rota(&self, id: &str) -> Rota {
        Rota::direta(self.destino(id))
    }

    pub fn pool(&self, limites: LimitesPool) -> Arc<Pool> {
        Pool::novo(Arc::clone(&self.conector), limites)
    }
}

/// Outro mock (bastion/meio/fim) com a mesma chave de cliente autorizada do cenário.
pub async fn outro_mock(c: &Cenario) -> R<MockSsh> {
    let m = MockSsh::subir(std::fs::canonicalize(c.home.path())?).await?;
    let autorizadas = c
        .mock
        .estado
        .autorizadas
        .lock()
        .map(|a| a.clone())
        .map_err(|_| "autorizadas envenenada")?;
    m.estado
        .autorizadas
        .lock()
        .map_err(|_| "autorizadas envenenada")?
        .extend(autorizadas);
    Ok(m)
}
