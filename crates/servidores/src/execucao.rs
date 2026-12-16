//! `exec` remoto com captura limitada e redação **antes** do corte (`C13-23.1`).
//!
//! Captura até o dobro do teto bruto (`2 × 256 KiB`) por fluxo e continua drenando o resto sem
//! guardar (o processo remoto nunca trava por contrapressão). Quando passa da captura, a borda
//! da parte guardada é aparada ([`aparar_fim_cortado`]: última quebra de linha, senão último
//! separador seguro, senão a margem, e mais qualquer prefixo de segredo do Cofre), para nenhum
//! segredo partido sobrar na cauda (saída sem `\n`: JSON minificado, `env -0`, base64 numa linha);
//! depois o redator roda sobre tudo o que foi guardado e só então corta para o teto
//! (`256 KiB` / `24.000` caracteres). A política (`somente_leitura`, portões, `S-24`) é do
//! chamador: [`executar_somente_leitura`] aplica o parser léxico antes de tocar o canal.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use nucleo_fundacao::recusa::Recusa;
use russh::ChannelMsg;
use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as ErroSftp;
use russh_sftp::protocol::StatusCode;

use crate::dominio::politica_comandos::planejar_comando_somente_leitura;
use crate::dominio::redator::{
    ResultadoRedacao, TETO_SAIDA_AGENTE_CHARS, TETO_SAIDA_BRUTA_BYTES, aparar_fim_cortado,
    cercar_saida_servidor, redigir_e_truncar,
};
use crate::dominio::sftp_e_tuneis::{
    normalizar_caminho_posix, validar_caminho_canonico_leitura, validar_caminho_leitura_comando,
};
use crate::pool::Emprestimo;
use crate::transporte::ErroSsh;

/// Teto do texto do comando (o mesmo do cartão `S-24`).
pub const MAX_COMANDO_BYTES: usize = 16 * 1024;

/// Opções de uma execução.
#[derive(Debug, Clone)]
pub struct OpcoesExec {
    pub prazo: Duration,
    pub teto_bytes: usize,
    pub teto_chars: usize,
    /// Segredos do Cofre da sessão (`nome`, `valor`), mascarados em claro, base64 e URL.
    pub segredos: Vec<(String, String)>,
}

impl Default for OpcoesExec {
    fn default() -> Self {
        Self {
            prazo: Duration::from_secs(120),
            teto_bytes: TETO_SAIDA_BRUTA_BYTES,
            teto_chars: TETO_SAIDA_AGENTE_CHARS,
            segredos: Vec::new(),
        }
    }
}

/// Resultado de um `exec`, já redigido e cortado.
#[derive(Debug, Clone)]
pub struct ResultadoExec {
    pub codigo_saida: Option<u32>,
    pub sinal: Option<String>,
    pub stdout: ResultadoRedacao,
    pub stderr: ResultadoRedacao,
    pub duracao_ms: u64,
}

impl ResultadoExec {
    /// Saída entregue a agente: `stdout` e `stderr` cercados (`C13-23.3`).
    pub fn para_agente(&self, slug: &str) -> String {
        let mut texto = cercar_saida_servidor(slug, "executar.stdout", &self.stdout.texto);
        if !self.stderr.texto.is_empty() {
            texto.push('\n');
            texto.push_str(&cercar_saida_servidor(
                slug,
                "executar.stderr",
                &self.stderr.texto,
            ));
        }
        texto
    }
}

struct Captura {
    guardado: Vec<u8>,
    total: usize,
    limite: usize,
}

impl Captura {
    fn nova(limite: usize) -> Self {
        Self {
            guardado: Vec::new(),
            total: 0,
            limite,
        }
    }

    fn somar(&mut self, dados: &[u8]) {
        self.total = self.total.saturating_add(dados.len());
        let cabe = self.limite.saturating_sub(self.guardado.len());
        self.guardado
            .extend_from_slice(&dados[..dados.len().min(cabe)]);
    }

    fn finalizar(
        mut self,
        segredos: &[(&str, &str)],
        teto_bytes: usize,
        teto_chars: usize,
    ) -> ResultadoRedacao {
        let cortado = self.total > self.guardado.len();
        if cortado {
            // Passou da captura: a borda pode ter segredo partido, que o redator não reconhece.
            aparar_fim_cortado(&mut self.guardado, segredos);
        }
        let texto = String::from_utf8_lossy(&self.guardado);
        let mut r = redigir_e_truncar(&texto, segredos, teto_bytes, teto_chars);
        if cortado {
            r.truncado = true;
        }
        r.bytes_totais = self.total;
        r
    }
}

/// Nome do sinal de saída: `Sig::Custom` traz texto do servidor remoto, que só passa se for
/// `[A-Z0-9]{1,16}` (senão `OUTRO`), para nada fora da cerca chegar ao agente.
pub fn nome_sinal(sinal: &russh::Sig) -> String {
    let texto = match sinal {
        russh::Sig::Custom(nome) => nome.clone(),
        outro => format!("{outro:?}"),
    };
    if (1..=16).contains(&texto.len())
        && texto
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        texto
    } else {
        "OUTRO".to_owned()
    }
}

/// Valida o texto do comando: não vazio, sem NUL e dentro do teto.
pub fn validar_texto_comando(comando: &str) -> Result<(), Recusa> {
    if comando.trim().is_empty() || comando.len() > MAX_COMANDO_BYTES || comando.contains('\0') {
        return Err(Recusa::entrada_invalida(
            "comando vazio, com NUL ou acima do teto",
        ));
    }
    Ok(())
}

/// Executa um comando num canal do empréstimo.
pub async fn executar(
    emprestimo: &Emprestimo,
    comando: &str,
    opcoes: &OpcoesExec,
) -> Result<ResultadoExec, ErroSsh> {
    validar_texto_comando(comando)?;
    let inicio = std::time::Instant::now();
    let mut canal = emprestimo.sessao().canal_sessao().await?;
    canal
        .exec(true, comando)
        .await
        .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.canal_recusado")))?;
    let limite = opcoes.teto_bytes.saturating_mul(2);
    let mut out = Captura::nova(limite);
    let mut err = Captura::nova(limite);
    let mut codigo = None;
    let mut sinal = None;
    let coleta = async {
        while let Some(msg) = canal.wait().await {
            match msg {
                ChannelMsg::Data { data } => out.somar(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => err.somar(&data),
                ChannelMsg::ExitStatus { exit_status } => codigo = Some(exit_status),
                ChannelMsg::ExitSignal { signal_name, .. } => {
                    sinal = Some(nome_sinal(&signal_name))
                }
                ChannelMsg::Close => break,
                _ => {}
            }
        }
    };
    let encerrada = emprestimo.encerrada();
    // `biased`: se a derrubada e o fim do canal chegam juntos, vale a derrubada (`409`).
    tokio::select! {
        biased;
        () = encerrada => {
            let _ = tokio::time::timeout(Duration::from_secs(1), canal.close()).await;
            return Err(ErroSsh::from(Recusa::conflito("servidor.conexao_derrubada")));
        }
        r = tokio::time::timeout(opcoes.prazo, coleta) => {
            if r.is_err() {
                let _ = canal.close().await;
                return Err(ErroSsh::from(Recusa::nova(504, "servidor.timeout_comando")));
            }
        }
    }
    let segredos_donos = opcoes.segredos.clone();
    let (teto_bytes, teto_chars) = (opcoes.teto_bytes, opcoes.teto_chars);
    let (stdout, stderr) = redigir_fora_do_runtime(move || {
        let segredos: Vec<(&str, &str)> = segredos_donos
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        (
            out.finalizar(&segredos, teto_bytes, teto_chars),
            err.finalizar(&segredos, teto_bytes, teto_chars),
        )
    })
    .await?;
    Ok(ResultadoExec {
        codigo_saida: codigo,
        sinal,
        stdout,
        stderr,
        duracao_ms: u64::try_from(inicio.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

/// Roda o aparo e o redator (`C13-23`) numa thread de bloqueio (`spawn_blocking`), fora do
/// worker do tokio. Decisão do `S2-WIRE` sobre o limite da rodada R6 da `S2-CRATE`: todas as
/// passadas são lineares, mas o pior caso (o `ler` SFTP de `2 MiB` com segredos do Cofre) custa
/// milissegundos de CPU que não podem segurar os outros fluxos do mesmo worker.
pub(crate) async fn redigir_fora_do_runtime<T, F>(f: F) -> Result<T, ErroSsh>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| ErroSsh::from(Recusa::erro_interno("servidor.redacao_falhou")))
}

/// Erro de resolução de caminho remoto para `somente_leitura`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErroResolucaoCaminho {
    NaoEncontrado,
    Falha,
}

pub type FuturoCaminho<'a> =
    Pin<Box<dyn Future<Output = Result<String, ErroResolucaoCaminho>> + Send + 'a>>;
pub type FuturoEhSymlink<'a> =
    Pin<Box<dyn Future<Output = Result<bool, ErroResolucaoCaminho>> + Send + 'a>>;

/// Resolvedor remoto de caminhos (SFTP em produção; injetável em testes unitários).
pub trait ResolvedorCaminhoRemoto: Send + Sync {
    fn canonicalize<'a>(&'a self, caminho: &'a str) -> FuturoCaminho<'a>;
    fn eh_symlink<'a>(&'a self, caminho: &'a str) -> FuturoEhSymlink<'a>;
}

struct ResolvedorSftp<'a>(&'a SftpSession);

impl ResolvedorCaminhoRemoto for ResolvedorSftp<'_> {
    fn canonicalize<'a>(&'a self, caminho: &'a str) -> FuturoCaminho<'a> {
        Box::pin(async move {
            match self.0.canonicalize(caminho).await {
                Ok(s) => Ok(s),
                Err(ErroSftp::Status(s)) if s.status_code == StatusCode::NoSuchFile => {
                    Err(ErroResolucaoCaminho::NaoEncontrado)
                }
                Err(_) => Err(ErroResolucaoCaminho::Falha),
            }
        })
    }

    fn eh_symlink<'a>(&'a self, caminho: &'a str) -> FuturoEhSymlink<'a> {
        Box::pin(async move {
            match self.0.symlink_metadata(caminho).await {
                Ok(attrs) => Ok(attrs.is_symlink()),
                Err(ErroSftp::Status(s)) if s.status_code == StatusCode::NoSuchFile => {
                    Err(ErroResolucaoCaminho::NaoEncontrado)
                }
                Err(_) => Err(ErroResolucaoCaminho::Falha),
            }
        })
    }
}

fn proibido_ro() -> Recusa {
    Recusa::proibido("servidor.somente_leitura")
}

fn separar_pai_e_folha(caminho: &str) -> Option<(String, String)> {
    let norm = normalizar_caminho_posix(caminho);
    if norm == "/" {
        return None;
    }
    let pos = norm.rfind('/')?;
    let folha = &norm[pos + 1..];
    if folha.is_empty() {
        return None;
    }
    let pai = if pos == 0 { "/" } else { &norm[..pos] };
    Some((pai.to_owned(), folha.to_owned()))
}

async fn resolver_caminho_com_pai(
    resolvedor: &dyn ResolvedorCaminhoRemoto,
    caminho: &str,
    base_relativa: Option<&str>,
) -> Result<String, Recusa> {
    if caminho.is_empty() || caminho.contains('\0') {
        return Err(proibido_ro());
    }
    let abs = if caminho.starts_with('/') {
        normalizar_caminho_posix(caminho)
    } else {
        let base = match base_relativa {
            Some(b) => b.to_owned(),
            None => resolvedor
                .canonicalize(".")
                .await
                .map_err(|_| proibido_ro())?,
        };
        if !base.starts_with('/') {
            return Err(proibido_ro());
        }
        normalizar_caminho_posix(&format!("{}/{}", base.trim_end_matches('/'), caminho))
    };

    match resolvedor.canonicalize(&abs).await {
        Ok(canon) => {
            if !canon.starts_with('/') {
                return Err(proibido_ro());
            }
            return Ok(normalizar_caminho_posix(&canon));
        }
        Err(ErroResolucaoCaminho::Falha) => return Err(proibido_ro()),
        Err(ErroResolucaoCaminho::NaoEncontrado) => {}
    }

    // Alvo não existe (ou é symlink quebrado): recusa symlink quebrado e sobe para o pai existente.
    match resolvedor.eh_symlink(&abs).await {
        Err(ErroResolucaoCaminho::NaoEncontrado) => {}
        _ => return Err(proibido_ro()),
    }

    let mut cursor = abs;
    let mut sufixo: Vec<String> = Vec::new();
    for _ in 0..64 {
        let Some((pai, folha)) = separar_pai_e_folha(&cursor) else {
            return Err(proibido_ro());
        };
        sufixo.push(folha);
        cursor = pai;
        match resolvedor.canonicalize(&cursor).await {
            Ok(canon_pai) => {
                if !canon_pai.starts_with('/') {
                    return Err(proibido_ro());
                }
                let mut completo = normalizar_caminho_posix(&canon_pai);
                for comp in sufixo.iter().rev() {
                    if completo == "/" {
                        completo = format!("/{comp}");
                    } else {
                        completo.push('/');
                        completo.push_str(comp);
                    }
                }
                return Ok(normalizar_caminho_posix(&completo));
            }
            Err(ErroResolucaoCaminho::Falha) => return Err(proibido_ro()),
            Err(ErroResolucaoCaminho::NaoEncontrado) => {
                match resolvedor.eh_symlink(&cursor).await {
                    Err(ErroResolucaoCaminho::NaoEncontrado) => continue,
                    _ => return Err(proibido_ro()),
                }
            }
        }
    }
    Err(proibido_ro())
}

async fn validar_caminhos_com_resolvedor(
    resolvedor: &dyn ResolvedorCaminhoRemoto,
    caminhos: &[String],
    cwd: Option<&str>,
    pastas_permitidas: &[String],
) -> Result<(), Recusa> {
    if caminhos.is_empty() && cwd.is_none() {
        return Ok(());
    }
    let mut pastas_canonicas = Vec::with_capacity(pastas_permitidas.len());
    for pref in pastas_permitidas {
        pastas_canonicas.push(resolver_caminho_com_pai(resolvedor, pref, None).await?);
    }
    let base_rel = match cwd {
        Some(dir) => {
            let cwd_canon = resolver_caminho_com_pai(resolvedor, dir, None).await?;
            validar_caminho_canonico_leitura(&cwd_canon, &pastas_canonicas)?;
            Some(cwd_canon)
        }
        None => None,
    };
    for cam in caminhos {
        let canon = resolver_caminho_com_pai(resolvedor, cam, base_rel.as_deref()).await?;
        validar_caminho_canonico_leitura(&canon, &pastas_canonicas)?;
    }
    Ok(())
}

/// Valida e reescreve comando `somente_leitura` com `cwd` opcional usando um resolvedor de
/// caminhos injetável (útil para testes unitários determinísticos de symlinks, `cwd`, falhas e timeouts).
pub async fn preparar_comando_somente_leitura_em_cwd_com_resolvedor(
    comando: &str,
    cwd: Option<&str>,
    pastas_permitidas: &[String],
    resolvedor: &dyn ResolvedorCaminhoRemoto,
    prazo_resolucao: Duration,
) -> Result<String, Recusa> {
    validar_texto_comando(comando)?;
    let plano = planejar_comando_somente_leitura(comando, pastas_permitidas)?;
    if let Some(d) = cwd {
        validar_caminho_leitura_comando(d, pastas_permitidas)?;
    }
    if !plano.caminhos.is_empty() || cwd.is_some() {
        match tokio::time::timeout(
            prazo_resolucao,
            validar_caminhos_com_resolvedor(resolvedor, &plano.caminhos, cwd, pastas_permitidas),
        )
        .await
        {
            Ok(Ok(())) => {}
            _ => return Err(proibido_ro()),
        }
    }
    Ok(plano.comando_canonico)
}

/// Valida e reescreve comando `somente_leitura` usando um resolvedor de caminhos injetável
/// (útil para testes unitários determinísticos de symlinks, falhas e timeouts).
pub async fn preparar_comando_somente_leitura_com_resolvedor(
    comando: &str,
    pastas_permitidas: &[String],
    resolvedor: &dyn ResolvedorCaminhoRemoto,
    prazo_resolucao: Duration,
) -> Result<String, Recusa> {
    preparar_comando_somente_leitura_em_cwd_com_resolvedor(
        comando,
        None,
        pastas_permitidas,
        resolvedor,
        prazo_resolucao,
    )
    .await
}

pub(crate) async fn validar_caminhos_sftp_somente_leitura(
    emprestimo: &Emprestimo,
    caminhos: &[String],
    cwd: Option<&str>,
    pastas_permitidas: &[String],
    prazo_resolucao: Duration,
) -> Result<(), ErroSsh> {
    if caminhos.is_empty() && cwd.is_none() {
        return Ok(());
    }
    let resultado = tokio::time::timeout(prazo_resolucao, async {
        let _vaga = emprestimo
            .vaga_de_canal()
            .await
            .map_err(|_| proibido_ro())?;
        let canal = emprestimo
            .sessao()
            .canal_sessao()
            .await
            .map_err(|_| proibido_ro())?;
        canal
            .request_subsystem(true, "sftp")
            .await
            .map_err(|_| proibido_ro())?;
        let sessao = SftpSession::new(canal.into_stream())
            .await
            .map_err(|_| proibido_ro())?;
        let secs = prazo_resolucao.as_secs().clamp(1, 30);
        sessao.set_timeout(secs);
        let validacao = validar_caminhos_com_resolvedor(
            &ResolvedorSftp(&sessao),
            caminhos,
            cwd,
            pastas_permitidas,
        )
        .await;
        let _ = sessao.close().await;
        validacao
    })
    .await;

    match resultado {
        Ok(Ok(())) => Ok(()),
        _ => Err(ErroSsh::from(proibido_ro())),
    }
}

/// Valida, canonicaliza caminhos via SFTP e devolve o comando reescrito para `somente_leitura`.
pub(crate) async fn preparar_comando_somente_leitura(
    emprestimo: &Emprestimo,
    comando: &str,
    pastas_permitidas: &[String],
    prazo_resolucao: Duration,
) -> Result<String, ErroSsh> {
    validar_texto_comando(comando)?;
    let plano = planejar_comando_somente_leitura(comando, pastas_permitidas)?;
    validar_caminhos_sftp_somente_leitura(
        emprestimo,
        &plano.caminhos,
        None,
        pastas_permitidas,
        prazo_resolucao,
    )
    .await?;
    Ok(plano.comando_canonico)
}

/// `somente_leitura` (`C13-25`): o parser léxico, a reescrita canônica (Achado #1) e a resolução
/// canônica SFTP contra escape por symlink (Achado #2) decidem antes de abrir canal `exec`;
/// qualquer recusa ou falha SFTP devolve `403 servidor.somente_leitura` sem executar o comando.
pub async fn executar_somente_leitura(
    emprestimo: &Emprestimo,
    comando: &str,
    pastas_permitidas: &[String],
    opcoes: &OpcoesExec,
) -> Result<ResultadoExec, ErroSsh> {
    let prazo_sftp = opcoes.prazo.min(Duration::from_secs(15));
    let comando_canonico =
        preparar_comando_somente_leitura(emprestimo, comando, pastas_permitidas, prazo_sftp)
            .await?;
    executar(emprestimo, &comando_canonico, opcoes).await
}
