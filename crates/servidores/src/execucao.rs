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

use std::time::Duration;

use nucleo_fundacao::recusa::Recusa;
use russh::ChannelMsg;

use crate::dominio::politica_comandos::validar_comando_somente_leitura;
use crate::dominio::redator::{
    ResultadoRedacao, TETO_SAIDA_AGENTE_CHARS, TETO_SAIDA_BRUTA_BYTES, aparar_fim_cortado,
    cercar_saida_servidor, redigir_e_truncar,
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

/// `somente_leitura` (`C13-25`): o parser léxico decide antes de abrir qualquer canal; recusa
/// devolve `403 servidor.somente_leitura` sem tocar o SSH.
pub async fn executar_somente_leitura(
    emprestimo: &Emprestimo,
    comando: &str,
    pastas_permitidas: &[String],
    opcoes: &OpcoesExec,
) -> Result<ResultadoExec, ErroSsh> {
    validar_texto_comando(comando)?;
    validar_comando_somente_leitura(comando, pastas_permitidas)?;
    executar(emprestimo, comando, opcoes).await
}
