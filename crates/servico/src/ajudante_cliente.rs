//! Cliente do `ajudante` privilegiado (fatia C0 da onda das ações; `C3-28`, `C3-31`, `C3-33`).
//!
//! - **Transporte:** UDS, um quadro por conexão (pedido terminado em `\n`, uma resposta terminada
//!   em `\n`), formato em `nucleo_equipe::c3::ajudante_fio`. Prazo total por troca (conectar,
//!   escrever e ler), teto de pedido `64 KiB` e de resposta `1 MiB`.
//! - **Par:** depois de conectar, `SO_PEERCRED` do outro lado tem de ser o `uid` configurado do
//!   `ajudante` (`0` em produção). Um processo qualquer que crie um soquete no caminho não passa.
//! - **Erro tipado** ([`ErroClienteAjudante`]): nunca texto do outro lado.
//! - **Ajudante ausente** (sem `soquete` na configuração, ou soquete que não responde) é o estado
//!   "não ligado": a rota de estado diz isso e as rotas de ação seguem no `501` de hoje.
//! - **Trilha** ([`pedir_com_trilha`]): o `servico` valida o pedido pelo mesmo código do
//!   `ajudante` e grava a linha `pendente` em `ajudante_operacoes` **antes** de mandar
//!   (`C3-31.1`, `C11-36.5`), salvo `coleta_rede`; depois grava o desfecho. `id_operacao`
//!   repetido não é reenviado (`C3-31.2`: o resultado anterior não é guardado na C0, então a
//!   repetição volta como erro tipado).
//!
//! Configuração em `[cadernos.c3_admin.ajudante]` (`ConfigAjudanteCliente`).

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use nucleo_equipe::c3::ajudante::{
    AcaoAjudante, ContextoValidacaoAjudante, EscopoRedeLer, ModoIsolamento,
    OrigemAutorizacaoAjudante, RequisicaoAjudante, validar_requisicao_ajudante,
};
use nucleo_equipe::c3::ajudante_fio::{
    DadosOperacao, ErroFioAjudante, FIM_DE_QUADRO, MAX_RESPOSTA_AJUDANTE_BYTES, OperacaoDisponivel,
    RespostaAjudante, ler_resposta_ajudante, quadro_de_consulta_estado, quadro_de_requisicao,
};
use nucleo_equipe::c3::repositorio::{NovaOperacaoAjudante, RepositorioC3};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Prazo padrão de uma troca inteira.
pub const PRAZO_PADRAO_MS: u64 = 3_000;
const PRAZO_MIN_MS: u64 = 100;
const PRAZO_MAX_MS: u64 = 30_000;

/// `[cadernos.c3_admin.ajudante]`. Sem `soquete`, o ajudante está "não ligado".
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigAjudanteCliente {
    /// Caminho absoluto do soquete (o do caderno é `/run/orquestrador-ajudante/ajudante.sock`).
    pub soquete: Option<PathBuf>,
    /// `uid` esperado do outro lado no `SO_PEERCRED`. Padrão `0` (root).
    pub uid_ajudante: u32,
    /// Prazo de cada troca, em ms (`100..=30000`, padrão `3000`).
    pub prazo_ms: Option<u64>,
}

impl ConfigAjudanteCliente {
    /// Conferência na subida.
    pub fn conferir(&self) -> Result<(), String> {
        if let Some(p) = &self.soquete
            && !caminho_absoluto_normalizado(p)
        {
            return Err(
                "ajudante.soquete deve ser absoluto e normalizado (sem '.', '..', '//' nem '/' no fim)"
                    .to_owned(),
            );
        }
        if let Some(ms) = self.prazo_ms
            && !(PRAZO_MIN_MS..=PRAZO_MAX_MS).contains(&ms)
        {
            return Err(format!(
                "ajudante.prazo_ms deve estar entre {PRAZO_MIN_MS} e {PRAZO_MAX_MS}"
            ));
        }
        Ok(())
    }
}

fn caminho_absoluto_normalizado(p: &Path) -> bool {
    let Some(t) = p.to_str() else {
        return false;
    };
    t.starts_with('/')
        && t.len() > 1
        && t.len() <= 100
        && !t.ends_with('/')
        && !t.contains("//")
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

/// Erro do cliente. Pequeno, sem texto do outro lado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErroClienteAjudante {
    /// Sem `soquete` na configuração.
    NaoLigado,
    /// Soquete inexistente ou recusando conexão.
    Ausente,
    SemPermissao,
    /// O processo do outro lado não tem o `uid` esperado.
    ParNaoConfere,
    Prazo,
    PedidoGrandeDemais,
    RespostaGrandeDemais,
    /// Fechou sem resposta, sem `\n`, fora do esquema, ou resposta que não casa com o pedido.
    RespostaInvalida,
    Io,
}

impl ErroClienteAjudante {
    pub const fn codigo(self) -> &'static str {
        match self {
            Self::NaoLigado => "ajudante.nao_ligado",
            Self::Ausente => "ajudante.ausente",
            Self::SemPermissao => "ajudante.sem_permissao",
            Self::ParNaoConfere => "ajudante.par_nao_confere",
            Self::Prazo => "ajudante.prazo",
            Self::PedidoGrandeDemais => "ajudante.pedido_grande_demais",
            Self::RespostaGrandeDemais => "ajudante.resposta_grande_demais",
            Self::RespostaInvalida => "ajudante.resposta_invalida",
            Self::Io => "ajudante.io",
        }
    }

    /// O mesmo código sem o prefixo, para o campo `motivo` da rota de estado.
    pub const fn motivo(self) -> &'static str {
        match self {
            Self::NaoLigado => "nao_configurado",
            Self::Ausente => "ausente",
            Self::SemPermissao => "sem_permissao",
            Self::ParNaoConfere => "par_nao_confere",
            Self::Prazo => "prazo",
            Self::PedidoGrandeDemais => "pedido_grande_demais",
            Self::RespostaGrandeDemais => "resposta_grande_demais",
            Self::RespostaInvalida => "resposta_invalida",
            Self::Io => "io",
        }
    }
}

/// Estado devolvido pela consulta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstadoAjudante {
    pub versao: String,
    pub operacoes: Vec<OperacaoDisponivel>,
}

#[derive(Debug, Clone)]
pub struct ClienteAjudante {
    soquete: PathBuf,
    uid_ajudante: u32,
    prazo: Duration,
}

impl ClienteAjudante {
    pub fn novo(soquete: PathBuf, uid_ajudante: u32, prazo: Duration) -> Self {
        Self {
            soquete,
            uid_ajudante,
            prazo,
        }
    }

    /// `None` quando não há `soquete` configurado (estado "não ligado").
    pub fn de_config(c: &ConfigAjudanteCliente) -> Option<Self> {
        let soquete = c.soquete.clone()?;
        let ms = c
            .prazo_ms
            .unwrap_or(PRAZO_PADRAO_MS)
            .clamp(PRAZO_MIN_MS, PRAZO_MAX_MS);
        Some(Self::novo(
            soquete,
            c.uid_ajudante,
            Duration::from_millis(ms),
        ))
    }

    /// Consulta de estado: versão e operações ligadas. Sem trilha.
    pub async fn consultar_estado(&self) -> Result<EstadoAjudante, ErroClienteAjudante> {
        let quadro = quadro_de_consulta_estado().map_err(erro_fio_pedido)?;
        match self.trocar(quadro).await? {
            RespostaAjudante::Estado {
                versao, operacoes, ..
            } => Ok(EstadoAjudante { versao, operacoes }),
            _ => Err(ErroClienteAjudante::RespostaInvalida),
        }
    }

    /// Manda uma das `15` operações e devolve a resposta tipada (que casa com o `id_operacao`).
    /// Não grava trilha: quem pede uma operação usa [`pedir_com_trilha`].
    pub async fn pedir(
        &self,
        req: &RequisicaoAjudante,
    ) -> Result<RespostaAjudante, ErroClienteAjudante> {
        let quadro = quadro_de_requisicao(req).map_err(erro_fio_pedido)?;
        let r = self.trocar(quadro).await?;
        match &r {
            RespostaAjudante::Estado { .. } => Err(ErroClienteAjudante::RespostaInvalida),
            // Recusa de quadro ilegível volta sem id; o pedido do `servico` é sempre legível.
            outra if outra.id_operacao() != Some(req.id_operacao.as_str()) => {
                Err(ErroClienteAjudante::RespostaInvalida)
            }
            _ => Ok(r),
        }
    }

    async fn trocar(&self, quadro: Vec<u8>) -> Result<RespostaAjudante, ErroClienteAjudante> {
        tokio::time::timeout(self.prazo, self.trocar_sem_prazo(quadro))
            .await
            .map_err(|_| ErroClienteAjudante::Prazo)?
    }

    async fn trocar_sem_prazo(
        &self,
        quadro: Vec<u8>,
    ) -> Result<RespostaAjudante, ErroClienteAjudante> {
        let mut s = UnixStream::connect(&self.soquete)
            .await
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
                    ErroClienteAjudante::Ausente
                }
                std::io::ErrorKind::PermissionDenied => ErroClienteAjudante::SemPermissao,
                _ => ErroClienteAjudante::Io,
            })?;
        let cred = s.peer_cred().map_err(|_| ErroClienteAjudante::Io)?;
        if cred.uid() != self.uid_ajudante {
            return Err(ErroClienteAjudante::ParNaoConfere);
        }
        s.write_all(&quadro)
            .await
            .map_err(|_| ErroClienteAjudante::Io)?;
        let mut buf = Vec::new();
        let teto = u64::try_from(MAX_RESPOSTA_AJUDANTE_BYTES)
            .unwrap_or(u64::MAX)
            .saturating_add(2);
        (&mut s)
            .take(teto)
            .read_to_end(&mut buf)
            .await
            .map_err(|_| ErroClienteAjudante::Io)?;
        separar_resposta(&buf)
    }
}

fn erro_fio_pedido(e: ErroFioAjudante) -> ErroClienteAjudante {
    match e {
        ErroFioAjudante::GrandeDemais => ErroClienteAjudante::PedidoGrandeDemais,
        _ => ErroClienteAjudante::Io,
    }
}

/// Exatamente um quadro terminado em `\n`, nada depois.
fn separar_resposta(buf: &[u8]) -> Result<RespostaAjudante, ErroClienteAjudante> {
    if buf.len() > MAX_RESPOSTA_AJUDANTE_BYTES + 1 {
        return Err(ErroClienteAjudante::RespostaGrandeDemais);
    }
    let Some((fim, corpo)) = buf.split_last() else {
        return Err(ErroClienteAjudante::RespostaInvalida);
    };
    if *fim != FIM_DE_QUADRO || corpo.contains(&FIM_DE_QUADRO) {
        return Err(ErroClienteAjudante::RespostaInvalida);
    }
    ler_resposta_ajudante(corpo).map_err(|e| match e {
        ErroFioAjudante::GrandeDemais => ErroClienteAjudante::RespostaGrandeDemais,
        _ => ErroClienteAjudante::RespostaInvalida,
    })
}

// ------------------------------------------------------------ trilha

/// Erro de [`pedir_com_trilha`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErroPedidoAjudante {
    /// O próprio `servico` recusou pela validação do protocolo (código do validador).
    Recusado { codigo: String },
    /// `id_operacao` já está na trilha: não reenvia (`C3-31.2`).
    Repetido,
    /// Não conseguiu gravar a linha `pendente`: nada foi mandado.
    Trilha,
    /// Mandou e o transporte falhou; a linha ficou `falhou` com o código do cliente.
    Cliente(ErroClienteAjudante),
    /// Mandou, o ajudante respondeu, mas o desfecho não foi gravado: a linha ficou `pendente`.
    /// Quem chama devolve erro e **não** repete (o `id_operacao` já está na trilha; repetir daria
    /// [`Self::Repetido`]). `estado` é o desfecho que ficou sem gravar.
    DesfechoNaoGravado { estado: &'static str },
}

impl ErroPedidoAjudante {
    /// Código tipado para a rota que chamou.
    pub fn codigo(&self) -> &str {
        match self {
            Self::Recusado { codigo } => codigo,
            Self::Repetido => "ajudante.operacao_repetida",
            Self::Trilha => "ajudante.trilha_indisponivel",
            Self::Cliente(e) => e.codigo(),
            Self::DesfechoNaoGravado { .. } => "ajudante.desfecho_nao_gravado",
        }
    }
}

/// Parâmetros que vão para `parametros_sanitizados_json`: só os das operações de leitura, que
/// não têm segredo. As de escrita entram com a revisão de cada uma.
fn parametros_sanitizados(acao: &AcaoAjudante) -> String {
    let (campo, valor) = match acao {
        AcaoAjudante::RedeLer { escopo } => (
            "escopo",
            match escopo {
                EscopoRedeLer::Contadores => "contadores",
                EscopoRedeLer::Estado => "estado",
                EscopoRedeLer::Conexoes => "conexoes",
                EscopoRedeLer::Exposicao => "exposicao",
            },
        ),
        AcaoAjudante::IsolamentoConferir { modo } => (
            "modo",
            match modo {
                ModoIsolamento::Verificar => "verificar",
                ModoIsolamento::AplicarHidepid => "aplicar_hidepid",
            },
        ),
        _ => return "{}".to_owned(),
    };
    // Literais de código: nada a escapar.
    format!("{{\"{campo}\":\"{valor}\"}}")
}

fn origem_persistida(o: OrigemAutorizacaoAjudante) -> &'static str {
    match o {
        OrigemAutorizacaoAjudante::Nivel3Direto => "nivel3_direto",
        OrigemAutorizacaoAjudante::Convite => "convite",
        OrigemAutorizacaoAjudante::VigiaSaudeWarp => "vigia_saude_warp",
        OrigemAutorizacaoAjudante::AdminSessao => "admin_sessao",
        OrigemAutorizacaoAjudante::VigiaRede => "vigia_rede",
        OrigemAutorizacaoAjudante::ColetaRede => "coleta_rede",
    }
}

/// Resumo curto, sem dado de fora (só contagens).
fn resumo(dados: &DadosOperacao) -> String {
    match dados {
        DadosOperacao::RedeEstado(e) => format!(
            "tabela={} cadeias={} regras={}",
            e.tabela_orq_presente,
            e.cadeias.len(),
            e.regras_total
        ),
        DadosOperacao::RedeContadores(c) => format!("contadores={}", c.itens.len()),
        DadosOperacao::RedeConexoes(c) => format!("conexoes={}", c.itens.len()),
        DadosOperacao::RedeExposicao(e) => format!("portas={}", e.itens.len()),
        DadosOperacao::Isolamento(i) => format!(
            "hidepid={:?} grupos_privilegiados={}",
            i.hidepid,
            i.servico_grupos_privilegiados.len()
        ),
        DadosOperacao::AppN3(a) => format!("unidade={} modo={}", a.unidade, a.modo),
    }
}

/// Valida, grava `pendente`, manda e grava o desfecho. Devolve a resposta do `ajudante` (que
/// pode ser `recusada`, `falhou` ou `nao_implementada`: a trilha guarda cada uma).
pub async fn pedir_com_trilha(
    cliente: &ClienteAjudante,
    c3: &RepositorioC3,
    req: &RequisicaoAjudante,
    ctx: &ContextoValidacaoAjudante,
    desafio_n3_id: Option<&str>,
    agora_s: i64,
) -> Result<RespostaAjudante, ErroPedidoAjudante> {
    let decisao = validar_requisicao_ajudante(req, ctx)
        .map_err(|e| ErroPedidoAjudante::Recusado { codigo: e.codigo })?;
    if decisao.grava_ajudante_operacoes {
        let alvo: String = decisao.alvo.chars().take(128).collect();
        let nova = NovaOperacaoAjudante {
            id_operacao: req.id_operacao.clone(),
            origem_autorizacao: origem_persistida(req.origem_autorizacao).to_owned(),
            convite_id: req.convite_id.clone(),
            acao: decisao.verbo_canonico.clone(),
            solicitante_pessoa: req.solicitante_pessoa.clone(),
            desafio_n3_id: desafio_n3_id.map(str::to_owned),
            desafio_n3_hash: req.desafio_n3_hash.clone(),
            alvo,
            parametros_sanitizados_json: parametros_sanitizados(&req.acao),
            criado_em: agora_s,
        };
        let (_, inserida) = c3
            .registrar_operacao_ajudante(&nova)
            .await
            .map_err(|_| ErroPedidoAjudante::Trilha)?;
        if !inserida {
            return Err(ErroPedidoAjudante::Repetido);
        }
    }
    let t0 = Instant::now();
    let r = cliente.pedir(req).await;
    if !decisao.grava_ajudante_operacoes {
        return r.map_err(ErroPedidoAjudante::Cliente);
    }
    let ms_cliente = i64::try_from(t0.elapsed().as_millis()).unwrap_or(i64::MAX);
    let (estado, codigo, texto, duracao) = match &r {
        Ok(RespostaAjudante::Concluida {
            dados, duracao_ms, ..
        }) => (
            "concluida",
            None,
            resumo(dados),
            i64::try_from(*duracao_ms).unwrap_or(ms_cliente),
        ),
        Ok(RespostaAjudante::Falhou {
            codigo, duracao_ms, ..
        }) => (
            "falhou",
            Some(codigo.como_str().to_owned()),
            String::new(),
            i64::try_from(*duracao_ms).unwrap_or(ms_cliente),
        ),
        Ok(RespostaAjudante::Recusada { codigo, .. }) => (
            "recusada",
            Some(codigo.como_str().to_owned()),
            String::new(),
            ms_cliente,
        ),
        // Desfecho próprio de "não implementada": o `CHECK` de `estado` da 049 só aceita
        // `pendente|executando|concluida|recusada|falhou` e a C0 não muda a tabela; fica `recusada`
        // com o código `ajudante.nao_implementada` em `codigo_erro`, que separa das recusas do
        // ajudante (`validacao.*`, `autorizacao.*`).
        Ok(RespostaAjudante::NaoImplementada { .. }) => (
            "recusada",
            Some(CODIGO_NAO_IMPLEMENTADA.to_owned()),
            String::new(),
            ms_cliente,
        ),
        Ok(RespostaAjudante::Estado { .. }) => (
            "falhou",
            Some(ErroClienteAjudante::RespostaInvalida.codigo().to_owned()),
            String::new(),
            ms_cliente,
        ),
        Err(e) => (
            "falhou",
            Some(e.codigo().to_owned()),
            String::new(),
            ms_cliente,
        ),
    };
    let fim = Desfecho {
        estado,
        codigo_erro: codigo.as_deref(),
        resumo: &texto,
        duracao_ms: duracao,
        concluido_em: agora_s.saturating_add(ms_cliente / 1000),
    };
    // Falha ao gravar o desfecho não desfaz a operação (já feita) nem a repete: a linha fica
    // `pendente` ("sem desfecho conhecido"), sai um aviso tipado e a rota recebe erro tipado.
    if gravar_desfecho(c3, &req.id_operacao, &fim).await.is_err() {
        crate::util::registrar(&aviso_desfecho_nao_gravado(&req.id_operacao, estado));
        return Err(ErroPedidoAjudante::DesfechoNaoGravado { estado });
    }
    r.map_err(ErroPedidoAjudante::Cliente)
}

/// Código gravado em `codigo_erro` quando o ajudante responde "não implementada".
pub const CODIGO_NAO_IMPLEMENTADA: &str = "ajudante.nao_implementada";

/// Linha do aviso: só o `id_operacao` (já validado: 16 a 128 de `[A-Za-z0-9_-]`) e o desfecho
/// fixo; nada do que o ajudante respondeu.
fn aviso_desfecho_nao_gravado(id_operacao: &str, estado: &str) -> String {
    format!(
        "aviso ajudante.desfecho_nao_gravado id_operacao={id_operacao} desfecho={estado} \
         (linha fica pendente; não repetir)"
    )
}

struct Desfecho<'a> {
    estado: &'static str,
    codigo_erro: Option<&'a str>,
    resumo: &'a str,
    duracao_ms: i64,
    concluido_em: i64,
}

/// Só sai de `pendente` (a linha não muda duas vezes). Nenhuma linha mudada também é falha.
async fn gravar_desfecho(
    c3: &RepositorioC3,
    id_operacao: &str,
    d: &Desfecho<'_>,
) -> Result<(), ()> {
    sqlx::query(
        "UPDATE ajudante_operacoes \
            SET estado = ?1, codigo_erro = ?2, resumo_sanitizado = ?3, duracao_ms = ?4, \
                concluido_em = ?5 \
          WHERE id_operacao = ?6 AND estado = 'pendente'",
    )
    .bind(d.estado)
    .bind(d.codigo_erro)
    .bind(d.resumo)
    .bind(d.duracao_ms.max(0))
    .bind(d.concluido_em)
    .bind(id_operacao)
    .execute(c3.pool_nucleo())
    .await
    .map_err(|_| ())
    .and_then(|r| {
        if r.rows_affected() == 1 {
            Ok(())
        } else {
            Err(())
        }
    })
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn config_conferida() {
        assert!(ConfigAjudanteCliente::default().conferir().is_ok());
        let ok = ConfigAjudanteCliente {
            soquete: Some(PathBuf::from("/run/orquestrador-ajudante/ajudante.sock")),
            ..ConfigAjudanteCliente::default()
        };
        assert!(ok.conferir().is_ok());
        for ruim in ["rel.sock", "/run/../x.sock", "/run/x/", "/run//x.sock"] {
            let c = ConfigAjudanteCliente {
                soquete: Some(PathBuf::from(ruim)),
                ..ConfigAjudanteCliente::default()
            };
            assert!(c.conferir().is_err(), "{ruim}");
        }
        let prazo = ConfigAjudanteCliente {
            prazo_ms: Some(10),
            ..ConfigAjudanteCliente::default()
        };
        assert!(prazo.conferir().is_err());
        assert!(ClienteAjudante::de_config(&ConfigAjudanteCliente::default()).is_none());
    }

    #[test]
    fn parametros_so_das_leituras() {
        assert_eq!(
            parametros_sanitizados(&AcaoAjudante::RedeLer {
                escopo: EscopoRedeLer::Conexoes
            }),
            r#"{"escopo":"conexoes"}"#
        );
        assert_eq!(
            parametros_sanitizados(&AcaoAjudante::PacoteInstalarAllowlist {
                pacotes: vec!["jq".to_owned()]
            }),
            "{}"
        );
    }

    #[test]
    fn resposta_um_quadro_so() {
        assert_eq!(
            separar_resposta(b"").err(),
            Some(ErroClienteAjudante::RespostaInvalida)
        );
        assert_eq!(
            separar_resposta(b"{}").err(),
            Some(ErroClienteAjudante::RespostaInvalida)
        );
        let um = br#"{"resultado":"estado","v":1,"versao":"0.1.0","operacoes":[]}"#;
        let mut dois = um.to_vec();
        dois.push(b'\n');
        dois.extend_from_slice(um);
        dois.push(b'\n');
        assert_eq!(
            separar_resposta(&dois).err(),
            Some(ErroClienteAjudante::RespostaInvalida)
        );
        let mut certo = um.to_vec();
        certo.push(b'\n');
        assert!(separar_resposta(&certo).is_ok());
    }
}
