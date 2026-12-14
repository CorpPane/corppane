//! Provedor de GPU/TPU efêmera Google Colab no CorpPane (Fatia 1 — domínio puro + runtime isolado).
//!
//! Implementação 100% original em sala limpa (Rust sem `unsafe`), invocando o binário oficial
//! inalterado `google-colab-cli==0.8.1` (`Apache-2.0`) em modo headless `--auth=adc`:
//! - **Todas as GPUs/TPUs liberadas para o titular:** `CPU`, `T4`, `L4`, `G4`, `A100`,
//!   `H100`, `V5E1`, `V6E1`, sempre com teto wall-clock, timeout ocioso, auto-stop no `Drop` e
//!   reconciliador anti-órfão (`colab sessions`).
//! - **Padrão automático e alternância por disponibilidade:** múltiplas contas
//!   pessoais isoladas (`escopo_conta = 'pessoal'`, `quem_usa = 'dono'`); a primeira conectada vira
//!   padrão global `*` e o executor alterna automaticamente entre contas ativas conforme
//!   disponibilidade de sessão/cota (ou usa conta explícita quando especificada).
//! - **Segurança fail-closed:** bloqueio de `.secrets/`, `*.env`, `*.key`, `*.pem`, `cofre.key`,
//!   `*.adc.json` e symlinks antes de alocar VM; `HOME` efêmero `0700` com `enable_update_check: false`
//!   e remoção de `history/*.jsonl`; redação via `nucleo-segredo`; OAuth `LinkCodigoColado` (PKCE S256)
//!   sobre a guarda SSRF R12 (`nucleo_fundacao::ssrf`).

#![forbid(unsafe_code)]
#![deny(
    clippy::all,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

pub mod dominio;
pub mod erro;
pub mod executor;
pub mod oauth;
pub mod parsers;
pub mod segredos;

pub use dominio::{
    AceleradorColab, AvisoSinoColab, ContaColab, EscopoContaColab, EstadoContaColab,
    EstadoExecucaoColab, EstadoLoginColab, EventoAuditoriaColab, OrigemExecucaoColab,
    OrigemSelecaoConta, PadraoAreaColab, PoliticaColabResumo, QuemUsaColab, ResolucaoContaColab,
    TETO_OCIOSO_MAX_S, TETO_OCIOSO_MIN_S, TETO_OCIOSO_PADRAO_S, TETO_TOTAL_MAX_S, TETO_TOTAL_MIN_S,
    TETO_TOTAL_PADRAO_S, aviso_sino_login_vencido, impressao_identidade_email, mascarar_email,
    ordenar_contas_disponiveis, resolver_conta_explicita, validar_apelido, validar_perfil_slug,
    validar_sessao_colab, validar_tetos,
};
pub use erro::{CodigoErroColab, ErroColab};
pub use executor::{
    ArquivoDownloadColab, ArquivoUploadColab, CHUNK_LIMITE_BYTES, CHUNK_TAMANHO_BYTES,
    ConfigExecutorColab, ExecutorColab, FonteScriptColab, GuardaExecucaoColab, PedidoExecucaoColab,
    ResultadoExecucaoColab, ResultadoReconciliacaoColab,
};
pub use oauth::{
    AuthorizedUserColab, ClienteOAuthColab, ConectorTlsPinado, ConfigOAuthColab, DesafioOAuthColab,
    IdentidadeTokenGoogle, PUBLIC_SCOPES_COLAB, REMOTE_REDIRECT_URI, RespostaTokenGoogle,
    gerar_desafio_oauth, validar_host_oauth_permitido,
};
pub use parsers::{
    AcaoReconciliacao, ClasseErroCli, InfoUsoColab, InfoWhoamiColab, OrigemSessaoRemota,
    PlanoReconciliacao, RegistroSessaoGerenciada, SessaoRemotaColab, classificar_erro_cli,
    parsear_sessions, parsear_usage, parsear_whoami, planejar_reconciliacao_orfas,
};
pub use segredos::{
    MAX_SAIDA_BYTES, PoliticaSegredosColab, RedatorColab, SaidaCercadaColab, cercar_saida_colab,
    recercar_saida_colab_com, remover_controles_m73, truncar_utf8_seguro,
};
