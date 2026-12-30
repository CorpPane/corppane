//! Módulos de fundação (Onda 0) portados para Rust na pista de porte.
//!
//! Sem código `unsafe`, sem `unwrap`/`expect`/`panic!` em produção e sem referências
//! à plataforma legada.

pub mod banco;
pub mod chave_mestra;
pub mod cofre;
#[cfg(target_os = "linux")]
pub mod confinado;
pub mod cron;
pub mod deps;
pub mod esquema;
pub mod filtros_revisao;
pub mod recusa;
pub mod ssrf;
pub mod topicos;
pub mod zip;

pub use banco::{
    Banco, InfoSnapshot, MAX_SNAPSHOTS_PRE_MIG, MigracaoSql, OpcoesBanco, abrir_banco,
    abrir_banco_com_migracoes,
};
pub use cofre::{Cofre, EscopoCofre};
pub use cron::{
    CamposCron, FusoCron, compilar_cron, cron_casa, cron_valido, descrever_cron_pt,
    intervalo_estimado_min, limiar_de_falhas, proxima_execucao_cron,
};
pub use deps::{PoliticaDependencias, resolver_raiz};
pub use esquema::{
    ConjuntoBancos, DestinoBanco, INVENTARIO_TABELAS, RegistroTabela, ResumoMigracaoSplit,
    ResumoReconstrucaoBusca, VERSAO_ESQUEMA_BUSCA, VERSAO_ESQUEMA_EVENTOS,
    VERSAO_ESQUEMA_LEGADO_MIN, VERSAO_ESQUEMA_NUCLEO, abrir_conjunto_bancos, conferir_integridade,
    migrar_legado_para_split, reconstruir_busca,
};
pub use recusa::Recusa;
pub use ssrf::{
    ConectorTcpPinado, ConectorTransporte, DestinoPinado, EsquemaHttp, MAX_CORPO_PADRAO,
    MAX_REDIRECTS_PADRAO, OpcoesBuscaHttp, ResolvedorDns, ResolvedorSistema, RespostaHttp,
    TIMEOUT_PADRAO_MS, USER_AGENT_PADRAO, UrlValidada, buscar_http_seguro, buscar_http_seguro_com,
    conectar_tcp_pinado, host_interno, ip_privado_ou_reservado, ipv4_privado_ou_reservado,
    ipv6_privado_ou_reservado, resolver_e_validar_url, resolver_e_validar_url_com,
    validar_url_sintaxe,
};
pub use topicos::{
    DestinoInstrucao, FERRAMENTA_REGRAS, NUCLEO_EMBUTIDO, TETO_NUCLEO, TETO_TOPICO,
    TOPICO_DA_FERRAMENTA, TOPICOS, Topico, caminho_do_nucleo, caminho_do_topico, carregar_nucleo,
    carregar_topico, com_topico, com_topico_com_prefixo, como_agir, como_agir_embutido,
    leia_o_nucleo, leia_o_nucleo_embutido, linha_do_pedido, linha_do_pedido_embutida, onde_ficam,
    regras_embutidas, resolver_arquivo_topico, sufixo_da_ferramenta,
    sufixo_da_ferramenta_com_prefixo, topico_da_ferramenta, topico_da_ferramenta_com_prefixo,
    topico_embutido,
};
pub use zip::{EntradaZip, crc32, criar_zip};
