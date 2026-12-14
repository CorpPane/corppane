//! Crate `nucleo-codemode`: runtime isolado JS/TS (`rquickjs` + `oxc_transformer`) e camada
//! Code Mode integrada a `ServicoConectores` com rastreio de contaminação (taint tracking),
//! cerca anti-injeção de prompt e auditoria em `eventos.db`.

pub mod codemode;
pub mod sandbox_codigo;

pub use codemode::{
    AVISO_DADO_EXTERNO, ChamadaHostModulo, DespachanteCodeMode, EntradaCodigo,
    ResultadoDriveLeitura, ServicoCodeMode, cercar_codigo, cercar_conteudo_terceiro,
    extrair_drive_ler, mascarar_segredos_texto, normalizar_args_rotinas, normalizar_args_wiki,
    resumir_excesso,
};
pub use sandbox_codigo::{
    ChamadorHost, FuturoHost, MAX_ARGS_RPC_BYTES, MAX_CHAMADAS_RPC, MAX_CODIGO_CHARS, MAX_CPU_MS,
    MAX_ESPERA_FILA_MS, MAX_LOGS, MAX_LOGS_CHARS, MAX_MEMORIA_BYTES, MAX_PILHA_BYTES, MAX_PRAZO_MS,
    MAX_PROFUNDIDADE_DELIMITADORES, MAX_RETORNO_BYTES, MAX_RPC_PARALELO, MAX_SIMULTANEOS,
    OpcoesSandbox, ResultadoSandbox, executar_no_sandbox, preparar_codigo_js,
};
