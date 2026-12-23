//! Alocador global do `servico` (tarefa 11, `nucleo-servidor-memoria-3gb-20261223`).
//!
//! Com o `malloc` da glibc, o processo em produção chegava a 1,9 GB de memória anônima uma
//! hora depois de religar (3,2 GB em 10 h) sem nenhuma estrutura viva desse tamanho: o
//! caminho quente (`/api/orq/estado`, `/api/v1/sessoes`, `/por-ti/resumo`, abertura de SSE)
//! lê todas as `servico_sessoes` e monta `serde_json::Value` de vários MB a cada chamada,
//! em dezenas de threads (dois runtimes Tokio, `block_in_place`, `spawn_blocking`, um fio
//! por conexão SQLite). Cada thread prende uma arena da glibc (até 8 × núcleos), e o que
//! foi liberado no meio de cada arena não volta ao sistema: fragmentação, não vazamento.
//!
//! Medido com o próprio `servico` (8 CPUs, 900 sessões, 12 clientes por 150 s nessas três
//! rotas, depois 60 s ocioso), RSS em MiB:
//!
//! | alocador                     | pico  | fim da carga | ocioso | chamadas |
//! |------------------------------|-------|--------------|--------|----------|
//! | glibc (antes)                | 1866  | 1852         | 1775   | 18747    |
//! | glibc `MALLOC_ARENA_MAX=2`   | 802   | 786          | 785    | 2424     |
//! | jemalloc padrão              | 3291  | 2866         | 752    | 24063    |
//! | jemalloc ajustado¹           | 1128  | 947          | 328    | 23673    |
//! | **mimalloc** (este)          | 831   | 450          | 398    | 24831    |
//!
//! ¹ `narenas:8,background_thread:true,dirty_decay_ms:1000,muzzy_decay_ms:0`.
//!
//! O mimalloc teve o menor pico e o menor uso sob carga, sem configuração, e ainda a maior
//! vazão. Só Linux: é onde o `servico` roda; nos outros alvos fica o alocador do sistema.

#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;
