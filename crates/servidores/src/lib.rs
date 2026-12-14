#![forbid(unsafe_code)]

//! Servidores Remotos Conectados (`CADERNO-13` v1.1): domínio puro e transporte SSH real.
//!
//! Crate dedicado `nucleo-servidores` (`C13-06`), sem `unsafe`, sem `unwrap`/`expect`/`panic!`
//! e dependendo, dentro do núcleo, só de `nucleo-fundacao` (`M-60`). Camadas:
//! - [`dominio`]: modelo, enums canônicos, política `somente_leitura`, redator, importador de
//!   `~/.ssh/config`, repositório SQLite e migrações reservadas `055`/`008` (promovido de
//!   `nucleo-redesenho` sem mudança de comportamento);
//! - [`cripto`]: suíte fechada de algoritmos (`C13-11`), impressão `SHA256:` em tempo constante,
//!   geração Ed25519 e leitura de chave privada em memória zerada (`C13-14`);
//! - [`ssrf_ssh`]: resolução DNS única por tentativa e guarda anti-SSRF sobre todos os IPs
//!   (`C13-09`), com resolvedor injetável;
//! - [`transporte`]: os 4 transportes fechados (`C13-07`), com a host key de cada salto conferida
//!   antes de `ssh-userauth` (`C13-13`) e `no_ponte` respondendo `501` até o `EP13-02`;
//! - [`pool`]: pool multiplexado por cadeia de transporte, tetos, keepalive, ociosidade,
//!   disjuntor e derrubada transitiva `<= 2 s` (`C13-08`, `C13-10`);
//! - [`execucao`] e [`sonda`]: `exec` com redação antes do corte e telemetria somente leitura;
//! - [`sftp`]: SFTP confinado (`C13-20`): `realpath` + `lstat`, `fstat` `S_ISREG`,
//!   escrita atômica com `EXCL` e `rename`/`posix-rename@openssh.com`, tetos em streaming;
//! - [`tuneis`]: túneis locais `uds` `0600` + `SO_PEERCRED` e `tcp_loopback` (`C13-22`);
//! - [`terminal`]: terminal interativo com buffer circular e sequência (`C13-19`);
//! - [`tarefas`]: tarefas desanexadas com `flock` + `starttime` e coletor sem `SIGPIPE` (`C13-21`).

pub mod cripto;
pub mod dominio;
pub mod execucao;
pub mod pool;
pub mod sftp;
pub mod sonda;
pub mod ssrf_ssh;
pub mod tarefas;
pub mod terminal;
pub mod transporte;
pub mod tuneis;
