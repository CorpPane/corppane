# Prova Real Windows 11 (N5): Compilação e Testes em `x86_64-pc-windows-gnu`

**Data da medição:** 16/12/2026  
**Worktree / Base:** `C:\wt\corppane-futuro-20261216` (branch `feat/corppane-frentes-futuras-20261216`, base `1c8f7778`)  
**Ambiente:** Windows 11 · `RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-gnu` (`rustc 1.100.0`, `cargo 1.100.0`) · `CARGO_TARGET_DIR=C:\wt\corppane-futuro-20261216\target-gnu` · `CARGO_BUILD_JOBS=2`

---

## 1. Matriz de Resultados Medidos (Windows 11 GNU)

| Crate | Comando Executado | Status | Contagem Exata de Testes | Observações / Correções Aplicadas |
|---|---|---|---|---|
| `motor-provedor-interno` | `cargo test -p motor-provedor-interno --locked` | **PASS** | **23 passed, 0 failed** (`src/lib.rs`) | Corrigido gate `#[cfg(unix)]` nos testes de `integridade.rs` e `log_sessao.rs` (`std::os::unix::fs::PermissionsExt` e `symlink`); verificações de SHA-256, `caminho_divergente`, offset, clamp 64 KiB e truncamento rodam nativamente no Windows. |
| `nucleo-desktop-core` | `cargo test -p nucleo-desktop-core --locked` | **PASS** | **56 passed, 0 failed** (`tests/desktop_core.rs`: 46; `tests/endereco_portal.rs`: 10) | Corrigido teste `r2_achado10_e_11_dnd_retomada_calcula_sha256_total_e_previne_troca_toctou`: no Windows `RegistroDndOpaco` abre com `share_mode(1)` (`FILE_SHARE_READ`), bloqueando remoção e sobrescrita com OS error 32; o teste agora valida o bloqueio de remoção/sobrescrita no Windows e mantém `unlink`/symlink + 409 no Unix. |
| `nucleo-desktop-win32` | `cargo test -p nucleo-desktop-win32 --locked` | **PASS** | **5 passed, 0 failed** (`src/lib.rs`) | Passou sem alterações (`explorer_so_aceita_unidade_local_limpa`, `indice_junta_alto_e_baixo`, `nome_exe_so_ascii_simples`, `utf16_terminado_e_recusa_nul`, `cf_unicodetext_e_little_endian_com_teto`). |
| `nucleo-atualizacao` | `cargo test -p nucleo-atualizacao --locked` | **PASS** | **12 passed, 0 failed** (`tests/barreira.rs`: 8; `tests/desktop.rs`: 4) | Passou sem alterações (minisign pré-hash, barreira anti-downgrade, key_id e estado monotônico). |
| `nucleo-shell-rapido` | `cargo test -p nucleo-shell-rapido --locked` | **PASS** | **25 passed, 0 failed** (`src/lib.rs`: 25; `tests/confinado.rs`: 0, `#[cfg(target_os = "linux")]`) | Todos os 25 testes unitários de builtins, cerca, DAG, digest, saída e SSRF/TLS (`rustls-ring`) passaram nativamente. Executor confinado (`confinado.rs` / `filtro_seccomp.rs`) é exclusivo Linux. |
| `motor` (bin/lib) | `cargo build -p motor --locked` | **PASS** | Compila binário + lib completos | Compila no Windows 11 GNU usando o esqueleto `src/sistema/` (que recusa execução em runtime até o porte dos primitivos Win32). |
| `motor` (testes portáteis) | `cargo test -p motor --test camadas --test contrato_esquema --locked` | **PASS** | **14 passed, 0 failed** (`camadas`: 2; `contrato_esquema`: 12) | Valida fronteira de camadas (`motor-acp`) e paridade do contrato/esquema no Windows. |
| `motor` (`--lib` e demais `tests/*.rs`) | `cargo test -p motor --lib --locked` / `--test login`, `limites_verificacao_b3`, `medir_latencia`, `sem_permissao_pelo_motor`, `orq_chave_nomes` | **FAIL (compile)** | 28 erros de compilação em `--lib` tests; 7–17 erros nos alvos `tests/*.rs` | **Causa:** testes unitários em `src/{anexos,armazenamento,caminhos,politica,processo,segredos}.rs` e helper compartilhado `tests/banco/mod.rs` usam `std::os::unix::fs::PermissionsExt`, `std::os::unix::net::UnixStream`, `libc::inotify_init1` e `libc::kill(..., SIGKILL/SIGTERM)` sem `#[cfg(unix)]`. |

**Totais verificados no Windows 11 GNU:**
- **5 crates portáteis + testes portáteis do `motor`:** **135 testes passando, 0 falhas** (`23 + 56 + 5 + 12 + 25 + 14`).

---

## 2. Correções de Portabilidade Aplicadas nesta Entrega

1. **`crates/desktop-core/tests/desktop_core.rs` (`r2_achado10_e_11_dnd_retomada_calcula_sha256_total_e_previne_troca_toctou`):**
   - `RegistroDndOpaco::registrar_lote_hdrop` (`crates/desktop-core/src/dnd_opaco.rs:227`) abre o arquivo no Windows com `opcoes.share_mode(1)` (`FILE_SHARE_READ`), bloqueando exclusão e gravação concorrente pelo sistema operacional (`ERROR_SHARING_VIOLATION` / código 32) enquanto o arquivo está registrado.
   - O teste agora verifica no Windows que `fs::remove_file` e `fs::write` são recusados pelo SO e que `ler_chunk_por_id` mantém os bytes íntegros; no Unix mantém o cenário `unlink` + `symlink` + `409 dnd.arquivo_modificado`.
2. **`crates/motor-provedor-interno/src/integridade.rs` (`valida_binario_0555_e_rejeita_adulteracao_permissao_e_symlink`):**
   - Isolado `PermissionsExt` (`0o555`/`0o755`) e `std::os::unix::fs::symlink` sob `#[cfg(unix)]`, mantendo a verificação real de `sha256_arquivo_hex`, `caminho_divergente` e `sha256_divergente` executando no Windows.
3. **`crates/motor-provedor-interno/src/log_sessao.rs` (`permissoes_offset_clamp_64k_teto_e_truncamento_em_ocioso`):**
   - Isolada a checagem POSIX `.permissions().mode() & 0o777` sob `#[cfg(unix)]`, mantendo todos os testes de criação, offset, clamp de 64 KiB e truncamento em ocioso executando no Windows.

---

## 3. Lacunas Remanescentes para MSVC, Instalador e Execução Real no Windows

1. **Primitivos do motor ainda em esqueleto (`src/sistema/` — conforme `docs/windows.md`):**
   - **Processos e tetos:** Job Objects (`CreateJobObject` + `PROC_THREAD_ATTRIBUTE_JOB_LIST` + `TerminateJobObject` + `QueryInformationJobObject`), substituição de `/proc` e escolha de isolamento (`CreateRestrictedToken` / AppContainer).
   - **Ponte local:** migrar soquete Unix (`SO_PEERCRED`) para Named Pipe com DACL do dono + `GetNamedPipeClientProcessId` + validação de SID.
   - **Credenciais e política:** proteger segredos via DPAPI (`CryptProtectData` sem `CRYPTPROTECT_LOCAL_MACHINE`) e validar dono/ACL com `GetSecurityInfo` (`OWNER_SECURITY_INFORMATION` / `DACL_SECURITY_INFORMATION`).
   - **Lançamento de adaptadores npm (`.cmd`):** evitar `cmd.exe` no `spawn` de adaptadores (`Process::Command` chamando `node.exe` direto no entrypoint do pacote).
   - **Executor confinado do `shell-rapido`:** `tests/confinado.rs` e `filtro_seccomp.rs` são Linux-only; confinamento equivalente no Windows exige Job Object + token restrito.
2. **Alvo MSVC (`x86_64-pc-windows-msvc`) e Toolchain C:**
   - Esta prova rodou em `x86_64-pc-windows-gnu` (GCC/MinGW). Para o binário de distribuição oficial no Windows (`x86_64-pc-windows-msvc`), falta validar a compilação nativa das dependências C (`ring`, `libsqlite3-sys`) com Visual Studio Build Tools (`cl.exe` / `lib.exe` / Windows SDK).
3. **Instalador, Serviço de Usuário e Assinatura:**
   - Substituir `systemd --user` por Tarefa Agendada no logon do usuário (sem exigir elevação) ou serviço Windows opcional.
   - Integrar `nucleo-desktop-win32` / shell desktop WebView2 com empacotamento MSI/NSIS/MSIX, assinatura Authenticode do executável/instalador e pipeline de atualização automática conectado ao `nucleo-atualizacao` (Minisign + barra anti-downgrade).
4. **Suíte de testes do `motor` no Windows:**
   - Gating `#[cfg(unix)]` nos testes unitários em `src/{anexos,armazenamento,caminhos,politica,processo,segredos}.rs` e criação de camada equivalente em `tests/banco/mod.rs` (Pipe nomeado + Job Object em vez de `UnixStream` + `libc::kill` + `inotify`).
