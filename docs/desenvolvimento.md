# Desenvolvimento: do clone limpo aos testes

O que uma máquina precisa para compilar e testar o CorpPane a partir de um clone novo, e o que cada grupo de teste exige. Tudo aqui roda sem conta em fornecedor nenhum.

## 1. Ferramentas

| Ferramenta | Versão | Para quê |
|---|---|---|
| Linux x86_64 | com systemd de usuário e cgroup v2 | o motor usa `setsid`, `prctl` e soquete Unix; Windows e macOS: `docs/windows.md` |
| `rustup` | qualquer recente | instala o Rust **1.99.1** fixado em `rust-toolchain.toml` na primeira chamada do `cargo` |
| componentes `rustfmt` e `clippy` | do mesmo toolchain | o perfil do arquivo é `minimal`: `rustup component add rustfmt clippy` |
| Node.js | 22 ou mais novo | scripts e testes de tela |
| `openssl` (linha de comando) | 3.x | os testes geram a autoridade TLS na hora |
| `sqlite3`, `curl`, `jq` | quaisquer | scripts de prova e a pilha local |
| compilador C e `pkg-config` | os do sistema | algumas dependências compilam código C |

Em Debian ou Ubuntu:

```
sudo apt-get install build-essential pkg-config openssl sqlite3 curl jq
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o rustup-init.sh   # confira o arquivo antes de rodar
sh rustup-init.sh --profile minimal --default-toolchain none
rustup component add rustfmt clippy
```

Não há `npm install` na raiz: os scripts e os testes de tela usam só o Node.js. A exceção é `mobile/`, que tem `package.json` próprio (`npm ci --ignore-scripts` dentro dela, só para quem mexe na casca de celular).

## 2. Memória e onde compilar

> **Regra obrigatória em ambientes com VPS compartilhada:** compilar e testar Rust sempre no PC desktop (`PRINCIPAL1`, via `orq_desktop` `rodar` com `categoria: "pesado"`), **nunca** na VPS. Veja a receita versionada na seção 7 (`scripts/pc-build.mjs` e `scripts/pc-cargo.sh`) e em `AGENTS.md`.

Compilar e ligar o conjunto inteiro de uma vez passa de 8 GB. Em máquina menor:

```
export CARGO_BUILD_JOBS=2
export CARGO_PROFILE_DEV_DEBUG=0
cargo test -p <crate> --locked        # um crate por vez
```

É o que a integração contínua faz (`.github/workflows/ci.yml`).

## 3. Grupos de teste

| Grupo | Comando | Precisa de |
|---|---|---|
| Formatação e lints | `cargo fmt --all --check` · `cargo clippy --workspace --all-targets --locked -- -D warnings` | toolchain com `rustfmt` e `clippy` |
| Rust, por crate | `cargo test -p <crate> --locked` | `openssl`; cria pastas em `target/tmp/` |
| Telas, sem navegador | `node --test portal-testes/*.test.mjs` | só Node.js |
| Cascas e extensão | `node --test desktop-testes/*.test.mjs mobile-testes/*.test.mjs extensao-testes/*.test.mjs` | só Node.js |
| Scripts | `node --test scripts/*.test.mjs` | só Node.js |
| Higiene, licenças, proveniência | `node scripts/gate-p10.mjs` | `cargo` no `PATH` e acesso ao índice de pacotes (o gate chama `cargo metadata`) |
| Esquema da API | `node scripts/validar-esquema-api-v1.mjs` | só Node.js |
| Publicação | `node scripts/conferir-publicacao.mjs` | `git` |
| Ponta a ponta do portal (opcional) | `node portal-testes/e2e-n1.mjs` e os demais `e2e-*.mjs`, `*-playwright.mjs` | executáveis de lançamento (`cargo build --release`), Google Chrome e o pacote `playwright` instalados por fora (não são dependência declarada) |
| Agente real (opcional, custa) | `MOTOR_TESTE_REAL=1 cargo test --test real -- --nocapture` | adaptador do agente instalado e chave do fornecedor; nunca roda na integração contínua |

Os cabeçalhos dos arquivos de teste dizem o comando exato de cada um. Todos rodam direto, sem fila nem serviço auxiliar.

## 4. Subir uma pilha local

```
cargo build --release
scripts/pilha-local.sh
```

Sobe servidor, portal, um motor pareado e o agente falso numa pasta temporária, sem internet. `--help` lista as opções.

## 5. Antes de abrir um pull request

A lista está em `CONTRIBUTING.md`. O mínimo que pega quase tudo:

```
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test -p <crate que você mexeu> --locked
node --test portal-testes/*.test.mjs
node scripts/gate-p10.mjs && node scripts/validar-esquema-api-v1.mjs && node scripts/conferir-publicacao.mjs
```

## 6. O que ainda não fecha num clone limpo

- `desktop/` já possui `Cargo.toml`, `Cargo.lock`, `src/main.rs`, `janela.rs` e `ipc_comandos.rs` (com os 34 comandos declarados; 5 ligados e 29 em `501`), mas ainda não gera instalador empacotado/assinado de release; as validações de isolamento e contrato rodam em Node 22 (`desktop-testes/`).
- `mobile/` traz os arquivos próprios, pontes e manifestos; os projetos nativos completos são gerados pelo Capacitor fora do repositório (o uso diário em celular roda hoje pelo portal web/PWA).
- Os testes de ponta a ponta com navegador dependem de ferramentas instaladas por fora (linha "opcional" da tabela).

## 7. Build e testes Rust no PC desktop (`PRINCIPAL1`)

Para evitar disputa de CPU e `steal` do hipervisor na VPS, todo build ou teste Rust (`cargo test`, `cargo check`, `cargo clippy`, `cargo fmt`, `cargo build --release`) deve rodar em contêiner Docker Linux no PC desktop (`PRINCIPAL1`), via `orq_desktop` (`acao: "rodar"`, `categoria: "pesado"`), usando a receita versionada em `scripts/pc-build.mjs` e `scripts/pc-cargo.sh`.

### Imagens disponíveis no `PRINCIPAL1`

| Imagem | Base / GLIBC | Ferramentas | Quando usar |
|---|---|---|---|
| `corppane-ci-local:1.99` **(padrão)** | Debian 12 (`GLIBC 2.36`) | `rustc 1.99.1`, `cargo 1.99.1`, `clippy 0.1.99`, `rustfmt 1.10.0`, `gcc 12`, `pkg-config`, `openssl`, `sqlite3`, `jq`, `ssh-keygen`, `git`, `tar` | Padrão para `test`, `check`, `clippy`, `fmt` e `release` (os binários do núcleo linkam apenas `libc`/`libm`/`libgcc_s`, compatíveis com Ubuntu 24.04 `GLIBC 2.39`) |
| `corppane-builder:ubuntu24-rust199` (`--ubuntu24`) | Ubuntu 24.04.5 (`GLIBC 2.39`) | `rustc 1.99.1`, `cargo 1.99.1`, `build-essential`, `gcc 13`, `clang 18`, `pkg-config`, `libssl-dev`, `libsqlite3-dev`, `openssl`, `git`, `tar` (sem `clippy`/`rustfmt`/`sqlite3`/`jq`) | Quando precisar da ABI Ubuntu 24.04 idêntica à VPS ou de `clang 18` |

### Invariantes da receita

1. **Caminho curto `/r` dentro do contêiner:** evita estouro de `SUN_LEN` (108 bytes) nos testes de soquete Unix do `motor` e executa em ext4 nativo do WSL2 (sem penalidade de bind-mount NTFS).
2. **Volume de target isolado por worktree:** `nck-tgt-<slug>:/t` (`CARGO_TARGET_DIR=/t`), preservando cache incremental entre rodadas com timestamps determinísticos no commit base.
3. **Volume compartilhado de registry:** `corppane-cargo-registry` montado em `/usr/local/cargo/registry` (`corppane-ci-local:1.99`) ou `/opt/cargo/registry` (`corppane-builder:ubuntu24-rust199`).
4. **Comandos compatíveis com `cmd.exe` sem aspas duplas:** `pc-build.mjs` valida cada argumento e gera linhas abaixo de 7.000 chars, sem aspas duplas, com `(if not exist DIR mkdir DIR)` entre parênteses e redirecionamento antes de `echo:` (`>>arq echo:...`).
5. **Espera segura no `orq_desktop`:** envie tarefas `pesado` com `esperarSeg: 20` (evita estourar o timeout de RPC ~60 s do MCP) e, se retornar `estado: "rodando"`, aguarde com `orq_desktop(acao: "tarefa", tarefa: <id>, params: { esperarSeg: 25 })`.
6. **Três transportes suportados (`--transporte auto|ponte|delta|git`):**
   - `ponte`: gera tarball completo (`git ls-files` + alterações do worktree, preservando `oraculos/`, excluindo `.git/`, `target/` e `node_modules/`) em `--pasta-entradas` para envio via `orq_desktop` (`entradas`/`saidas`).
   - `delta` (fallback automático quando a pasta da ponte não é gravável pelo usuário da sessão): faz checkout read-only do commit base de `origin/main` direto do `.git` local do PC (`/git:ro`) e aplica sobre `/r` apenas o `delta.tar.gz` das alterações locais da VPS, verificado por SHA-256.
   - `git`: usa diretamente uma ref já presente em `origin` (`--ref origin/<branch>`), sem envio de delta — recomendado para branches grandes já enviados ao remoto.

### Comandos prontos

```bash
# Gerar plano pronto para orq_desktop (execute cada item de plano.passos)
node scripts/pc-build.mjs plano --slug <slug> --modo test --json -- -p nucleo-regras --lib
node scripts/pc-build.mjs plano --slug <slug> --modo check --json -- --workspace
node scripts/pc-build.mjs plano --slug <slug> --modo clippy --json -- -p servico --all-targets
node scripts/pc-build.mjs plano --slug <slug> --modo release --json -- --bin servico --bin motor

# Gerar tarball completo do worktree com SHA-256
node scripts/pc-build.mjs empacotar --saida /tmp/nck-<slug>.tar.gz --json

# Limpar pasta temporária e volume de target no PC ao encerrar o branch
node scripts/pc-build.mjs limpar --slug <slug> --apagar-volume --json
```

Os artefatos ficam em `C:\wt\nck-out-<slug>\` (`build.log`, `resumo.json`, e em `release`: `bin/` + `SHA256SUMS`).
