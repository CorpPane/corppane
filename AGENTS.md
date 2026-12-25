# CorpPane (`projetos/orquestrador-nucleo`) — Regras para agentes

Repositório do núcleo do CorpPane (`servico`, `motor` e crates de domínio em Rust **1.99.1**, fixado em `rust-toolchain.toml`, além de portal web, scripts e testes Node.js 22+).

## Regra obrigatória: compilar e testar Rust sempre no PC (`PRINCIPAL1`), nunca na VPS

Decisão operacional (23/12/2026): a VPS sofre 9–12% de CPU steal médio pelo hipervisor (até 41% nos picos, entregando 64–70% da CPU pedida sob carga). Por isso:

- **NUNCA** rode `cargo build`, `cargo test`, `cargo check`, `cargo clippy`, `cargo fmt`, `cargo metadata` ou `node scripts/gate-p10.mjs` (que invoca `cargo metadata`) diretamente na VPS.
- **SEMPRE** execute builds e testes Rust no PC desktop **`PRINCIPAL1`** via `orq_desktop` (`acao: "rodar"`, `categoria: "pesado"`), usando a receita versionada em `scripts/pc-build.mjs` + `scripts/pc-cargo.sh`.
- Leia `orq_regras` com `topico: "desktop"` antes de chamar `orq_desktop`.
- Se o `PRINCIPAL1` estiver offline, aguarde ou agende. Não volte a compilar na VPS sem ordem explícita da pessoa.
- Testes puros em Node.js 22 sem `cargo` (`portal-testes/*.test.mjs`, `desktop-testes/*.test.mjs`, `scripts/validar-esquema-api-v1.mjs`, `scripts/conferir-publicacao.mjs`) continuam podendo rodar normalmente.

## Receita padrão de build/test no PC (`scripts/pc-build.mjs`)

### Invariantes obrigatórias
- **Worktree limpo a partir de `origin/main`:** crie worktrees em `~/wt/<nome>` (nome curto, até 16 caracteres) a partir de `origin/main` — nunca a partir da `main` local quando estiver atrás de `origin/main`.
- **Caminho curto dentro do contêiner (`/r`):** evita estouro de `SUN_LEN` (108 bytes) nos soquetes Unix dos testes do `motor` e roda em ext4 nativo Linux (sem gargalo de bind-mount NTFS).
- **Volume de target exclusivo por worktree:** `nck-tgt-<slug>:/t` com `CARGO_TARGET_DIR=/t` (nunca compartilhar `target` entre worktrees em paralelo).
- **Volume compartilhado de registry:** `corppane-cargo-registry` montado em `/usr/local/cargo/registry` (`corppane-ci-local:1.99`) ou `/opt/cargo/registry` (`corppane-builder:ubuntu24-rust199`).
- **Imagem padrão no PC:** `corppane-ci-local:1.99` (Debian 12, GLIBC 2.36 — binários do núcleo linkam apenas `libc`/`libm`/`libgcc_s`, compatíveis com Ubuntu 24.04 GLIBC 2.39 — inclui `rustc 1.99.1`, `cargo 1.99.1`, `clippy 0.1.99`, `rustfmt 1.10.0`, `gcc`, `pkg-config`, `openssl`, `sqlite3`, `jq`, `ssh-keygen`, `git`, `tar`). Para ABI exata Ubuntu 24.04 (GLIBC 2.39) ou `clang 18` sem `clippy`/`rustfmt`, passe `--ubuntu24` (`corppane-builder:ubuntu24-rust199`).
- **Regras de shell do `PRINCIPAL1` (`cmd.exe /d /s /c`):**
  - Nunca use aspas duplas `"` no campo `comando` (o `spawn` no Windows quebra aspas no `cmd /s /c`).
  - Use `cd /d`, `set VAR=valor&&`, `(if not exist DIR mkdir DIR) & ...` e redirecionamento antes de `echo:` (`>>arq echo:...`, que preserva `/`, `+` e `=` no início da linha).
  - Para PowerShell: `powershell -NoProfile -Command <código>` **sem aspas duplas** e com `^|` nos pipes.
- **Espera no MCP `orq_desktop`:** em tarefas `pesado`, passe `esperarSeg: 20` (evita timeout de RPC em ~60 s); se voltar `estado: "rodando"`, acompanhe com `orq_desktop(acao: "tarefa", tarefa: <id>, params: { esperarSeg: 25 })`.
- **Transporte do código (`--transporte auto|ponte|delta|git`):** para diffs grandes já publicados num branch remoto, prefira `--transporte git --ref origin/<branch>` (zero delta em base64); para alterações locais pequenas, o `auto` usa `delta` com validação SHA-256 ou `ponte` se `--pasta-entradas` for gravável.

### Comandos prontos (a partir da raiz do worktree na VPS)

Gere o plano em JSON e execute cada passo em `plano.passos` via `orq_desktop` (`acao: "rodar"`, `no: "principal1"`):

```bash
# 1. Testes de um crate (ex.: nucleo-regras)
node scripts/pc-build.mjs plano --slug <slug> --modo test --json -- -p nucleo-regras --lib

# 2. Typecheck do workspace ou crate
node scripts/pc-build.mjs plano --slug <slug> --modo check --json -- --workspace

# 3. Clippy estrito (-D warnings automático)
node scripts/pc-build.mjs plano --slug <slug> --modo clippy --json -- -p servico --all-targets

# 4. Formatação
node scripts/pc-build.mjs plano --slug <slug> --modo fmt --json

# 5. Build de produção (--release) com artefatos e SHA256SUMS em C:\wt\nck-out-<slug>\
node scripts/pc-build.mjs plano --slug <slug> --modo release --json -- --bin servico --bin motor

# 6. Empacotar tarball completo do worktree (para ponte de arquivos)
node scripts/pc-build.mjs empacotar --saida /tmp/nck-<slug>.tar.gz --json

# 7. Limpar staging e volume de target no PC após concluir o branch
node scripts/pc-build.mjs limpar --slug <slug> --apagar-volume --json
```

Os logs completos (`build.log`), o resumo estruturado (`resumo.json`) e, no modo `release`, os binários (`bin/`) + `SHA256SUMS` ficam em `C:\wt\nck-out-<slug>\` no PC (e integrados em `saidas` no transporte `ponte`).

## Outras regras do repositório

- **Portal web (`crates/servico/web`):** qualquer alteração exige regenerar `PORTAL_N1B` com `node scripts/portal-n1b.mjs` na raiz do núcleo e validar `portal-testes/*.test.mjs`.
- **Esquema e higiene:** valide `node scripts/validar-esquema-api-v1.mjs` e `node scripts/conferir-publicacao.mjs` antes de commitar.
- **Entrega:** commite no branch com `git status` limpo e declare via `orq_entregar` (`produto: "corppane"`, `repo: "projetos/orquestrador-nucleo"`, `alvo: "corppane-servico@prod (/opt/corppane)"`). Nunca faça deploy, merge na `main` ou `git push` na `main` sem ordem explícita.
