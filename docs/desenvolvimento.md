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

## 2. Memória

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
