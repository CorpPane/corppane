# CorpPane

Central de trabalho para times que operam agentes de código: um servidor com portal web, um motor que sobe as sessões dos agentes em cada máquina, e clientes para navegador, desktop e celular.

> **Estado: em desenvolvimento, sem versão publicada.** Não há instalador, binário nem pacote. O que existe é código-fonte que compila e passa nos próprios testes no Linux. As cascas de desktop e de celular ainda não geram aplicativo. Leia [Estado real](#estado-real) antes de contar com qualquer parte.

Nomes: o produto se chama CorpPane. Dentro do código, componentes ainda usam os nomes de trabalho antigos (`motor`, `servico`, `nucleo-*`, "Orquestrador" nas telas e nos identificadores dos aplicativos). A troca está em andamento e não muda o comportamento.

## O que é

| Componente | Onde | O que faz |
|---|---|---|
| **Motor** | `src/`, `crates/motor-*` | Roda na máquina de quem trabalha (o "nó"). Abre sessões de agentes de código pelo [Agent Client Protocol](https://agentclientprotocol.com), aplica a política local do dono da máquina (pastas, agentes e modos permitidos) e fala com o servidor por um contrato próprio sobre WebSocket com TLS. Não escuta porta nenhuma. |
| **Servidor** | `crates/servico` | Recebe os nós pareados e serve a API `/api/v1` e o portal web embutido. Guarda contas, áreas, conversas e auditoria em SQLite. |
| **Domínio** | `crates/fundacao`, `equipe`, `agenda`, `conectores`, `arquivos-eventos`, `wiki`, `regras`, `subir`, `navegadores`, `mcp`, `codemode`, `servidores`, `modelos-area`, `clientes-nativos`, `nucleo-redesenho` | Regras de cada assunto (pessoas e permissões, agendados, conectores e cofre, arquivos, wiki, publicação, navegadores, ferramentas MCP, acesso a servidores por SSH), separadas do transporte. |
| **Ajudante** | `crates/ajudante`, `crates/ajudante-fio` | Processo à parte, com privilégio mínimo, para o que o servidor não deve fazer sozinho. |
| **Portal web** | `crates/servico/web` | Interface em HTML, CSS e JavaScript puros, sem etapa de build, servida pelo próprio servidor. |
| **Extensão de navegador** | `extensao/` | Painel lateral para Chrome que liga abas escolhidas ao servidor. Carrega descompactada. |
| **Desktop** | `desktop/` | Casca Tauri 2 para Windows. Só a configuração e a ponte: ainda não compila. |
| **Celular** | `mobile/` | Casca Capacitor 8 para Android e iOS. Só os arquivos próprios e a ponte: os projetos nativos completos não estão no repositório. |

Peças só de teste: `crates/agente-falso` (agente roteirizado), `crates/falha-disco` (simula disco cheio), `tests/banco` (servidor e servidor de ferramentas falsos), `portal-testes/servidor-simulado`.

## Estado real

Funciona hoje, coberto por teste automático:

- motor de ponta a ponta contra o agente falso e o servidor falso (testes de aceite em `tests/aceite.rs`);
- servidor com portal, pareamento de nó e conversa completa na pilha local (`scripts/pilha-local.sh`);
- API `/api/v1` descrita em `docs/api-v1.schema.json` e conferida contra o código (`scripts/validar-esquema-api-v1.mjs`).

Existe, mas com ressalva:

- **Agentes reais.** A tabela `dados/agentes.toml` descreve como subir alguns agentes de terceiros pelo adaptador de cada um. O teste com agente real (`tests/real.rs`) é manual, custa dinheiro na conta de quem roda e não entra na integração contínua.
- **Windows e macOS.** O motor depende de recursos do Linux (systemd de usuário, cgroup v2, soquete Unix). `docs/windows.md` lista o que falta.
- **Limites por sessão.** O motor ainda não impõe teto de memória e de processos por sessão; ele declara isso e só abre sessão se a política aceitar.

Não existe ainda:

- instalador, pacote, imagem de contêiner ou atualização automática;
- aplicativo de desktop ou de celular instalável;
- guia de operação em produção (cópia de segurança, troca de versão, alta disponibilidade);
- garantia de estabilidade da API e do contrato: os dois podem mudar sem aviso até a primeira versão.

## Requisitos

- Linux x86_64 com systemd e cgroup v2 (para o motor);
- Rust **1.99.1**, fixado em `rust-toolchain.toml` (o `rustup` instala sozinho);
- Node.js **22** ou mais novo, para os scripts e os testes de tela;
- `openssl`, `curl` e `jq` no `PATH` (os testes geram a autoridade TLS na hora; a pilha local usa os três);
- para os testes de ponta a ponta do portal (opcionais): Google Chrome e Playwright instalados na máquina; veja `docs/desenvolvimento.md`;
- cerca de 8 GB de memória livre para compilar o conjunto todo. Em máquina menor, compile e teste um crate por vez (`-p <crate>`) com `CARGO_BUILD_JOBS=2`.

## Compilar

```
cargo build --release
```

Os executáveis saem em `target/release/`: `motor`, `servico`, `motor-agente-falso`, `nucleo-ajudante`, `nucleo-navegador`.

## Testar

```
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test -p <crate> --locked                 # um crate por vez; a lista está em Cargo.toml
node --test portal-testes/*.test.mjs           # telas, sem navegador
node --test desktop-testes/*.test.mjs mobile-testes/*.test.mjs extensao-testes/*.test.mjs scripts/*.test.mjs
node scripts/gate-p10.mjs                      # higiene, licenças e proveniência
node scripts/validar-esquema-api-v1.mjs        # esquema da API contra as rotas do código
node scripts/conferir-publicacao.mjs           # nada de segredo, caminho de máquina ou dado interno na ponta
```

`cargo test` no conjunto inteiro de uma vez consome muita memória na ligação; por isso a integração contínua (`.github/workflows/ci.yml`) roda um crate por job.

## Rodar

Pilha local completa, sem internet e sem credencial de fornecedor (servidor, portal, um motor pareado e o agente falso):

```
cargo build --release
scripts/pilha-local.sh
```

O script imprime uma linha JSON com o endereço do portal e os dados da pilha (as senhas das duas contas de teste ficam em arquivo na pasta temporária) e fica de pé até `Ctrl+C`. `scripts/pilha-local.sh --help` mostra as opções.

Motor numa máquina de verdade: `docs/instalar.md`. Servidor: `docs/servico.md`.

## Documentação

| Arquivo | Assunto |
|---|---|
| `ONBOARDING-IA.md` | **Onboarding guiado por IA** — mande apenas este repositório para uma IA instalar tudo passo a passo (local, VPS, Cloudflare Access/Worker, nós, cofres, MCP e Biblioteca) |
| `docs/biblioteca-apps-plugins.md` | **Biblioteca pública** (`catalogo/biblioteca.json`): Apps isolados vs Plugins do núcleo com revisão obrigatória por IA |
| `docs/instalar.md` | instalar o motor num nó |
| `docs/servico.md` | o servidor e sua configuração (incluindo cofres externos Proton Pass, 1Password, LastPass e Bitwarden, MCP externo com `orq_muse` e `/api/v1/config/atualizacoes/aplicar`) |
| `docs/contrato.md`, `docs/contrato.schema.json` | contrato motor ↔ servidor, versão 1 |
| `docs/api-v1.schema.json` | API `/api/v1` (gerado por `scripts/esquema-api-v1.mjs`) |
| `docs/agentes.md` | agentes suportados pela tabela |
| `docs/anfitriao.md` | sessão persistente e hibernação |
| `docs/windows.md` | o que falta para Windows |
| `desktop/README.md`, `mobile/README.md` | cascas de desktop e de celular |
| `PROVENANCE.md` | origem de cada módulo e fontes consultadas |
| `THIRD-PARTY-NOTICES.md` | dependências e licenças |
| `docs/desenvolvimento.md` | clone limpo: o que instalar e o que cada grupo de teste precisa |
| `SECURITY.md` | como relatar uma falha de segurança |
| `CONTRIBUTING.md`, `CLA.md` | como contribuir e o acordo de contribuição |

## Licença

**Código-fonte disponível, não código aberto.** O CorpPane é licenciado sob a [Sustainable Use License 1.0](LICENSE). Pessoas e empresas podem usar e modificar de graça para os fins internos do próprio negócio, ou para uso pessoal e não comercial, rodando na própria infraestrutura. Vender, revender, sublicenciar ou oferecer o CorpPane a terceiros como produto ou serviço hospedado depende de licença comercial do titular. O que é de graça e o que o titular oferece à parte (subida automática, hospedagem em nuvem, licença de revenda) está em `COMMERCIAL.md`.

- Titular: Nerd Software House LTDA (CNPJ 70.069.666/0001-81). Avisos obrigatórios em `NOTICE`.
- O nome e o logotipo CorpPane não são licenciados junto com o código: `TRADEMARKS.md`.
- Contribuições são aceitas sob o acordo de `CLA.md`; o caminho está em `CONTRIBUTING.md`.
- As dependências têm licenças próprias, listadas em `THIRD-PARTY-NOTICES.md`.

Nomes de produtos e empresas de terceiros citados neste repositório (agentes de código, navegadores, sistemas) pertencem aos seus donos e aparecem só para dizer com o que o CorpPane conversa. O CorpPane não é afiliado a eles nem endossado por eles.

---

## In English

CorpPane is a work hub for teams that run coding agents: a server with a built-in web portal, an engine that starts agent sessions on each machine through the Agent Client Protocol under a local policy set by the machine owner, and clients for the browser, desktop and phone.

**Status: under development, nothing released.** There are no installers, binaries or packages. The source builds and passes its own tests on Linux. The desktop (Tauri 2) and mobile (Capacitor 8) shells do not produce an installable app yet. The API and the engine–server contract may change without notice.

Build with `cargo build --release` (Rust 1.99.1, pinned), then run `scripts/pilha-local.sh` for a complete offline local stack with a scripted fake agent. Code, comments and documentation are written in Portuguese. Source-available, not open source: licensed under the Sustainable Use License 1.0 (see `LICENSE` and `NOTICE`). Anyone, companies included, may use and modify it for free for their own internal business purposes or for personal, non-commercial use, on their own infrastructure. Selling, reselling, sublicensing, or offering CorpPane to third parties as a product or hosted service requires a commercial license from the copyright holder, Nerd Software House LTDA (`COMMERCIAL.md`). The CorpPane name and logo are not licensed with the code (`TRADEMARKS.md`). Third-party product names belong to their owners; CorpPane is not affiliated with or endorsed by them.
