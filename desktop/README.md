# CorpPane Desktop — Casca Tauri 2 (`desktop/`)

Casca nativa Tauri 2 para Windows 11 MSVC (contratos de segurança, Isolation Pattern, ponte JS `window.orquestradorNativo`, manifesto Cargo isolado e pipeline de release). Para uso imediato no desktop hoje, utilize o **Portal Web / PWA** do CorpPane; para conectar o PC Windows como **nó processador de tarefas pesadas**, veja [`docs/no-windows-processador.md`](../docs/no-windows-processador.md).

Referências normativas internas: `CADERNO-TELA-N5` v1.3.4 (`D-1..D-26`) + `CADERNO-9` v1.2.6 (`CM-36..CM-46`).

## Estrutura

```text
desktop/
├── Cargo.toml                                # Manifesto isolado (forbid unsafe_code, clippy deny, zero devtools)
├── tauri.conf.json                           # Isolation Pattern, assetProtocol=false, withGlobalTauri=false, CSP estrita + ipc/orq-midia
├── capabilities/
│   └── principal.json                        # EXCLUSIVAMENTE "webviews": ["principal"] (proibido "windows")
├── permissions/
│   └── orquestrador-ponte-fechada.toml       # Permissao Tauri v2 ([[permission]]) com allowlist dos 34 comandos IPC nucleo_*
├── isolation-dist/
│   ├── index.html                            # Documento minimo do iframe de isolamento Tauri 2
│   └── isolation.js                          # Hook fail-closed window.__TAURI_ISOLATION_HOOK__
├── ponte/
│   └── nativo-desktop.mjs                    # Ponte window.orquestradorNativo (<= 3.072 B gzip -9, congelada)
├── scripts/
│   └── verificar-desktop.mjs                 # Auditoria estatica CLI (--checar, --json)
├── ci/
│   ├── windows-release.yml                   # Workflow CI Windows 11 MSVC (zero devtools, <= 35 MB, Minisign, SAC/CA D7, cargo-deny)
│   └── ultima-versao-seq.txt                 # Sequencia monotonica versionada para anti-downgrade no release Windows
├── build.rs                                  # AppManifest::commands com os 34 comandos (paridade com permissions/)
├── icons/                                    # Icones do app e da bandeja (bundle NSIS)
├── src/
│   ├── main.rs                               # Entrada, guarda de partida, instancia unica, core na bandeja
│   ├── janela.rs                             # Janela principal sob demanda, navegacao presa ao portal, bandeja
│   ├── ipc_comandos.rs                       # Os 34 comandos nucleo_* (5 ligados, 29 respondem 501)
│   └── README-D2C.md                         # Blueprint dos 7 modulos e estado das fatias D2-C
└── README.md
```

## Travas verificadas automaticamente

| Invariante | Referencia | Garantia nesta casca |
|---|---|---|
| Capacidades exclusivamente por webview (`"webviews": ["principal"]`) | `D-20`, `CM-39.3`, `R1-DSK-01` | `desktop/capabilities/principal.json` + `desktop/permissions/orquestrador-ponte-fechada.toml` + falha garantida se `"windows"` aparecer |
| Isolation Pattern ativo com allowlist fechada e anti-vazamento | `D-20`, `CM-39.3`, `D2C-02..04` | `desktop/tauri.conf.json` + `desktop/isolation-dist/isolation.js` testado em `node:vm` (envelope fechado, cabecalhos objeto/tupla, segredos contextuais) |
| `assetProtocol.enable = false` e `withGlobalTauri = false` | `D-20`, `D-24`, `CM-43.3` | `desktop/tauri.conf.json` + esquema dedicado `orq-midia` (`http://orq-midia.localhost`) |
| CSP estrita + Trusted Types `nucleo` sem origem externa | `D-1`, `R-7`, `PS-C3`, `D2C-01` | `default-src 'self'`, `connect-src 'self' ipc: http://ipc.localhost`, `media-src`/`img-src`/`frame-src` com `orq-midia: http://orq-midia.localhost`, sem `unsafe-inline`/`unsafe-eval` |
| Ponte `window.orquestradorNativo` congelada `<= 3.072 B` gzip -9 | `D-20`, `CM-42.2`, `D2C-08` | Paridade 1:1 com Mobile + extensoes Desktop (`bandeja`, `responderFechamento`, `abrirNoExplorer`, `abrirAppFilha`, `dndOpaco`, `atalhos`, `fechamentoM4`), zero token retornado ao JS |
| Sem `devtools` no release e `#![forbid(unsafe_code)]` | `D-24`, `CM-44`, `R1-DSK-05` | `desktop/Cargo.toml` + gate `cargo tree` e `cargo deny check licenses` em `desktop/ci/windows-release.yml` |
| Minisign Ed25519 antes do Velopack + politica SAC/CA interna `D7` | `D-25`, `P11`, `TD-10`, `D2C-05` | `desktop/ci/windows-release.yml` (EKU exclusivo `1.3.6.1.5.5.7.3.3`, fail-closed `MINISIGN_PUBKEY`, `signtool verify /pa` se `SAC != 0`, `<= 35 MB`) |
| Higiene `P10`/`P14` e zero `innerHTML`/`.style.`/interpretador de comandos | `P10`, `P14`, `R1-DSK-06` | `desktop/scripts/verificar-desktop.mjs` + `scripts/gate-p10.mjs` |

## Validacao local (Node 22, zero dependencias externas, zero Cargo na VPS)

```bash
node --check desktop/isolation-dist/isolation.js
node --check desktop/ponte/nativo-desktop.mjs
node --check desktop/scripts/verificar-desktop.mjs
node desktop/scripts/verificar-desktop.mjs --checar --json
node --test desktop-testes/auditoria-desktop-tauri2.test.mjs desktop-testes/ponte-e-isolamento.test.mjs
node scripts/gate-p10.mjs --json
```
