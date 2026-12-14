# Sincronização e armazenamento em nuvem (Google Drive, GitHub e R2): levantamento e desenho (etapa 1)

Pedido: o CorpPane ter sincronização e envio de dados para **Google Drive**, **GitHub** e **Cloudflare R2**, criando vínculo persistente para que arquivos enviados/descarregados **continuem na lista de arquivos**, possam ser **visualizados diretamente** (vídeo, áudio, foto, Markdown, texto, PDF) sem baixar o arquivo inteiro para o disco e possam ser **baixados ou trazidos de volta ao disco** quando necessário.

Esta é a **etapa 1: levantamento e desenho**. Não há código de produção nem compilação (`cargo` só entra após as decisões da seção 4). Base: `main` em `295302e4` (migrações `nucleo.db` v69, `eventos.db` v11). Ramo: `feat/nucleo-sincronizacao-nuvem-20261209`.

---

## 1. O que já existe no núcleo (`main @ 295302e4`)

### 1.1 Superfícies de arquivos e mídia

| Superfície | Backend | Tela | Situação hoje |
|---|---|---|---|
| **Arquivos da Área** | `crates/servico/src/arquivos.rs` (`/api/v1/areas/{area}/arquivos/{arvore,buscar,texto,conteudo,miniatura,pdf/*,previa,criar,renomear,item,versoes}`) | `lazy/arvore-vps.js` + `lazy/arquivos-vis.js` | Lê exclusivamente o disco local via `openat2` + `RESOLVE_BENEATH`. Se o arquivo sai do disco para liberar espaço, **desaparece** da árvore, da busca e do visualizador. Já serve vídeo/áudio por `Range` (`206`/`416`, `If-Range`, `ETag`), miniatura em subprocesso confinado (`arquivos_mini.rs`), texto por faixa e PDF página a página (`arquivos_pdf.rs`). |
| **Drive da empresa** | `crates/arquivos-eventos/src/drive.rs` + `crates/servico/src/nucleo_rotas_api.rs:3193-3720` (`/api/orq/drive*`) + MCP `drive` (`crates/mcp/src/mcp.rs:2129`) | `lazy/orq-conhecimento.js` + `lazy/n3b-arquivos.js` + `lazy/visualizador.js` | Versionado em `drive_arquivos`/`drive_versoes` (`area_id` desde migração `054`), teto padrão de 5 GiB locais, arquivos em `atual/` e `versoes/`. Já faz `Range`/`206` em `.../conteudo`, `.../texto` por faixa e `.../miniatura` (`lado=256|1024`). Tudo exige bytes locais em disco. |
| **Versões / Sync GitHub (C5)** | `crates/arquivos-eventos/src/c5/versoes.rs:2295` + `crates/servico/src/c5_versoes.rs:105` (`versoes_sync_config`) | Sem execução ainda | `GET/PUT /api/v1/areas/{area}/versoes/sincronizacao` e `POST.../pausar` estão ligados (com Nível 3, `cofre_ref`, URL R12 e reconciliação de órfãs). **`POST.../versoes/sincronizar` devolve `501 executor_ausente`** (`c5_versoes.rs:729`): o executor `orq-envio` (C5-24) ainda não está ligado. |
| **Anexos de conversa** | `crates/servico/src/m1_midias.rs` (`/api/v1/midias/{id}`) | `lazy/n3a-conversa.js` + `lazy/visualizador.js` | Mídia local em disco com `Range`/`206` e miniatura. Fica fora da v1 (extensível pelo mesmo vínculo depois). |

### 1.2 Primitivas de segurança e rede já prontas no workspace

- **Cofre de segredos (`crates/fundacao/src/cofre.rs`, `crates/servico/src/c5_cofres.rs`):** AES-256-GCM + HKDF-SHA256 (`v2`) por escopo (`Global`, `Time`, `Pessoa`, `Personalizado`), `Zeroizing`, `chaves_cofre` referenciável por `cofre://...` sem jamais devolver o valor em `GET`, log ou auditoria.
- **Guarda SSRF R12 (`crates/fundacao/src/ssrf.rs`):** bloqueio completo de IPv4/IPv6 privados/reservados/link-local/CGNAT/mapped, DNS pinning por salto e revalidação de redirects. Padrão de cliente HTTP com cabeçalhos em `Zeroizing` e allowlist de hosts já usado em `crates/navegadores/src/nuvem_provedores.rs`.
- **Dependências já presentes no `Cargo.lock` (zero crate externa nova obrigatória):**
 - Transporte TLS/HTTP: `hyper`, `hyper-util`, `tokio-rustls`, `rustls`, `url`, `percent-encoding`.
 - Assinatura R2/S3 (AWS SigV4): `hmac`, `sha2`, `hex`, `time`.
 - Assinatura Google Service Account (JWT RS256): `ring` (já presente via `rustls`) + `base64`.
- **Cascas Desktop e Mobile (`seguranca.rs:163-201`, `desktop_core/midia_proxy.rs:69`, `mobile/ponte/url-guarda.mjs:255`):**
 - As rotas `/api/v1/areas/{area}/arquivos/{conteudo,miniatura,pdf/pagina/{n},previa}` já estão na allowlist fechada das cascas e em `rota_arquivos_binaria` / `csp_da_rota_api`.
 - **Consequência arquitetural decisiva:** se a visualização de arquivo `somente_nuvem` responder nas **mesmas rotas** de `arquivos.rs` e `nucleo_rotas_api.rs` (com proxy em fluxo e `Range 206`), vídeo, áudio, foto, Markdown e PDF passam a funcionar no site, no Desktop e no Mobile **sem relaxar CSP, sem expor URL assinada pública e sem tocar nas pontes congeladas**.

---

## 2. Arquitetura proposta

### 2.1 Conceito central: Destinos + Vínculos persistentes

Em vez de espalhar arquivos-fantasma (stubs) pelo disco de projetos ou depender de ferramentas externas (`rclone`), o estado da sincronização e do descarregamento vive em **SQLite (`nucleo.db`)**, atômico, auditável, isolado por área e integrado ao Cofre.

1. **Destino de nuvem (`nuvem_destinos`):** uma conexão configurada por administrador (com confirmação Nível 3) apontando para um dos 3 provedores suportados (`r2`, `google_drive`, `github`), com credencial referenciada exclusivamente via Cofre (`cofre_ref`, nunca em claro na tabela nem na URL).
2. **Vínculo de arquivo (`nuvem_vinculos`):** associa uma entrada lógica do CorpPane — `(origem: 'area' | 'drive', area_id, caminho_rel | drive_arquivo_id)` — ao objeto remoto (`destino_id`, `chave_remota`, `id_remoto`, `sha256`, `md5`, `tamanho_bytes`, `mime_seguro`, `etag_remoto`, `versao_remota`, `mtime_ms`, `miniatura_chave`, `estado_local`).
3. **Política opcional (`nuvem_politicas`):** regras opt-in (nascem desligadas) por área/prefixo de pasta ou Drive para enviar ou liberar espaço automaticamente (ex.: arquivos sob `videos/` sem modificação há mais de `N` dias ou maiores que `X` MiB).
4. **Fila de trabalhos durável (`nuvem_trabalhos`):** envios, descarregamentos, hidratações (`trazer`) e indexações de pastas remotas rodam em fila persistente com heartbeat/lease, progresso consultável e reconciliação de trabalhos órfãos no laço `i2_manutencao`.

### 2.2 Modelo de dados (SQLite — migração `092` em `nucleo.db`)

**Em `nucleo.db` (migração `092-sincronizacao-nuvem.sql`):**

- `nuvem_destinos`:
 - `id TEXT PRIMARY KEY`, `area_id TEXT REFERENCES areas(id)` (NULL = compartilhado pela empresa, ou restrito à área), `nome TEXT NOT NULL`, `provedor TEXT CHECK(provedor IN ('r2','google_drive','github'))`, `config_json TEXT NOT NULL` (somente metadados públicos: `account_id`/`endpoint`/`bucket`/`prefixo` para R2; `pasta_raiz_id`/`drive_compartilhado_id`/`modo_auth` para Google Drive; `owner`/`repo`/`ramo`/`prefixo`/`modo_github` para GitHub — **zero segredo**), `cofre_ref TEXT NOT NULL`, `somente_leitura INTEGER DEFAULT 0`, `ativo INTEGER DEFAULT 1`, `ultimo_teste_em INTEGER`, `ultimo_erro TEXT`, `criado_por TEXT`, `criado_em INTEGER`, `atualizado_em INTEGER`.
- `nuvem_vinculos`:
 - `id TEXT PRIMARY KEY`, `origem TEXT CHECK(origem IN ('area','drive'))`, `area_id TEXT NOT NULL REFERENCES areas(id)`, `caminho_rel TEXT NOT NULL` (para `area`, normalizado NFC sem barra inicial; para `drive`, caminho lógico), `pasta_pai TEXT NOT NULL`, `drive_arquivo_id INTEGER REFERENCES drive_arquivos(id)`, `drive_versao INTEGER` (NULL = versão atual ou `area`), `destino_id TEXT NOT NULL REFERENCES nuvem_destinos(id) ON DELETE RESTRICT`, `chave_remota TEXT NOT NULL`, `id_remoto TEXT` (ex.: `fileId` do Google Drive ou `asset_id` de Release do GitHub), `etag_remoto TEXT`, `sha256 TEXT NOT NULL`, `md5 TEXT`, `tamanho_bytes INTEGER NOT NULL`, `mime_seguro TEXT NOT NULL`, `mtime_ms INTEGER NOT NULL`, `estado_local TEXT CHECK(estado_local IN ('local_e_nuvem','somente_nuvem','local_modificado','enviando','trazendo','erro','remoto_ausente'))`, `miniatura_chave TEXT` (chave no `cache-mini` preservada ao descarregar imagem), `sincronizado_em INTEGER`, `verificado_em INTEGER`, `ultimo_erro TEXT`, `criado_em INTEGER`, `atualizado_em INTEGER`.
 - Índices: unicidade por `(origem, area_id, caminho_rel)` na versão atual (e por `(drive_arquivo_id, drive_versao)` em versões antigas do Drive), `idx_nuvem_vinculos_pasta` em `(origem, area_id, pasta_pai, caminho_rel)` para mesclagem O(log n) por pasta na árvore sem varredura completa, e `idx_nuvem_vinculos_destino` em `(destino_id, estado_local)`.
- `nuvem_politicas`:
 - `id TEXT PRIMARY KEY`, `area_id TEXT NOT NULL REFERENCES areas(id)`, `origem TEXT CHECK(origem IN ('area','drive'))`, `prefixo_caminho TEXT NOT NULL`, `destino_id TEXT NOT NULL REFERENCES nuvem_destinos(id)`, `modo TEXT CHECK(modo IN ('copiar','descarregar'))`, `dias_inativo INTEGER DEFAULT 7`, `tamanho_min_bytes INTEGER DEFAULT 0`, `habilitada INTEGER DEFAULT 0`, `pausada INTEGER DEFAULT 0`, `ultima_rodada_em INTEGER`, `criado_em INTEGER`, `atualizado_em INTEGER`.
- `nuvem_trabalhos`:
 - `id TEXT PRIMARY KEY`, `tipo TEXT CHECK(tipo IN ('enviar','descarregar','trazer','indexar','verificar','apagar_remoto'))`, `area_id TEXT NOT NULL`, `destino_id TEXT NOT NULL`, `origem TEXT`, `caminho_rel TEXT`, `vinculo_id TEXT`, `estado TEXT CHECK(estado IN ('pendente','rodando','concluido','erro','cancelado'))`, `bytes_total INTEGER DEFAULT 0`, `bytes_feitos INTEGER DEFAULT 0`, `arquivos_total INTEGER DEFAULT 0`, `arquivos_feitos INTEGER DEFAULT 0`, `rodada_token TEXT`, `heartbeat_em INTEGER`, `motivo_erro TEXT`, `pedido_por TEXT`, `criado_em INTEGER`, `atualizado_em INTEGER`.

**Em `eventos.db` (migração `012-nuvem-auditoria.sql`, append-only):**

- `nuvem_auditoria`: registra criação/remoção de destinos, envios, descarregamentos (com hash conferido), hidratações, indexações, remoções remotas e erros — nunca grava credenciais, conteúdo de arquivo ou URLs com token.

### 2.3 Ciclo de vida do arquivo e garantia contra perda de dados

```
 [local] ──(enviar)──▶ [local_e_nuvem] ──(descarregar*)──▶ [somente_nuvem]
 ▲ │
 └──────────(trazer + SHA-256)────────┘

 * descarregar só remove o arquivo local APÓS:
 1) upload concluído com sucesso;
 2) conferência de integridade no remoto (HEAD/metadata + hash/tamanho);
 3) confirmação de que o arquivo local não mudou durante o envio (mtime/size/inode);
 4) gravação atômica do vínculo (estado_local = 'somente_nuvem') no SQLite;
 5) (se imagem ≤ 20 MiB) geração prévia da miniatura 256/1024 no cache-mini.
```

**Regras de segurança de estado:**
- **Zero remoção silenciosa na nuvem:** apagar um item `somente_nuvem` (ou `local_e_nuvem`) na tela abre confirmação explícita separando:
 1. "Remover só do disco local (manter na nuvem e na lista)" — ação de descarregar;
 2. "Remover vínculo local (arquivo continua salvo na nuvem)" — tira da lista sem apagar no provedor;
 3. "Apagar também na nuvem" — exige confirmação explícita (e Nível 3 se for remoção em lote/pasta) e só executa se o destino não estiver em `somente_leitura`.
- **Arquivo editado localmente depois de sincronizado:** se o disco tem arquivo em `caminho_rel` com `mtime`/`tamanho` diferente do vínculo `local_e_nuvem`, a listagem marca `estado_local = 'local_modificado'` (nunca sobrescreve silenciosamente o remoto nem o local).
- **Tentativa de editar (`PUT`) arquivo `somente_nuvem`:** devolve `409 nuvem.somente_nuvem` com ação direta na tela ("Trazer para o disco para editar").
- **Bloqueio de segredos no envio:** a mesma régua `PS-A6` / `C5-07.3` que protege `.git`, `.secrets`, `.env*` e chaves privadas recusa envio automático ou acidental de arquivos sensíveis (salvo destrava explícita de admin quando aplicável, nunca para `.git/`).

### 2.4 Como o arquivo permanece na lista e aparece na busca

1. **Árvore de Arquivos da Área (`GET /api/v1/areas/{area}/arquivos/arvore`):**
 - Lê o diretório real via `listar_dir_fd` (`arquivos.rs:1558`), como hoje.
 - Consulta `nuvem_vinculos` da área cujo `pasta_pai` coincide com `cam_c`, mais subpastas virtuais inferidas de vínculos `somente_nuvem` mais profundos (ex.: se toda a pasta `conteudo/videos/vsl-antiga/` foi descarregada e apagada do disco, `vsl-antiga` continua aparecendo como pasta virtual com `somente_nuvem: true` e contagem de itens).
 - Mescla por `caminho`:
 - Existe no disco + vínculo → item único com campo opcional `nuvem: { destino_id, destino_nome, provedor, estado: "sincronizado" | "local_modificado", chave_remota }`.
 - Existe só no vínculo (`somente_nuvem`) → entra na mesma ordenação (pastas primeiro, ordem natural pt-BR), com `tamanho`, `modificado_em` e `nuvem: { destino_id, destino_nome, provedor, estado: "somente_nuvem", chave_remota }`.
 - `GET /api/v1/areas/{area}/arquivos/buscar` pesquisa tanto o disco quanto `nuvem_vinculos` (sem duplicar).
2. **Drive da empresa (`GET /api/orq/drive`):**
 - `drive_arquivos` e `drive_versoes` continuam sendo a lista oficial; cada item ganha metadado opcional `nuvem` quando vinculado/descarregado.
 - Um arquivo do Drive descarregado para R2/Google Drive **não consome a cota local de 5 GiB** (contado à parte em `uso.nuvem_bytes`) e segue listado, buscável, versionável e abrível.

### 2.5 Visualização direta e download sob demanda (sem baixar tudo pro disco)

Todas as rotas já existentes passam a ter fallback transparente para o vínculo quando o arquivo é `somente_nuvem` (autorização da pessoa/área sempre executada **antes** de consultar o banco de vínculos ou o provedor):

| Tipo | Rota reutilizada | R2 (S3) | Google Drive (v3) | GitHub |
|---|---|---|---|---|
| **Vídeo / Áudio** | `GET/HEAD.../arquivos/conteudo` e `.../drive/arquivo/{id}/conteudo` | Proxy `Range` (`206`/`416`, teto **8 MiB por faixa**, igual SFTP `ler_faixa`). `<video>` avança/busca instantaneamente sem gravar no disco da VPS. | Proxy `Range` em `files/{id}?alt=media` (`206`/`416`, teto 8 MiB/faixa). | Vídeo/áudio em repo Git é desaconselhado (>100 MiB recusado); Release Asset suporta proxy `Range` se vinculado. |
| **Imagem** | `GET/HEAD.../miniatura?lado=256\|1024` e `.../conteudo` | Miniatura servida do `cache-mini` (pré-gerada no offload) ou gerada sob demanda baixando ≤ 20 MiB direto no `img-mini-worker` (Landlock). "Ver original" faz stream direto. | Idem R2. | Idem R2 (até 20 MiB para miniatura; original via Blobs/Raw API). |
| **Markdown / Texto / Código** | `GET.../texto?inicio=&limite=&etag=` | Lê apenas a faixa pedida via `Range` (padrão 256 KiB, teto 1 MiB), corta na fronteira UTF-8/fim de linha. | Idem R2. | Lê via Contents/Blobs API (até teto da faixa/arquivo) com validação UTF-8 e sem baixar o repo inteiro. |
| **PDF** | `GET.../pdf/meta`, `.../pdf/pagina/{n}`, `.../pdf/original` | Busca sob demanda em arquivo temporário `0600` (teto `MAX_PDF_BYTES`), rasteriza página no `pdf-raster-worker` e guarda no cache de páginas; apaga temporário em seguida. | Idem R2. | Idem R2 (até 100 MiB em repo). |
| **Download (navegador/app)** | `GET.../conteudo?baixar=1` | Stream direto do provedor para o cliente (`Body::from_stream`, blocos 64 KiB, zero gravação na VPS). | Stream direto. | Stream direto. |
| **Trazer pro disco local** | `POST /api/v1/areas/{area}/nuvem/trazer` (ou MCP) | Stream para arquivo temporário na área, valida **SHA-256**, `fchmod 0660`, `sync_data`, `renameat` atômico, atualiza para `local_e_nuvem`. | Idem R2 (valida SHA-256 / MD5). | Idem R2 (valida SHA-256 / Git blob SHA). |

**Cabeçalhos invariantes em toda resposta vinda da nuvem:**
- `Content-Type` sempre conferido pela lista fechada `mime_conteudo_seguro` (extensão + assinatura verificada no offload ou no 1º KiB).
- `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `CSP_CONTEUDO`, `Cross-Origin-Resource-Policy: same-origin`, `Cache-Control: no-store`, `ETag` forte derivada do `sha256` do vínculo.
- **Nunca** devolver `302` para URL assinada externa (mantém CSP fechada, impede vazamento de credencial/bucket e garante funcionamento idêntico nas cascas Desktop e Mobile).
- Mesmos tetos de concorrência (`<= 8` streams/pessoa, `<= 48` globais; semáforo adicional de **4 faixas simultâneas por destino** para não estourar rate limit do Google Drive ou GitHub).

### 2.6 Os 3 provedores nativos em Rust (zero crate externa nova, zero `rclone`)

Todos os adaptadores vivem numa crate dedicada (`crates/nuvem-arquivos/`) sob `#![forbid(unsafe_code)]`, clippy estrito (`unwrap_used`/`expect_used`/`panic` negados) e transporte HTTPS único sobre `nucleo_fundacao::ssrf` (R12 + DNS pinning + TLS 1.2/1.3 + `Zeroizing` + redação de segredos em erros).

#### A) Cloudflare R2 (e S3 compatível)
- **Protocolo:** S3 REST API com **AWS Signature V4** (`HMAC-SHA256` em Rust puro usando `hmac` + `sha2` + `hex` + `time` já no `Cargo.lock`).
- **Operações:**
 - `HeadBucket` / `ListObjectsV2` (teste de conexão e **indexação de prefixo já existente** sem reenviar nada);
 - `PutObject` (≤ 5 MiB) e **Multipart Upload** (`CreateMultipartUpload` → `UploadPart` em partes de 8–16 MiB em streaming com `x-amz-checksum-sha256` → `CompleteMultipartUpload`; `AbortMultipartUpload` em falha/cancelamento) — suporta vídeos de vários GB com uso de RAM constante;
 - `HeadObject` (verificação pós-upload de `Content-Length`, `ETag` e checksum);
 - `GetObject` com `Range: bytes=ini-fim` (streaming de vídeo/áudio e texto por faixa);
 - `DeleteObject` (apenas sob ordem explícita de remoção remota).
- **Credenciais no Cofre:** `access_key_id` + `secret_access_key` (ou derivação opcional a partir do token de API Cloudflare, sem nunca gravar credencial fora do Cofre).
- **Allowlist SSRF:** `https://<account_id>.r2.cloudflarestorage.com` (e host HTTPS customizado validado por R12 se o admin cadastrar outro S3 compatível).

#### B) Google Drive (API v3)
- **Protocolo:** Google Drive REST API v3 (`https://www.googleapis.com/drive/v3/...` e `https://www.googleapis.com/upload/drive/v3/...`) + troca de token em `https://oauth2.googleapis.com/token` (cache em RAM com renovação antecipada de 60 s, protegido por `Zeroizing`).
- **Autenticação (ver decisão D3):**
 1. **OAuth 2.0 (Client ID + Client Secret + Refresh Token no Cofre):** funciona tanto em **Meu Drive pessoal** quanto em Drives Compartilhados (resolve a limitação do Google de cota 0 GB para Service Accounts em Meu Drive pessoal).
 2. **Service Account JSON (JWT RS256 assinado com `ring`):** sem login de navegador, ideal para **Drives Compartilhados (Shared Drives)** do Google Workspace.
- **Operações:**
 - `files.list` paginado (`supportsAllDrives=true&includeItemsFromAllDrives=true`, campos `id,name,mimeType,size,md5Checksum,sha256Checksum,modifiedTime,parents`) para navegação e **indexação de pastas já existentes no Drive**;
 - Criação hierárquica de pastas (`mimeType=application/vnd.google-apps.folder`) com cache em memória por rodada;
 - **Resumable Upload** (`uploadType=resumable` em blocos múltiplos de 256 KiB, ex.: 8 MiB por bloco) com retomada em erro transitório e conferência final de `sha256Checksum`/`md5Checksum` e `size`;
 - `files.get?alt=media` com cabeçalho `Range: bytes=ini-fim` para streaming de vídeo/áudio e leitura de texto por faixa;
 - `files.update` (`trashed=true`) ou `files.delete` somente em remoção remota explícita.
- **Allowlist SSRF:** apenas `www.googleapis.com` e `oauth2.googleapis.com` (HTTPS estrito).

#### C) GitHub
- **Limitação real do provedor:** repositórios Git no GitHub têm limite rígido de **100 MiB por arquivo** (e não são adequados para dezenas de GB de vídeo bruto); **Release Assets** aceitam até **2 GiB** por binário, mas não têm árvore de pastas livre.
- **Dois papéis complementares (ver decisão D2):**
 1. **Sync Git de versões da área (`orq-envio`, C5-24):** finalmente liga o executor atrás de `POST /api/v1/areas/{area}/versoes/sincronizar` (hoje `501 executor_ausente` em `c5_versoes.rs:729`), usando `git` confinado com hooks neutralizados (`C5-18`), filtro de estabilidade de 2 min (`filtrar_estaveis_para_sync`), varredura anti-segredo (`C5-07.3`), envio autenticado via `cofre_ref` sem expor token em URL/`argv` e atualização de `versoes_sync_config`.
 2. **Vínculo de arquivos / Release Assets via REST API (`api.github.com`, `uploads.github.com`, `objects.githubusercontent.com`):** permite enviar/vincular documentos, código, configs (≤ 100 MiB) em um repositório ou artefatos/executáveis (≤ 2 GiB) em uma Release, listar/visualizar/baixar direto da lista de arquivos do CorpPane. Tentativa de arquivar vídeo/arquivo > 100 MiB em repo Git falha fechada com mensagem clara sugerindo R2 ou Google Drive.
- **Credenciais no Cofre:** Fine-Grained PAT (ou token de GitHub App) em `cofre://...`.

### 2.7 Ferramenta para agentes (MCP) e CLI

Para que os agentes consigam usar os arquivos na nuvem sem precisar de scripts ad-hoc:
- Estender a ferramenta `drive` (e/ou expor ferramenta `nuvem_arquivos` no `crates/mcp`) com ações tipadas e auditadas:
 - `listar_destinos`: lista destinos ativos visíveis na área (só metadados, zero credencial);
 - `enviar`: envia arquivo/pasta da área ou do Drive para um destino (`manter_local: true`);
 - `descarregar`: envia + confere hash + libera espaço local (mantendo vínculo na lista); respeita permissão de escrita da área e, para pastas grandes ou se configurado, pede aprovação;
 - `trazer`: baixa o arquivo de volta ao disco local com conferência SHA-256 (para o agente processar com `ffmpeg`, editor, etc.);
 - `vincular_remoto`: indexa arquivos que já existem num prefixo do R2 / pasta do Google Drive / repo do GitHub sem copiar bytes;
 - `estado`: acompanha trabalho em andamento (`nuvem_trabalhos`).

### 2.8 Interface na tela (Web, Desktop e Mobile 360–430 px)

Todo código novo de tela entra em **módulo lazy** (`lazy/nuvem-arquivos.js` + CSS estático lazy), mantendo **zero bytes novos na Faixa 1** (o pacote inicial já está próximo do teto C-33), zero `element.style`, zero HTML cru (CSP C-8 / Trusted Types), testado em 360–430 px e desktop nos temas claro e escuro:

1. **Conexões › Armazenamento na nuvem** (ou aba em `n4t-conexoes.js`):
 - Cadastrar/editar/testar/desligar destinos **Cloudflare R2**, **Google Drive** e **GitHub** (credencial sempre selecionada ou gravada direto no Cofre, nunca exibida de volta).
 - Configurar políticas automáticas opcionais por área/pasta (ligadas só com opt-in).
 - Botão **"Vincular pasta já existente na nuvem"** (indexa um bucket/prefixo R2 ou pasta do Google Drive já populada).
 - Fila de transferências ativas e histórico recente com barra de progresso.
2. **Árvore de Arquivos da Área (`arvore-vps.js`) e Drive (`n3b-arquivos.js`):**
 - Selo discreto ao lado do item: ícone de nuvem + provedor (`R2`, `Drive`, `GitHub`) diferenciando `sincronizado` vs `só na nuvem` (sem ocupar espaço local).
 - Menu de contexto do arquivo/pasta:
 - Se local: **Enviar pra nuvem**, **Arquivar na nuvem (liberar espaço)**.
 - Se `somente_nuvem`: **Abrir / Visualizar**, **Baixar**, **Trazer pro disco local**, **Desvincular** / **Apagar na nuvem**.
 - Clique normal em vídeo, áudio, foto, Markdown, texto ou PDF `somente_nuvem`: abre diretamente no `arquivos-vis.js` / `visualizador.js` (com indicador discreto no cabeçalho: "Reproduzindo direto do R2 · 412 MB — [Trazer pro disco]").

---

## 3. Fora da v1 (não escopo explícito)

- Sincronização bidirecional contínua em tempo real (daemon estilo Dropbox/rclone bisync com resolução automática de conflitos em segundo plano); na v1 o fluxo é **explícito, por política agendada ou sob demanda**, com detecção de conflito sem sobrescrever nada.
- Montagem de sistema de arquivos FUSE no kernel Linux/Windows.
- Transcodificação de vídeo (`ffmpeg`) ou geração de HLS/DASH no servidor.
- Links públicos sem autenticação ou redirecionamento direto para URLs assinadas externas.
- Offload automático de anexos de conversa (`/api/v1/midias/{id}`) — pode usar a mesma tabela na onda seguinte sem migração destrutiva.

---

## 4. Decisões que preciso antes da etapa 2

| # | Decisão | Opções | Recomendação |
|---|---|---|---|
| **D1** | **Superfícies na v1** | (a) **Arquivos da Área + Drive da empresa** no mesmo motor de vínculos; (b) só Arquivos da Área primeiro; (c) só Drive da empresa primeiro | **(a) Área + Drive juntos**: compartilham `nuvem_vinculos`, proxy `Range` e visualizador; resolve tanto o disco da VPS (`conteudo/videos`, `operacao/`) quanto o Drive versionado. |
| **D2** | **Papel do GitHub** | (a) **Sync Git da área (`orq-envio`, C5-24) + vínculo de arquivos/releases via API** (repo ≤ 100 MiB, Release Asset ≤ 2 GiB; mídia pesada barrada sugerindo R2/Drive); (b) **só Sync Git (`orq-envio`)**, deixando descarregamento/vínculo de arquivos apenas para R2 e Google Drive | **(a)** entrega o `orq-envio` que já tem esqueleto no C5 (`501`) e ainda permite vincular/visualizar arquivos e releases do GitHub pela lista. |
| **D3** | **Autenticação do Google Drive** | (a) **OAuth 2.0 (refresh token no Cofre) + Service Account JSON (JWT RS256)**; (b) só OAuth 2.0; (c) só Service Account | **(a) Os dois**: OAuth 2.0 atende Meu Drive pessoal (onde Service Account não tem cota própria) e Service Account atende Drives Compartilhados sem login humano. |
| **D4** | **Ordem das entregas** | (a) **5 fatias completas** (F1 Fundação+Indexar → F2 R2+Drive+GitHub → F3 Lista+Visualizador em fluxo+Trazer+MCP → F4 Políticas → F5 Telas); (b) **R2 primeiro de ponta a ponta** (F1 + R2 + F3 + tela mínima para destravar espaço da VPS já) e Google Drive + GitHub na sequência | **(a)** se quiser a arquitetura inteira fechada numa frente só; **(b)** se quiser já usar com R2 o quanto antes. |

---

## 5. Plano de entrega em fatias (etapa 2)

1. **F1 — Fundação, migrações e CRUD de destinos/vínculos:**
 - Migrações `nucleo.db` (`nuvem_destinos`, `nuvem_vinculos`, `nuvem_politicas`, `nuvem_trabalhos`) e `eventos.db` (`nuvem_auditoria`).
 - Domínio puro + repositório `sqlx` + rotas `/api/v1/nuvem/*` (Nível 3 em destinos, `Idempotency-Key`, zero segredo em resposta) + `docs/api-v1.schema.json`.
 - Critério: testes unitários e de migração/adoção verdes, `gate-p10.mjs` 0, `validar-esquema-api-v1.mjs` 0.
2. **F2 — Adaptadores nativos Rust (SSRF R12 + Cofre, zero crate nova):**
 - R2 (AWS SigV4, multipart, `Range`, `Head`, `ListObjectsV2`, `Delete`) com servidor HTTP falso em testes.
 - Google Drive v3 (OAuth2 refresh + Service Account RS256, resumable upload, `Range`, `files.list`, checksum) com servidor falso.
 - GitHub (API Contents/Blobs/Releases + executor `orq-envio` ligando `POST /api/v1/areas/{area}/versoes/sincronizar`).
 - Critério: testes de contrato de cada adaptador (incluindo SSRF bloqueado, token mascarado em erro, upload multipart/resumable interrompido, `Range 206`/`416`).
3. **F3 — Lista unificada, proxy em fluxo, hidratação e MCP:**
 - Mesclagem de `nuvem_vinculos` em `arquivos.rs` (`arvore`, `buscar`) e `drive.rs` (`listar`).
 - Fallback em fluxo (`Range 206` cap 8 MiB) em `arquivos.rs` (`conteudo`, `texto`, `miniatura`, `pdf/*`) e `nucleo_rotas_api.rs` (`drive/arquivo/{id}/{conteudo,texto,miniatura}`).
 - Operações `enviar`, `descarregar` (trava rígida de hash + geração prévia de miniatura), `trazer` (gravação atômica + conferência SHA-256), `indexar` (vincular pasta remota existente) e ações MCP para agentes.
 - Critério: testes E2E HTTP provando vídeo `somente_nuvem` tocando via `Range 206` com `CSP_CONTEUDO`, imagem abrindo pela miniatura, `descarregar` recusando apagar se hash divergir, `trazer` restaurando byte-a-byte e `indexar` listando bucket existente sem baixar.
4. **F4 — Políticas automáticas e manutenção:**
 - Avaliador de `nuvem_politicas` (opt-in, estabilidade ≥ 2 min, bloqueio de arquivos sensíveis), fila `nuvem_trabalhos` e reconciliação de trabalhos órfãos no `i2_manutencao`.
 - Critério: testes de política, timeout/órfão, deduplicação de aviso e bloqueio de `.env`/`.secrets`/`.git`.
5. **F5 — Telas lazy (Web, Desktop e Mobile 360–430 px):**
 - `lazy/nuvem-arquivos.js` + CSS estático + integração em `n4t-conexoes.js`, `arvore-vps.js`, `arquivos-vis.js` e `n3b-arquivos.js`.
 - Critério: `medir.mjs` (0 bytes a mais na Faixa 1, módulos lazy < 60 KiB), `portal-n1b.mjs --conferir`, testes unitários JS e Playwright em 1440×900 e 360/390/430 px nos temas claro e escuro (0 overflow-x, alvos ≥ 36 px, 0 violações de CSP).
