---
name: nucleo-publicar
description: Publica páginas HTML, relatórios, apresentações, documentos, protótipos e programas em domínio isolado via Publicados, escolhendo modo, visibilidade e liberação administrativa. Use quando pedirem um link compartilhável, publicar página, pôr senha, tornar público, configurar domínio próprio ou tirar do ar.
---

# Publicação em domínio isolado (`Publicados`)

Use esta habilidade para disponibilizar conteúdo ou serviço num link sob o domínio isolado de publicados (eTLD+1 distinto do portal do núcleo e do domínio de apps), garantindo isolamento de origem, controle explícito de quem vê e aprovação administrativa antes de abrir para fora.

## 1. Escolher o destino certo

1. **Página HTML, relatório, apresentação, Markdown, PDF, imagem, protótipo ou programa compartilhável por link:** publique via **`Publicados`** (manifesto `nucleo-play.json` e rotas `/api/v1/publicados/*`).
2. **Aplicação interna do time com login do núcleo, papéis, proxy HMAC e ponte com conversas:** use a habilidade `nucleo-criar-app` (domínio de apps). Em hosts de `Publicados`, qualquer rota `/_nucleo/ponte/*` devolve `404`.
3. **Prévia rápida apenas para a própria pessoa durante a edição:** use a prévia estática ou prévia HTML isolada (`pv*`) da aba de arquivos, sem publicar link externo.
4. **Provedores externos:** nunca publique em serviços de hospedagem fora da base sem pedido explícito da pessoa.

## 2. Escolher o modo de publicação

Valide primeiro o `slug` (`^[a-z0-9]([a-z0-9-]{0,39}[a-z0-9])?$`, 1 a 41 caracteres, sem colidir com apps nem slugs reservados `portal`, `api`, `auth`, `www`, `previas`, e **nunca** começando por `pv`):

1. **`foto` (snapshot imutável — padrão para páginas, relatórios e propostas):**
   - Aceita arquivo principal `.html`/`.htm`, `.md`, `.pdf` ou imagem (`.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`, `.svg`) e ativos vizinhos selecionados, nos tetos de **`<= 200` itens** e **`<= 50 MiB`** no total.
   - Copia sem symlinks, `.git`, caminhos trancados (`.secrets`, `.env*`, chaves) nem `nucleo-play.json`, gravando `origem_sha256`. Markdown é convertido para HTML seguro no servidor (sem scripts inline).
   - Se o arquivo original mudar na área, o sistema sinaliza `origem_alterada` para republicação consciente via `POST /api/v1/publicados/{slug}/republicar`.
2. **`aovivo` (pasta dedicada servida diretamente da área):**
   - Exige subpasta dedicada (proibido na raiz da área) e lista controlada de arquivos permitidos.
   - Resolvido atomicamente por `openat2` sem seguir symlinks; `.git`, arquivos ocultos iniciados por `.`, trancados e `nucleo-play.json` devolvem sempre `404` sem oráculo.
3. **`docker` (programa em contêiner isolado):**
   - Deve seguir integralmente a habilidade `nucleo-playground`: escuta exclusivamente em `127.0.0.1:<porta_local>`, sem privilégios extras, com limites de CPU/RAM/PIDs, hibernação automática após `7 dias` ocioso (`hibernar_inativo = 1`) e wake sob demanda (`single-flight`, `<= 30 s`) apenas após autorização.
4. **`porta` (serviço local já existente em `127.0.0.1:<porta_local>`):**
   - Apenas porta não privilegiada (`1024..=65535`) em `127.0.0.1`, única na base, com sonda de saúde verde (`<= 3 s`) antes de ligar e `hibernar_inativo = 0`.
   - Recusa portas do núcleo, apps, outros publicados, portas proibidas (`2375`, `4243`, `2379`, `2380`, `10250`, `10255`) e portas restritas de bancos, caches, filas e painéis sem autenticação (`400 publicado.porta_restrita`).
   - Liberar em `senha` ou `publico` exige administrador + Nível 3 + `confirmar_servico_proprio_ou_publico: true`.

## 3. Definir quem vê (sempre perguntar antes de abrir para fora)

Pergunte e confirme explicitamente o nível de visibilidade antes de publicar:

- **`time` (padrão seguro — exibido como "equipe" na interface):** exige sessão `__Host-pub_<slug>` emitida via `One-Time POST Exchange` (`/publicados/{slug}/abrir` -> `POST /_nucleo/entrar`). Revoga em `<= 2 s` se a pessoa sair, for suspensa ou perder acesso à área.
- **`senha`:** exige senha de `6` a `200` caracteres armazenada exclusivamente como hash Argon2id (jamais retornada em `GET` nem salva em arquivos da área). A tela `/_nucleo/pub-senha` aplica limite de `10` erros em `15 min` por IP (`429`). Trocar a senha revoga sessões anteriores em `<= 2 s`.
- **`publico`:** acessível a qualquer pessoa com o link, sem login. Sai com `X-Robots-Tag: noindex, nofollow` por padrão (`permitir_indexacao` só por opt-in explícito em `publico` aprovado).

## 4. Liberação administrativa vinculada ao hash (`PUB-15`) e domínio próprio

1. **Aprovação obrigatória:** ativar `senha`, `publico` ou `dominio_proprio` exige **administrador + Nível 3** vinculado ao `config_hash_sha256` exato da configuração.
   - Se um membro configurar `senha`, `publico` ou domínio próprio, o item permanece servindo apenas para `time` (`pendente_liberacao: true`) até liberação explícita em `POST /api/v1/publicados/{slug}/liberar`.
   - Qualquer edição posterior de campo protegido (`modo`, `origem_rel`, `arquivos_permitidos`, `visibilidade`, `versao_senha`, `dominio_proprio`, `porta_local`, indexação ou embed) invalida automaticamente a liberação e devolve o item a `time` até nova aprovação.
2. **Domínio próprio opcional (`PUT /api/v1/publicados/{slug}/dominio`):**
   - Exige FQDN válido (sem curinga `*` nem IP literal), unicidade, eTLD+1 distinto dos domínios internos (verificado pela Public Suffix List) e validação DNS/TLS anti-SSRF `R12` com DNS pinning antes de emitir certificado ACME.
3. **Mídia `Range 206` e fronteira da borda:**
   - Vídeos, áudios, PDFs e ativos em `foto`/`aovivo` servem `Accept-Ranges: bytes`, `Range 206` (intervalo único, `bytes=0-1`) com ETag forte (sem `W/`) e sem `Content-Encoding`.
   - **Nunca** exponha porta direta fora da borda do núcleo (`0.0.0.0`). Todo tráfego externo passa pelo proxy do núcleo com `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `COOP: same-origin`, `CORP: same-origin` (ou `cross-origin` apenas em mídia pública sem cookie explicitamente liberada) e `X-Content-Type-Options: nosniff`.
4. **Tirar do ar ou apagar (`desligar` / `DELETE`):** derruba sessões em `<= 2 s` e **nunca** apaga os arquivos originais da área.

## 5. Passo a passo verificável

1. **Confirmar escopo e visibilidade:** perguntar quem deve acessar (`time`, `senha` ou `publico`) e validar que o conteúdo não inclui segredos, `.env*` nem dados privados indevidos. *Critério:* modo e visibilidade confirmados pela pessoa.
2. **Preparar artefatos e manifesto:** organizar pasta/arquivos (dentro dos limites de `foto`, subpasta dedicada de `aovivo`, ou contêiner loopback de `docker`) e validar `nucleo-play.json` sem erros. *Critério:* `slug` válido, zero symlinks/arquivos trancados e, para páginas HTML, conferência visual em `360–430 px` (claro e escuro).
3. **Criar ou atualizar publicado:** registrar em `/api/v1/publicados` e, quando envolver `senha`, `publico` ou `dominio_proprio`, encaminhar para liberação administrativa (Nível 3 / `PUB-15`). *Critério:* publicado ativo com estado esperado (`ativo` ou `pendente_liberacao` documentado).
4. **Validar no ar pela borda:** testar abertura pelo link isolado (e fluxo de login/senha, cabeçalhos de isolamento e `Range 206` quando houver mídia). *Critério:* URL isolada respondendo corretamente sem expor porta direta nem cookie do portal.
