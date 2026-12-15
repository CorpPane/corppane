# Rede, firewall e borda (com a Cloudflare como borda preferida)

Levantamento e desenho. Pedido do Leo (08/12/2026): "rede e firewall de ponta, eu gosto de
usar os serviços da cloudflare e etc".

Leitura confirmada pelo código: o produto deve cuidar da rede da instalação (o que está exposto,
por onde entra, quem alcança o quê), com firewall local forte e, como caminho preferido de borda,
os serviços da Cloudflare, sem amarrar o produto a ela. Uma correção à leitura inicial: **a maior
parte do firewall já está especificada** no `CADERNO-11` (rede e tráfego da base) e boa parte do
domínio já existe em Rust puro (`crates/regras/src/c11/`, ~17 mil linhas, com compilador de
política para nft em JSON). O que falta é (a) quem executa (o ajudante só lê), (b) o coletor, (c)
o filtro de camada 7 ligado na entrada HTTP, (d) a saída dos agentes, que nenhum caderno cobre, e
(e) a borda externa como peça de produto (hoje só aparece como receita `borda_tls_tunel` e como
transporte `cloudflared` dos servidores SSH).

Caderno citado como `C11-xx`: `operacao/nucleo-novo-20261127/cadernos/CADERNO-11-rede-e-trafego-da-base.md`
(repositório da pasta de trabalho, fora deste). `C8-17`/`C8-18` estão no `CADERNO-8` do mesmo lugar.

Frentes vizinhas que este documento **não** duplica: "rotas faltantes"
(`feat/nucleo-rotas-faltantes-20261208`, `docs/rotas-faltantes.md`: item 4 "Fechar exposição" é o
`POST /config/rede/portas {acao:"fechar"}` que depende do ajudante), "multi-instalação"
(`feat/nucleo-multi-instalacao-20261208`, `docs/multi-instalacao.md`: instalador com `--borda
<tipo>`, nome estável do mestre) e "distribuição entre nós" (`feat/nucleo-distribuicao-nos-20261208`).

---

## 1. O que existe hoje

Legenda: **A** = funciona de ponta a ponta na VPS de teste; **B** = existe, mas depende do
ajudante privilegiado (que não está instalado: nada roda como root lá); **C** = só tela/rota com
botão desligado ou resposta `501`; **D** = não existe; **N** = existe mas é nulo em produção
(grava e responde sucesso, sem efeito real).

| # | Peça | Estado | Onde (arquivo:linha) | Observação |
|---|---|---|---|---|
| 1 | Rotas `/api/v1/rede/*` e `/api/v1/config/rede/*` (28 pares) | A (forma) | `crates/servico/src/api_v1.rs:534-562`, `crates/servico/src/c11_rede.rs:228` | Matriz de papéis, Nível 3, idempotência e S-44 ligados. |
| 2 | Configuração de rede (campos de uma fase), proteções, limites de banda, política (versões) | A (só banco) | `c11_rede.rs:1403-1536`, `:1920-2016`, `:2063-2212`, `:2352` | Grava em `nucleo.db` (`051-cadernos-backend.sql:1010`). Limites "passam a valer quando o ajudante estiver ligado" (`n4t-rede.js:510`). |
| 3 | Estado da rede | A (parcial) | `c11_rede.rs:956-998` | Devolve `"ajudante": false` fixo (`:993`); gestor, portas descobertas e deriva não são medidos (`:984`). |
| 4 | Uso (`rede/uso`) e ao vivo (SSE) | **N** | `c11_rede.rs:1061`, `:1273`; repositório `crates/regras/src/c11/repositorio.rs:7103` (`registrar_amostras_balde`) | Ninguém chama `registrar_amostras_balde`: não há coletor. A série volta sempre vazia. |
| 5 | Exposição (GET) | **N** | `c11_rede.rs:1349`; `repositorio.rs:7969` (`registrar_auditoria_exposicao`) | Lê a última auditoria, que ninguém grava. |
| 6 | Verificar exposição agora, conexões, unidades contadas | C (`501 sem_ajudante`) | `c11_rede.rs:1335-1347`, `:1379-1397`, `:2386` | A tela mostra o botão e recebe erro. |
| 7 | Abrir/fechar porta, classes de banda, gestão do firewall, porta de emergência, bloqueio amplo | C (`501 rede.duas_fases_sem_ajudante`) | `c11_rede.rs:613-628`, `:1488-1490`, `:1577`, `:1601`, `:1769`, `:2057`; tela `n4t-rede.js:504-505`, `:565` | Domínio pronto em `crates/regras/src/c11/firewall_e_emergencia.rs` (`abrir_alteracao_duas_fases`:978, `validar_origem_prova_confirmacao`:1090, `compilar_politica_nft_json`:2556, `compilar_bloqueio_delta_nft_json`:3512). |
| 8 | Confirmar alteração (Fase 2) | C (`501`) | `c11_rede.rs:2305-2306` | `cancelar` funciona só no banco (`:2294`); alteração já aplicada volta em `501` (`:2332`). |
| 9 | Bloqueio por endereço de camada 7 (criar/listar/remover) | **N** | criação `c11_rede.rs:1733-1825`; índice puro `crates/regras/src/c11/bloqueios_e_escudos.rs:1363` (`IndiceBloqueiosL7`), decisão `:1425` | **Grava e responde `201`, mas nada na entrada HTTP consulta `rede_bloqueios`**: `IndiceBloqueiosL7` não é usado em `crates/servico`. O próprio código admite: "Sem efeito real até haver filtro de camada 7 que leia `rede_bloqueios`" (`c11_rede.rs:1661`). |
| 10 | Escudo L7/L4 (`desligado`/`observar`/`ligado`) | **N** | PUT em `c11_rede.rs:1494`; tela `n4t-rede.js:427-428`; domínio `bloqueios_e_escudos.rs:1639` (`EscudoL7`), `:1746` (`ConfigEscudoL4`) | O seletor grava (com Nível 3 para `ligado`), mas não há contador nem bloqueio automático. |
| 11 | Bloqueio de camada 4 | C (`409 rede.gestao_somente_leitura` / `501`) | `c11_rede.rs:1762-1765` | Correto por caderno (`C11-14.3`). |
| 12 | Ajudante: transporte UDS, `SO_PEERCRED`, quadro tipado | B | `crates/ajudante/src/servidor.rs:1-15`; unidade de referência `deploy/systemd/orquestrador-ajudante.service` | Só `CAP_NET_ADMIN`; não instalado na VPS de teste. |
| 13 | Ajudante: operações executadas | B (só leitura) | `crates/ajudante/src/registro.rs:107-121` | Só `rede_ler` (`estado`, `contadores`, `conexoes`, `exposicao`) e `isolamento_conferir{verificar}`. As outras 13 das 15 operações do protocolo (`crates/ajudante-fio/src/protocolo.rs:268-361`, entre elas `RedeAplicar`:340, `RedeConfirmar`:354, `BordaEnderecoGerir`:331, `ProxyWarpGerir`:312) respondem `nao_implementada`. |
| 14 | Ajudante: `rede_ler` | B | `crates/ajudante/src/rede_ler.rs:1-14`, `crates/ajudante/src/comando.rs:29-40` | `nft -j list` com argumentos fixos e `/proc/net/*`. Sem dono do soquete (unidade/contêiner) ainda. |
| 15 | Cliente do ajudante no `servico` | B (só consulta de estado) | `crates/servico/src/ajudante_cliente.rs:50-57`; uso único `crates/servico/src/c3_admin.rs:1137-1167` | `pedir_com_trilha` (`ajudante_cliente.rs:366`) **não tem chamador**: mesmo com o ajudante instalado, a C11 continua em `501`, porque `c11_rede.rs` nunca fala com ele. |
| 16 | IP do cliente atrás de proxy (`[cadernos.ip_cliente]`) | A | `crates/servico/src/seguranca.rs:1529-1565`, `:1661-1681` | Lista fechada de pares TCP confiáveis + **um** cabeçalho (`cf-connecting-ip`, `x-real-ip` ou `x-forwarded-for`). Vazia por padrão: vale o IP do soquete. |
| 17 | `ProxyConfiavel` (identidade assinada do proxy) | A | `crates/servico/src/config.rs:291-296`, `:383-392`; `crates/servico/src/autenticacao.rs:239-244` | **Não é** confiança em IP: é HMAC de uma chave de 32+ bytes para o proxy dizer quem é a pessoa. Só com os dois ouvintes no laço e só de par loopback. |
| 18 | Proxy por UDS com `SO_PEERCRED` (`C3-04.1`) | D no `servico` (domínio existe) | `crates/equipe/src/c3/middleware_e_ip.rs:92-160` (`ConfigProxyConfiavel`, `OrigemConexao::UdsProxy`); em TCP ignora `CF-Connecting-IP` e `Cf-Access-Jwt-Assertion` (`:190-200`) | O `servico` não escuta em UDS para proxy (`seguranca.rs:1534`: "O UDS do caderno fica para depois, junto do ajudante"). |
| 19 | P-36: fora do laço, TLS 1.3 obrigatório | A | `config.rs:375-381` | Os nós sempre em TLS com `export_keying_material` (canal M5). |
| 20 | Navegador interno: saída só por proxy anti-SSRF | B (unidades de referência) | `deploy/systemd/nucleo-navegador.service` (`IPAddressDeny=any`, `IPAddressAllow=127.0.1.7/32`), `deploy/systemd/nucleo-navegador-proxy.service:43-47` (nega privada, CGNAT, link-local/metadados, ULA…); guarda `crates/fundacao/src/ssrf.rs:1-15` | Desenho bom. Não instalado na VPS de teste. |
| 21 | Saída dos agentes (shell) | **D** | nenhuma ocorrência de `IPAddressDeny`/filtro de saída para o executor; só o ditado tem (`crates/arquivos-eventos/src/c5/terminal_e_ditado.rs:18`) | `C11-01.4` deixa "negar a saída para a máquina inteira" fora da v1, e nenhum caderno trata da saída **por agente**. |
| 22 | Transporte `cloudflared access` para servidores SSH remotos | A (código) | `crates/servidores/src/transporte.rs:6`, `:41-63` (binário pinado `/usr/local/bin/cloudflared`) | Única integração Cloudflare em código hoje. |
| 23 | Recusa de domínio compartilhado como domínio próprio (inclui `trycloudflare.com`, `r2.dev`, `workers.dev`, `ts.net`) | A | `crates/subir/src/c4/dominios_e_proxy.rs:290-313` | Bom: impede publicar o portal num sufixo de terceiros. |
| 24 | Receitas `borda_tls_tunel` e `firewall_base` | C (domínio) | `crates/nucleo-redesenho/src/atualizacao_p11/receitas_endereco.rs:42-56`; `firewall_e_emergencia.rs:1322`, `:1375` | Dependem das operações 6, 11, 13 e 14 do ajudante. |
| 25 | Troca de endereço com volta automática (`C8-18`) | C | `protocolo.rs:331` (`BordaEnderecoGerir`) | Coberta pela frente "rotas faltantes" (item 2). |
| 26 | Cópia cifrada em R2 | D (só domínio) | `crates/equipe/src/c3/backup_r2.rs:1-7`; `GET /api/v1/config/backup` lê config e histórico (`c3_admin.rs:15`) | Não há cliente S3/R2 que envie. |
| 27 | Validação do JWT do Cloudflare Access | D | — | O cabeçalho é ignorado de propósito (`middleware_e_ip.rs:191`). |
| 28 | Turnstile, API da Cloudflare (túnel, DNS, Access, WAF) | D | — | Nenhuma chamada a `api.cloudflare.com` no código. |
| 29 | Webhooks de entrada | A | `crates/servico/src/c6_agenda.rs:132` (auth própria da fonte, HMAC ±300 s, ≤ 64 KiB, dedup); IP em `nucleo_rotas_api.rs:1947-1955` | Usa `ip_do_cliente`; sem proxy confiável, o teto por IP é o do par (o proxy local inteiro conta como um IP). |

**Implementações nulas em produção nos caminhos de rede (para tratar antes de vender "firewall de
ponta"):** itens 4, 5, 9 e 10. O 9 é o mais grave: a tela deixa o administrador "bloquear" um
endereço, responde sucesso e nada bloqueia. Recomendação: até a fatia R1 entrar, a resposta e a
tela dizem "gravado, ainda não aplicado" (mesmo padrão já usado para limites em `n4t-rede.js:510`).

---

## 2. Modelo de ameaça curto

Instalação típica: VPS única, tela na internet, `servico` em `127.0.0.1` atrás de uma borda
(proxy local, túnel ou ambos), nós e PCs pareados, apps e publicados com domínio próprio, webhooks
de entrada, agentes com shell e navegador interno que saem para a internet.

| Ameaça | Por onde | Camada que cobre | Estado |
|---|---|---|---|
| Varredura e força bruta em porta aberta (SSH, painel esquecido, contêiner) | Entrada direta na VPS | Firewall local: negar entrada, só borda e emergência (`C11-16`..`C11-20`); exposição + alerta (`C11-32`..`C11-34`); escudo L4 (`C11-25`) | Especificado; executor e coletor faltam (itens 5, 7, 13). |
| Contêiner publicado em `0.0.0.0` passando por cima do UFW | DNAT antes do gancho de entrada | `exposto_por_conteiner` + `drop` antes do NAT (`C11-32.2`, `C11-33`) | Idem. |
| Ataque à tela/login (credenciais, enumeração, abuso de API) | HTTPS pela borda | Borda: Access na frente (opcional), WAF, limite de taxa; servidor: login, 2FA, Nível 3, teto por IP (`seguranca.rs`), escudo L7 (`C11-24`) | Teto por IP existe; escudo L7 nulo (item 10); Access/WAF não existem. |
| Origem acessada direto, pulando a borda | IP público da VPS em 443 | Túnel (nenhuma porta aberta) **ou** firewall só para faixas da Cloudflare + Authenticated Origin Pulls | Não existe como verificação de produto. |
| Cabeçalho de IP forjado (`CF-Connecting-IP`, `X-Forwarded-For`) | Qualquer cliente que alcance o `servico` sem passar pela borda | Lista de pares confiáveis (`seguranca.rs:1529`). **Risco residual:** com `127.0.0.1` na lista, qualquer processo local (inclusive o shell de um agente) forja o cabeçalho. | Mitigação: UDS com `SO_PEERCRED` (item 18) e saída dos agentes sem laço (seção 3.2). |
| Webhook falso ou repetido | Rota pública | Auth própria da fonte, HMAC com janela, dedup, ≤ 64 KiB (`c6_agenda.rs:132`); na borda, hostname sem Access e com limite de taxa | Servidor ok; borda não existe. |
| Nó/PC pareado comprometido ou falso | Canal dos nós | TLS 1.3 + `export_keying_material` (M5), pareamento com Nível 3; na borda, túnel TCP com Access (token de serviço) em vez de porta aberta | Canal ok; borda não existe. |
| Agente (shell) ou navegador interno alcançando o que não devia (SSRF): `127.0.0.1` (API do `servico`, bancos de apps, painel do Docker), rede privada do provedor, metadados de nuvem `169.254.169.254` | Saída da própria VPS | Navegador: proxy anti-SSRF + `IPAddressDeny` (item 20). Agente: **nada** (item 21). | Lacuna principal do lado de dentro. |
| Agente vazando dado para fora | Saída para a internet | Lista de saída por área (opcional), contagem por unidade/pessoa (`C11-07`), WARP para sites que barram a VPS (`C7-13`) | Lista não existe; contagem nula. |
| Token da API da Cloudflare roubado | Cofre, memória, registro | Escopo mínimo, conta/zona única, IP de origem restrito no próprio token, validade, rotação, nunca no repositório nem no registro | Não existe (seção 4.3). |
| Administrador trancado do lado de fora por regra errada | Mudança de firewall | Duas fases com prova de acesso no kernel e volta automática do vigia do ajudante (`C11-19`) | Domínio pronto; executor falta. |
| Ataque volumétrico | Rede | Fora do produto: provedor e borda externa (`C11-01.4`). Com Cloudflare na frente e origem fechada, absorvido lá. | Por desenho. |

O que cada camada cobre, em uma linha: **borda** (Cloudflare ou outra) decide quem chega à porta;
**firewall local** garante que só a borda e a emergência cheguem; **servidor** decide quem é quem
e o que pode (login, papéis, Nível 3, L7); **saída** decide o que a própria máquina e os agentes
alcançam.

---

## 3. Firewall local

Tudo o que mexe em nft, UFW, `tc` ou systemd passa pelo ajudante, como documento tipado,
auditado em `ajudante_operacoes`, com retrato e volta (`C11-06`, `C11-19`). **Sem ajudante:**
leitura sem privilégio (interfaces, `/proc/net/*`, configuração do `servico`) e orientação
(texto com o que fazer à mão), nunca escrita.

### 3.1 Entrada (política padrão)

Já especificado e mantido como está:

- **Negar entrada; só entram a borda e a porta de emergência.** Base sem gestor: receita
 `firewall_base` (UFW ligado, entrada negada, saída liberada, roteamento negado; `C11-20`). Base
 com UFW: regras `orq:<id>`. O núcleo nunca esvazia regra de terceiros (`C11-04`).
- **Serviços internos só em `127.0.0.1`.** O `servico` já recusa subir fora do laço sem TLS
 (`config.rs:375`). O que falta é **verificar** os outros (apps, publicados, contêineres): é o
 coletor de exposição (fatia R2) que acusa `exposto` e `exposto_por_conteiner`.
- **Com túnel** (Cloudflare Tunnel ou outro de saída), a política recomendada fica: entrada
 **nenhuma** além da emergência (SSH), restrita às origens do administrador quando ele quiser.
 **Com proxy na borda sem túnel** (DNS laranja da Cloudflare apontando para o IP da VPS), 443 só
 para as faixas publicadas da Cloudflare (lista em `https://www.cloudflare.com/ips-v4` e
 `ips-v6`, atualizada pelo `servico` e levada ao ajudante como conjunto de origens da porta) +
 Authenticated Origin Pulls no proxy local.

### 3.2 Saída dos agentes e do navegador interno (novo)

Proposta de emenda ao `C11` (`C11-01.4` só exclui negar a saída **da máquina inteira**; aqui é por
processo de agente).

- **Alvo:** os processos de agente (motor e executor das pessoas) e tudo o que eles abrem.
 Identificação, nesta ordem de preferência: (1) a fatia systemd dos agentes (cgroup), com
 `IPAddressDeny=`/`IPAddressAllow=` na fatia, como já se faz no navegador; (2) `nft` com
 `socket cgroupv2` ou `meta skuid` dos usuários do SO de cada pessoa (`C3`, confinamento por
 pessoa), na tabela própria `inet orq_rede`, cadeia de saída. A (1) não toca em nft e é a mesma
 técnica já revisada para o navegador; a (2) só se a (1) não cobrir processos fora da fatia.
- **Padrão (ligado em base com ajudante):** negar laço (`127.0.0.0/8`, `::1`), exceto as portas
 que o motor precisa para falar com o `servico` (a medir; o ideal é UDS, que não passa por IP);
 negar rede privada (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `fc00::/7`), link-local e
 metadados de nuvem (`169.254.0.0/16`, inclui `169.254.169.254`; `fe80::/10`; `fd00:ec2::254`),
 e os IPs públicos da própria VPS (para não voltar pela porta da frente). Mesma lista de
 `nucleo-navegador-proxy.service:45`, que já é revisada.
- **Lista de saída por área (opcional, desligada):** filtro de IP não resolve "só estes
 domínios". Quando ligada, a área sai só pelo proxy de saída (o mesmo binário anti-SSRF do
 navegador, `--escuta` próprio por área) com lista de domínios, e o cgroup da área só alcança o
 IP do proxy. DNS do agente resolve pelo proxy (sem DNS direto).
- **Resolvedor:** com `systemd-resolved` em `127.0.0.53`, o laço negado quebra DNS; a exceção é
 explícita, como no `10-resolvedor-dns.conf.exemplo` do proxy.
- **Navegador interno:** mantém o desenho de `deploy/systemd/nucleo-navegador*.service`; WARP
 continua como rota de saída por domínio (`C7-13`).

### 3.3 Isolamento por área/usuário do SO

Já é do `C3` (usuário Linux por pessoa, grupo POSIX por área, `hidepid=2`, `isolamento_conferir`).
Rede acrescenta só a saída (3.2) e a contagem por unidade/pessoa (`C11-07`).

### 3.4 Limites de banda

`C11-27`..`C11-31` (HTB + fq_codel, classe `interativo` com piso de 2 Mbit/s, tetos e cotas por
item). Nada a acrescentar; depende de `rede_aplicar` no ajudante.

### 3.5 Visão do que está exposto e alerta

- **Sem ajudante (vale hoje):** o `servico` lê `/proc/net/{tcp,tcp6,udp,udp6}` sem privilégio,
 classifica escuta em laço/endereço/todas e grava a auditoria (`registrar_auditoria_exposicao`,
 `repositorio.rs:7969`) a cada 15 min e sob demanda (1 por minuto). Sem o dono do soquete e sem
 saber se o firewall filtra, a classificação sai como `escuta_fora_do_laco` (honesto) em vez de
 `exposto`. Item novo gera aviso alto, deduplicado (`C11-34`).
- **Com ajudante:** `rede_ler{exposicao}` completa dono e situação (`exposto`/`filtrado`).
- **Visão de borda:** a mesma tela mostra "por onde se entra": borda declarada (seção 5), se a
 origem está fechada (nenhuma escuta fora do laço além da emergência, ou 443 só para faixas da
 borda), e o resultado do diagnóstico de borda.

### 3.6 Aplicar sem trancar quem administra

Já especificado em `C11-19`, e é o que o pedido descreve: Fase 1 aplica e arma o vigia **dentro do
ajudante** (prazo 30..180 s, padrão 90), Fase 2 é um pedido novo da pessoa pelo caminho normal; a
prova de acesso marca a conexão no kernel (`ct mark`, bits 16..31) e o ajudante só desarma se a
origem do pedido estiver entre as provas. Sem confirmação, volta ao retrato, inclusive depois de
religar a máquina (`C11-19.5`). Nada a mudar; falta o executor (operações 13 e 14).

Ponto que a Cloudflare muda: **com túnel, a origem do pedido de confirmação é o `cloudflared`
local** (laço), que o ajudante recusa como prova (`C11-19.3`). Consequência de desenho: alteração
que exige prova (`emergencia`, `gestao`, `receita_firewall`) só confirma quando a prova chega por
caminho direto (a porta de emergência, que é exatamente o que se quer provar). A tela tem de dizer
isso ("confirme pelo endereço direto ou pelo SSH"), não esconder. Alterações sem prova confirmam
normalmente pelo túnel.

---

## 4. Cloudflare como borda preferida

Princípios: (1) a Cloudflare é a **primeira implementação** da interface de borda (seção 5), não
uma dependência; (2) o produto funciona **sem token** (modo orientar: mostra o que fazer no painel
e valida o resultado de fora); (3) com token, configura por API, sempre com **plano mostrado antes
e confirmação**, e nada é destrutivo sem Nível 3; (4) a chamada à API sai do `servico`, só para
`api.cloudflare.com`, pela guarda SSRF com host fixo; instalar o `cloudflared` e a unidade é do
ajudante (operações 6 e 11, receita `borda_tls_tunel`).

Nomes de recursos e permissões conferidos na documentação oficial (developers.cloudflare.com,
08/12/2026). Preço: só onde a documentação diz; o resto está como "conferir".

### 4.1 Serviço a serviço

| Serviço | O que o produto faz | O que ganha | Plano/custo | Risco e cuidado |
|---|---|---|---|---|
| **Tunnel** (`cloudflared`) | Com token: cria o túnel nomeado, grava o token **do conector** em arquivo `root:root 0600` lido pela unidade, cria o CNAME com proxy para cada nome (portal, apps, publicados, webhooks). Sem token: orienta e valida (o nome responde a prova `/.well-known/orquestrador-ensaio/` de `C8-18`). Instalação do binário e da unidade pelo ajudante. Origem do túnel: **UDS do `servico`** (ver 4.2), não `127.0.0.1:porta`. | Nenhuma porta de entrada aberta; IP da VPS fora do DNS. | Gratuito (conferir limites atuais de túneis por conta). | Token do conector dá a quem o tiver o poder de servir aquele nome: arquivo root, nunca no `nucleo.db` nem no registro; rotação por "recriar conector". |
| **Access / Zero Trust** na frente da tela e dos apps | Com token: cria a aplicação Access por nome, com política (e-mails ou grupo do provedor de identidade) e grava o **AUD** no `servico`. Servidor **valida o JWT** `Cf-Access-Jwt-Assertion`: chaves em `https://<equipe>.cloudflareaccess.com/cdn-cgi/access/certs` (cache, renovação, rotação de chave), RS256, `iss` = domínio da equipe, `aud` = AUD da aplicação, `exp`/`nbf`. Modos: `desligado`, `observar` (registra e conta), `exigir` (`403 borda.acesso_negado` sem JWT válido; 401 confundiria a tela com falta de login). **Não substitui o login** do produto: é um portão a mais. Isenções explícitas: webhooks, `/.well-known/*`, rotas da extensão Chrome com credencial própria, canal dos nós, `/saude`, `/interno/*` e o host de apps e publicados. | Tela invisível para a internet; 2FA do provedor de identidade antes de chegar ao login. | Plano gratuito do Zero Trust existe (conferir limite atual de usuários). | Validar só a presença do cabeçalho é inútil: tem de validar a assinatura. Sem origem fechada, quem fala direto com a origem omite o cabeçalho; por isso `exigir` só liga com túnel ou origem fechada (diagnóstico da seção 5). |
| **WAF (regras personalizadas)** | Com token: mantém um conjunto pequeno de regras nomeadas `orq-*` (bloquear caminhos administrativos de fora do Access, país opcional, métodos). Nunca apaga regra que não seja `orq-*`. Sem token: mostra a expressão para colar. | Filtro antes da origem; complementa o escudo L7. | Free: 5 regras, sem regex; Pro: 20; Business: 100 (documentação oficial). Regras gerenciadas: conferir plano. | Regra errada derruba o acesso; aplicar com plano mostrado e desfazer guardado. |
| **Limite de taxa** | Com token: 1 regra no Free (login e criação de conta). | Corta força bruta antes da origem. | Free: 1 regra, contagem por IP, período de 10 s, mitigação de 10 s; Pro: 2 regras, até 1 min/1 h (documentação oficial). | Baixo. O teto por IP do servidor continua valendo. |
| **Turnstile** | Opcional no login, na página de publicado com senha e em formulários públicos de apps: servidor valida em `POST https://challenges.cloudflare.com/turnstile/v0/siteverify` com `secret`, `response`, `remoteip`, conferindo `hostname` e `action`. Chave secreta no cofre. | Menos robô no login sem captcha chato. | Conferir (há plano gratuito). | Saída do `servico` para `challenges.cloudflare.com`: adicionar ao host fixo. Falha da Cloudflare não pode trancar o administrador: modo "degradar para teto por IP". |
| **DNS** | Com token: só os registros que o produto criou (CNAME do túnel, marcados no comentário do registro como `orq:<instalacao_id>`). | Troca de endereço sem passo manual (`C8-18`). | Gratuito. | `DNS Edit` na zona permite sequestrar a zona inteira: token restrito a **uma** zona. |
| **Certificado de origem + Authenticated Origin Pulls** | Só no modo "proxy sem túnel": orienta a emitir certificado de origem e ligar AOP; o proxy local (Caddy/Nginx da receita) exige o certificado de cliente da Cloudflare. Recomendar AOP **por zona** ou **por nome** (o global usa certificado compartilhado entre todas as contas da Cloudflare, o que prova "veio da Cloudflare", não "veio da **minha** zona"). | Origem só aceita conexões vindas da Cloudflare. | AOP em todos os planos (documentação oficial). Certificado de origem: conferir. | Com túnel, desnecessário. |
| **Zero Trust para os nós** (em vez de porta aberta) | Nó fala com a base por túnel TCP transparente (`cloudflared access tcp`, já previsto em `C8-17` e já usado pelos servidores SSH, `transporte.rs:6`), autenticado por **token de serviço do Access**. O TLS do canal M5 continua de ponta a ponta (o túnel não termina TLS; `export_keying_material` preservado). Alternativa: WARP/rede privada (conferir). | Porta dos nós fechada na VPS. | Conferir. | Token de serviço por nó, revogável junto com o pareamento. |
| **R2 para cópias** | Destino da cópia cifrada já desenhada em `backup_r2.rs` (AES-256-GCM por artefato, antes de sair). Credencial S3 do R2 **separada** do token da zona, restrita a um balde. | Cópia fora da VPS barata e sem tarifa de saída. | Conferir (há faixa gratuita; acima dela, por GB e por operação). | A cifra é no cliente: a Cloudflare nunca vê o conteúdo. Pertence à frente de cópia; aqui só a credencial e o destino. |
| **E-mail/alertas** | Notificações da Cloudflare (túnel caiu, ataque) apontando para o webhook de entrada do produto, que vira aviso (`C6-16`). Email Routing só como orientação. | Saber pelo sino que a borda caiu. | Conferir. | Webhook com segredo próprio (auth da fonte, já existe). |
| **WARP** (saída) | Já existe como rota de saída por domínio do navegador (`C7-13`, `crates/navegadores/src/c7/obscura_warp.rs`). | — | Gratuito (conferir). | Fora deste documento. |

### 4.2 Como o servidor confia no proxy (e como isso se liga à Cloudflare)

Hoje há três mecanismos diferentes, e é fácil confundir:

1. **`[cadernos.ip_cliente]`** (`seguranca.rs:1529-1565`): quem é o IP do cliente. Lê **um**
 cabeçalho escolhido, e só quando o par TCP está na lista fechada `proxies_confiaveis`. Vazia por
 padrão.
2. **`proxy_confiavel`** (`config.rs:291`, `autenticacao.rs:239`): quem é a **pessoa**, assinada por
 HMAC pelo proxy local. Só em par loopback e com os ouvintes no laço.
3. **`ConfigProxyConfiavel` com UDS e `SO_PEERCRED`** (`middleware_e_ip.rs:92-160`): a forma do
 caderno, em que só um `uid` conhecido pode falar pelo soquete do proxy. Domínio pronto, não
 ligado no `servico`.

`CF-Connecting-IP` só merece confiança se **as duas pontas** estiverem fechadas: (a) nada chega ao
`servico` a não ser pela borda e (b) a borda é quem põe o cabeçalho. Com o `cloudflared` falando
com `127.0.0.1:porta` e `127.0.0.1` na lista, (a) falha por dentro: o shell de um agente forja
o cabeçalho, escapa do teto por IP e do bloqueio L7 e passa por "endereço de administrador" nas
proteções dinâmicas. Desenho:

- **Túnel → UDS:** o `servico` escuta um soquete de proxy `0660` com o grupo do `cloudflared` (e do
 proxy local, se houver), confere `SO_PEERCRED` contra `uids_proxy_confiavel` e **só nesse soquete**
 lê `CF-Connecting-IP`. No TCP, continua ignorando (como o `C3-04.1` manda). O `cloudflared` aceita
 serviço `unix:<caminho>` na regra de entrada (conferir na versão pinada).
- **Proxy sem túnel:** o proxy local (Caddy/Nginx) fala com o `servico` pelo mesmo UDS e é ele que
 só aceita 443 com AOP e só das faixas da Cloudflare; o cabeçalho escolhido é o que ele repassa.
- **Enquanto não houver UDS:** o diagnóstico de borda acusa "IP encaminhado confiado a partir do
 laço" como aviso, e a saída dos agentes sem laço (3.2) fecha a forja por dentro.
- **JWT do Access** não depende disso: é assinado, então vale venha de onde vier; mas só o
 `exigir` com origem fechada impede quem pule a borda.

### 4.3 Token da API da Cloudflare (segredo crítico)

- **Dois tokens, por padrão:** `configurar` (usado na montagem e em mudanças; o produto sugere
 revogar depois) e, se a pessoa quiser diagnóstico contínuo, `ler` (somente leitura). Escopo
 mínimo do `configurar`, conferido na documentação oficial:
 - Conta · **Cloudflare Tunnel** · Edit
 - Conta · **Access: Apps and Policies** · Edit (nome no painel; a tabela de permissões lista
 "Write")
 - Zona · **DNS** · Edit e Zona · **Zone** · Read (só a zona escolhida)
 - Zona · **Zone WAF** · Edit (só se a pessoa ligar WAF/limite de taxa pelo produto)
 - Turnstile e R2: permissões próprias, em token separado (conferir nomes atuais)
- **Restrições do próprio token:** recurso limitado a uma conta e a uma zona; filtro de IP do
 cliente com o IP de saída da VPS; data de validade.
- **Guarda:** só no cofre da frente do cofre (`docs/cofre-e-modo-codigo.md`, migração `076`); o
 cliente da API recebe o token por uma fonte injetada e não tem armazenamento próprio. Entrada pela tela com `pedir_chave`/campo
 próprio; nunca em `servico.toml`, `nucleo.db`, repositório, registro, mensagem de erro nem
 contexto de agente. O agente **não** recebe o token: pede a operação ao `servico`, que é quem
 chama a API.
- **Conferência na entrada:** antes de guardar, o `servico` verifica o token
 (`GET /user/tokens/verify`; não conferido na leitura de 2026-12-08) e lista o que ele
 alcança (`GET /zones`, `GET /accounts`); token com poder além do necessário (por exemplo, todas as zonas ou edição de membros)
 é recusado com explicação.
- **Rotação:** aviso 14 dias antes da validade; "trocar token" sem perder configuração; se a
 verificação falhar, a borda continua funcionando (o túnel não depende do token da API) e o
 sino avisa.

---

## 5. Sem amarrar: interface de borda

Uma "borda" é qualquer coisa que entrega pedidos HTTPS ao `servico` e, opcionalmente, o túnel dos
nós. Tipos, guardados em `borda_config.tipo`:

| Tipo | Entrada | Como o IP do cliente chega | Origem fechada quando |
|---|---|---|---|
| `cloudflare_tunel` (padrão recomendado) | `cloudflared` → UDS | `CF-Connecting-IP` no UDS | Nenhuma escuta fora do laço além da emergência |
| `cloudflare_proxy` | DNS com proxy → 443 na VPS → proxy local → UDS | `CF-Connecting-IP` repassado pelo proxy local | 443 só para faixas da Cloudflare + AOP |
| `proxy_proprio` (Caddy/Nginx, outra CDN) | 443 → proxy local → UDS | cabeçalho escolhido em `[cadernos.ip_cliente]` | O que o administrador declarar; o produto só confere escutas |
| `tailscale` / VPN | Rede privada | IP do par (sem cabeçalho) | Escuta só na interface da VPN |
| `nenhuma` (só laço, ou TLS direto P-36) | Direto | IP do par | — |

Contrato (traço `Borda` no `servico`, implementações puras + adaptador de API):

- `diagnosticar -> Diagnostico`: sem efeito; lê a configuração do `servico`, a última auditoria
 de exposição e, se houver token `ler`, o estado na Cloudflare. Sai uma lista de itens com
 `ok/aviso/erro` e o texto do que fazer (é o "modo orientar").
- `planejar(objetivo) -> Plano`: lista de mudanças externas (criar túnel, CNAME, aplicação Access,
 regra WAF) e locais (receita, UDS, firewall), sem efeito.
- `aplicar(plano, confirmacao)`: só para os tipos com API (`cloudflare_*`); grava em
 `borda_mudancas` o que fez e como desfazer; cada passo idempotente.
- `desfazer(mudanca_id)`.

Os tipos sem API só implementam `diagnosticar` e `planejar` (o plano vira texto para seguir à mão).

---

## 6. Fatias

Ordem pensada para entregar valor sem ajudante primeiro. Toda fatia que mexe em rede se testa em
**namespace de rede descartável** (`unshare --user --net` ou `ip netns` dentro de contêiner de
teste), nunca na rede da máquina; se a VPS de teste negar namespace de usuário sem privilégio,
roda no contêiner de prova já usado pelo ajudante (`scripts/ajudante-prova-conteiner.sh`, citado em
`deploy/systemd/orquestrador-ajudante.service`).

| Fatia | O que entra | Critério verificável | Testes | Migração | Depende de |
|---|---|---|---|---|---|
| **R0** honestidade | Resposta de bloqueio L7 e escudos diz `aplicado: false` e a tela mostra "gravado, ainda não aplicado" até R1 | Criar bloqueio devolve o campo; tela mostra o aviso | Integração HTTP + teste de tela existente | 0 | — |
| **R1** filtro L7 real | `IndiceBloqueiosL7` carregado de `rede_bloqueios` na subida e recarregado em ≤ 2 s após mudança; consultado com `ip_do_cliente` antes da cadeia `C8-04` nos hosts do portal, apps e publicados; `EscudoL7` em `observar`/`ligado` contando 401/403/404/429 sem credencial, nunca bloqueando proteções | `TC11` de L7: origem bloqueada → `403 rede.origem_bloqueada` em ≤ 2 s; pedido autenticado não conta; IP protegido nunca bloqueado | Integração HTTP com IP de cada rajada vindo de um proxy confiável de teste (`[cadernos.ip_cliente]`), não de cabeçalho cru | 0 | — |
| **R2** coletor sem privilégio | Contagem por interface (`/proc/net/dev`) em baldes de minuto (`registrar_amostras_balde`); auditoria de exposição por `/proc/net/*` (`registrar_auditoria_exposicao`), a cada 15 min e no `POST verificar` (sai do `501` quando não há ajudante, com `escuta_fora_do_laco`); aviso de exposição nova | `rede/uso` com série não vazia; abrir um ouvinte em `0.0.0.0` num namespace gera item novo e aviso deduplicado | Unidade com raiz `/proc` falsa (mesmo padrão de `Ambiente.raiz_proc` do ajudante); namespace para o ouvinte | 0 | — |
| **R3** UDS do proxy | `servico` escuta UDS de proxy, confere `SO_PEERCRED` (`middleware_e_ip.rs`), lê o cabeçalho só ali; diagnóstico acusa "cabeçalho confiado a partir do laço" | Cabeçalho forjado por TCP ignorado; pelo UDS com `uid` certo aceito; `uid` errado fecha sem ler | Integração com dois processos/uids em contêiner de teste | 0 (config TOML) | — |
| **R4** JWT do Access | `[cadernos.borda.access]` (domínio da equipe, AUDs, modo); chaves pela guarda SSRF com cache e rotação; RS256, `iss`, `aud`, `exp`/`nbf`; isenções fixas | JWT válido passa; assinatura, `aud`, `iss` ou validade errados → 403 em `exigir` e registro em `observar`; troca de chave sem queda | Servidor de chaves falso injetado; amostras de JWT já assinadas, só as chaves públicas no repositório | 0 (config TOML) | R3 recomendado |
| **R5** interface de borda + diagnóstico | Traço `Borda`, tipos da seção 5, `diagnosticar`/`planejar` para todos; tela "Borda" dentro de Rede | Cada tipo devolve diagnóstico com itens; sem token, o plano vira passo a passo | Unidade pura por tipo; tela | **1** (`borda_config`, `borda_mudancas`) | R2 |
| **R6** cliente da API da Cloudflare | Host fixo `api.cloudflare.com`, token do cofre, verificação de escopo na entrada, `aplicar`/`desfazer` de túnel, CNAME, aplicação Access, regra WAF e de limite; tudo com plano e confirmação | Contra servidor falso local: plano idempotente (2ª vez = sem mudança), recusa de token largo, nada de token em registro | Servidor HTTP falso com respostas gravadas da documentação; varredura do registro por padrão de token | 0 | — (o registro do que foi feito vai para as tabelas da R5) |
| **R7** saída dos agentes | Política de saída (laço, privada, metadados, IP próprio) aplicada na fatia dos agentes pelo ajudante, com retrato e volta; lista por área via proxy de saída | No namespace: processo na fatia não alcança `127.0.0.1:<porta de teste>`, `10.x` nem `169.254.169.254`; alcança um IP público de teste; motor continua falando com o `servico` | Namespace + cgroup de teste | **1** (`rede_saida_areas`: área, modo, domínios) | ajudante com escrita (operação 13 ou drop-in de fatia) |
| **R8** borda pelo ajudante | Receita `borda_tls_tunel` com `cloudflared` pinado, token do conector em arquivo root `0600`, origem `unix:` | Pós-verificação da receita (`C8-17`) verde em contêiner de prova | Contêiner de prova | 0 | Operações 6 e 11 do ajudante |
| **R9** Turnstile | Validação no login e em publicado com senha, opcional | Token inválido → recusa; Cloudflare fora do ar → degrada para teto por IP | Servidor `siteverify` falso | 0 | R6 (chave no cofre) |

Fora destas fatias, e de outras frentes: executor de escrita do ajudante para `rede_aplicar` e
`rede_confirmar` (operações 13 e 14, o que destrava os itens 6, 7, 8 e 11; é a "C1" do ajudante),
cliente R2 da cópia, troca de endereço (`C8-18`, frente "rotas faltantes"), instalador `--borda`
(frente "multi-instalação").

**Migrações: 2**: **`101`** (R5, `borda_config` e `borda_mudancas`; era a `079` do desenho, mas
produção já passou da 094 e o executor só aplica versão maior que `user_version`; entra logo
depois da 100 e antes das reservas, na 102) e uma para a R7 (`rede_saida_areas`), com número a
pedir ao a coordenação. R0 a R4 e R6
não pedem migração: usam `rede_bloqueios`/`rede_config` (`051`), `rede_amostras_*`,
`rede_auditoria_exposicao` e configuração TOML. A forma de cada migração nova passa pela guarda de
`banco.rs` (`guardar_forma_migracao`, `listas_oficiais`). As duas só criam objetos: tabela, índice e
gatilho com `CREATE … IF NOT EXISTS` (e a linha única com `INSERT OR IGNORE`), para que um banco já na
forma delas com `user_version` rebaixado reaplique sem erro; cada uma sobe também a lista fixa de
`migracao_cadernos.rs`, o `INVENTARIO_TABELAS`, as contagens de `unidade_e_seguranca.rs` e a
sentinela.

---

## 7. Decisões tomadas pelo padrão (para o Leo revisar)

1. **Access substitui o login do produto?** Padrão: **não**. Access é portão a mais (modo
 `observar` primeiro, `exigir` só com origem fechada); login, 2FA e Nível 3 continuam.
 Casar o e-mail do JWT com a conta fica para depois.
2. **Configurar a Cloudflare por API ou só orientar?** Padrão: orientar sempre; configurar por API
 só quando a pessoa der um token `configurar` de escopo mínimo, com plano mostrado e
 confirmação, e sugerir revogar depois.
3. **Saída dos agentes bloqueada por padrão?** Padrão: **sim** em base com ajudante (laço, rede
 privada, metadados e IP próprio negados); lista de domínios por área desligada.
4. **Nós: porta aberta ou túnel?** Padrão: túnel TCP com token de serviço do Access quando a borda
 for Cloudflare; porta TLS direta restrita às origens dos nós nas outras bordas.
5. **Plano pago?** Padrão: tudo desenhado para funcionar no Free; Pro aparece só como "ganha
 mais regras e períodos maiores".
6. **Webhooks atrás do Access?** Padrão: não; nome próprio sem Access (a fonte não tem login), com
 limite de taxa na borda e a autenticação da fonte no servidor.
7. **Confirmação de alteração com túnel:** padrão: a que exige prova de acesso só confirma pelo
 caminho direto (SSH/emergência); a tela explica isso.
8. **Tipo de borda padrão na instalação nova:** `cloudflare_tunel` quando houver domínio na
 Cloudflare; senão `nenhuma` (só laço) com orientação.

## 8. Perguntas abertas para o Leo (com recomendação e o que vale enquanto não responde)

| # | Pergunta | Recomendação | Vale até a resposta |
|---|---|---|---|
| 1 | O Access deve, no futuro, **logar** a pessoa (casar e-mail do JWT com a conta e pular a senha)? | Só com 2FA do provedor de identidade obrigatório e Nível 3 continuando no produto | Portão a mais, sem login automático |
| 2 | Aceita que o produto guarde um token da Cloudflare com poder de editar DNS da zona? | Sim, restrito a uma zona, com validade e IP de origem, e sugestão de revogar após montar | Só modo orientar até a pessoa colar o token |
| 3 | Bloquear a saída dos agentes para rede privada e laço pode quebrar fluxo que hoje funciona (agente acessando banco de app local, Docker local). Liga por padrão? | Sim, com exceção por área declarada na tela | Ligado em instalação nova; desligado em instalação que atualiza, com aviso |
| 4 | Lista de saída por domínio por área vale o custo (proxy por área)? | Só se houver cliente pedindo; o padrão de 3.2 já fecha o grosso | Desligada |
| 5 | Pagar Pro em alguma instalação sua para ganhar regras de limite de taxa melhores? | Não precisa para a v1 | Free |
| 6 | Os nós devem poder usar só a Cloudflare (sem porta própria)? | Sim como opção, não como única | Porta TLS direta continua |

---

## 9. Situação (atualizada em 08/12/2026)

Ramo `feat/nucleo-rede-cloudflare-20261208`, um commit por fatia. Nada aqui foi rodado com
`cargo` (o build e os testes são da rodada no PC); cada módulo novo foi tipado com `rustc` contra
as dependências já compiladas, e `gate-p10`, `validar-esquema-api-v1` e `portal-n1b` passaram.

| Fatia | Estado | Onde |
|---|---|---|
| R0 honestidade | Feita | `rede_aplicacao.rs`; campo `aplicacao` em toda mutação `2xx` de rede; tela diz "Gravado, ainda não aplicado" com o motivo |
| R1 filtro L7 | Feita | `rede_filtro_l7.rs`; relê `rede_bloqueios` a cada 1 s e na hora em que uma rota grava |
| R2 coletor | Feita | `rede_coletor.rs`; `POST rede/exposicao/verificar` saiu do `501` (até 1 por minuto); `firewall_conferido: false` até o ajudante ler o firewall |
| R3 soquete do proxy | Feita | `ouvinte.rs`, `seguranca.rs`; `[cadernos.ip_cliente] soquete_proxy` + `uids_proxy`. Laço na lista de proxies é **ignorado com aviso no registro**, não erro de configuração: quem atualiza com `127.0.0.1` na lista sobe, e o IP encaminhado pelo laço deixa de valer até o proxy passar ao soquete |
| R4 JWT do Access | Feita | `borda_access.rs`; `[cadernos.borda.access]` com `modo`, `equipe` (só o host), `aud`, `folga_s`. RS256 pelo verificador do `ring` que o `rustls` já traz (nenhuma crate nova) |
| R5 interface de borda | Feita | `borda.rs` (traço `Borda`, os 5 tipos, `diagnosticar`/`planejar` puros); migração `101` (`borda_config`, `borda_mudancas`); `GET /api/v1/rede/borda` e `PUT /api/v1/config/rede/borda` (só administrador, `versao_base`, `409 borda.versao_divergente`); aba Borda em Rede (`n4t-borda.js`). `token_api` fica `false` até a fonte do cofre (`084`) ser ligada: sem ela o plano é passo a passo e não há rota de aplicar |
| R6 cliente da API | Feita, só contra servidor falso | `borda_cloudflare.rs`; token pela fonte do cofre (`076`), plano idempotente, desfazer, token largo recusado |
| R7 saída por área / R8 borda pelo ajudante | Só desenho | Dependem do ajudante com escrita; nada do ajudante instala nem roda como root nesta VPS sem ok explícito do Leo. R7 leva uma migração (número a pedir) |
| R9 Turnstile | Feita, só contra servidor falso | `borda_turnstile.rs`; `[cadernos.borda.turnstile]` com `modo`, `chave_site`, `hostnames`; `siteverify` com `secret`, `response`, `remoteip`, conferindo `success`, `hostname` e `action` (`entrar`, `pub_senha`). Ligado em `POST /api/v1/sessao-web/entrar` (campo `turnstile`) e `POST /_nucleo/pub-senha` (`cf-turnstile-response` no formulário, `turnstile` no JSON), depois do teto por IP. Cloudflare fora, resposta fora do formato ou sem chave secreta → passa degradado com teto de 5 por minuto por IP (`429`); nunca tranca. `exigir` → `403 borda.turnstile_recusado`. **`exigir` é recusado na configuração** até a tela mostrar o desafio (precisa do script de `challenges.cloudflare.com` na CSP do login e da página de senha, que hoje é sem script: decisão do Leo). A chave secreta vem de fonte injetada (cofre `076`); sem ela, tudo degrada |
| Porta de `Host` | Feita | `c4_ponte::porta_do_host`, no início do filtro. Com `hospedagem_config` gravada (portal, apps e publicados): passam o host do portal, os hosts isolados (apps, publicados, prévias, domínio próprio liberado) e o loopback (`127.0.0.1`, `[::1]`, `localhost`); outro `Host` → `421 pedido.host_desconhecido`; `Host` ausente, repetido ou malformado → `400 pedido.host_invalido`. `[cadernos.borda] hosts_webhook = ["nucleo-hooks.exemplo.com"]` (vazio por padrão; vale com ou sem hospedagem): nesses hosts só `POST` em caminho que casa com `^/api/(orq/(webhooks/fontes/[a-z0-9][a-z0-9_-]*|webhooks/gatilho/[A-Za-z0-9_-]+|webhooks/rotinas/[A-Za-z0-9_-]+|eventos/externo)|v1/webhooks/[a-z0-9][a-z0-9_-]*)$` (o que o túnel leva ao `nucleo-hooks`); o resto → `404` sem nada do portal, e o portão do Access não se aplica nesses hosts. A porta vale no TCP e no soquete do proxy (mesmo roteador) e cobre o app inteiro por uma camada de fora em `montar_app` (`seguranca::porta_de_host`), inclusive `/api/orq/*`, que é mesclado depois do `seguranca::filtro` (num host isolado, `/api/orq/*` dá `404`); o canal dos nós não passa por ela. Host de webhook igual ou sob `apps.dominio_portal`/`apps.dominio_apps` do arquivo recusa a config no boot; colisão com a hospedagem gravada fica registrada no `ao_subir` e o host de webhook vence na borda. `Host` comparado sem porta, em minúsculas e sem ponto final |
| Hospedagem por caminho (dúvidas -) | Etapas 1 a 5 feitas (4 e 5: compatibilidade com os apps da Ratoeira) | `hospedagem_config.host_hospedagem` (migração 106; `NULL` = modo subdomínio, o padrão). `servico operar hospedagem configurar --modo caminho --portal <fqdn> --host <fqdn> [--mesmo-site-aceito] [--ensaiar]` (`c4_apps::configurar_hospedagem_pelo_operador` → `validar_hospedagem_por_caminho`): o host é distinto do portal, irmão no mesmo eTLD+1 só com `--mesmo-site-aceito`, nunca igual, pai ou filho do portal nem de um host de `hosts_webhook`; grava `dominio_apps`/`dominio_publicados` vazios e desliga a prévia isolada. Nesse modo nenhum subdomínio de app ou publicado vale (nem o `[apps]` do arquivo; domínio próprio liberado segue). No host por caminho, antes de autenticar e sem ler cookie (`c4_caminho`): `%2F`/`%2E`/`%5C`/`%00`, `\`, `//`, segmento `.`/`..` ou nome com maiúscula → `400 pedido.caminho_invalido`; `/` → `302` para `https://<portal>/`; `/_ratoeira/*` → ponte da Ratoeira (`c4_ponte_ratoeira`, etapa 4: `GET`/`HEAD /_ratoeira/app.js` dá o `window.ratoeira` próprio, sem chat; `/aviso`, `/conversas/*`, `/mcp`, `/entrar`, `/sair`, `/api/*` → `501 hospedagem.ponte_ratoeira_indisponivel`; o resto `404`); nome reservado (`_nucleo`, `_corppane`, `_ratoeira`, `api`, `.well-known`, `favicon.ico`, `robots.txt`) ou sem dono → `404`; `/<nome>` → `308` para `/<nome>/`; publicado `foto` público → servidor estático com a URI sem o prefixo; publicado `time` sem sessão → `303` para o lançador do portal; publicado com senha → `501 hospedagem.caminho_sessao_pendente`; app hospedado `no_ar` → proxy reverso (etapa 3, `c4_proxy_caminho`) para `127.0.0.1:<porta_local>` com a URI inteira (o prefixo fica, `RATOEIRA_BASE=/<nome>`): trava de mutação `C4-05.1` com a origem do host único; rota de `rotas_publicas` (caminho relativo ao app) sem sessão, sem identidade e sem cookie; o resto pede a sessão `__Secure-app_<nome>` do host e o acesso atual da pessoa (`C4-12`), e sem ela `GET`/`HEAD` → `303` para `https://<portal>/apps/<nome>/abrir`, o resto → `401`. Ao app vão `x-ratoeira-identidade` (etapa 4: formato do `APPS.md` da Ratoeira, `{email, nome, app: "/<nome>", papel, exp}` com HMAC-SHA256 do segredo do app e TTL 60 s; com `usuario` e `uid` quando a pessoa tem conta Linux no host, etapa 5: `auth_contas.usuario_so` e o `uid` do `/etc/passwd`, só ≥ 1000 e igual ao `uid_so` gravado; o `x-nucleo-identidade` não vai, porque há apps que dão `401` com os dois), `x-nucleo-ip-cliente` e `X-Forwarded-{Host,Proto,Prefix}`; nunca `x-nucleo-*`, `x-ratoeira-*` do cliente, `DPoP`, `Authorization` (fora o não-`Bearer` de webhook), `Forwarded`/`X-Forwarded-*`/`X-Real-IP` do cliente nem salto a salto; `Cookie` só com os nomes de `cookies_proprios`, nunca `__Host-*` (no host único seriam de todos os apps) nem sessão do núcleo. Da resposta saem os salto a salto; `Set-Cookie` com `Domain`, `__Host-*` ou nome do núcleo é descartado e o `Path` fica sempre dentro de `/<nome>/`; os cabeçalhos `RespostaNormal` (`C4-06.4`) entram, a CSP do núcleo somada à do app; `Cache-Control` do app só passa se já é privado (rota pública: o do app). App fora do ar → `404`; app sem resposta → `502 app.upstream_indisponivel` (`504` passado 60 s). Mesma origem para todos os apps do host: um app consegue ler o que outro app serve à mesma pessoa (limite do modo, aceito com `--mesmo-site-aceito`); o isolamento entre apps é o do subdomínio. Sessão por caminho (etapa 2): `POST /<nome>/_nucleo/entrar` (só `POST`, corpo até 4 KiB, `Origin` do portal ou do próprio host; outro `/<nome>/_nucleo/*` → `404`) consome o bilhete só se `alvo_slug` = `<nome>`, não embutido e de app ou publicado (senão `401`), e responde `303` para `/<nome><destino>` com `Set-Cookie: __Secure-app_<nome>=…` ou `__Secure-pub_<slug>=…; HttpOnly; Secure; SameSite=Lax; Path=/<nome>/` (publicado com `Max-Age`), sem `Domain`; o `__Host-` do portal não abre nada nesse host e o cookie de um nome não abre outro. Os lançadores do portal e o `url_troca` do bilhete apontam para `https://<host>/<nome>/_nucleo/entrar`; bilhete embutido no modo caminho → `400 hospedagem.embutido_indisponivel`. Nada do portal (HTML, API, `/saude`, WS, `/_nucleo/*`, `/api/orq/*`) responde nesse host. A lista de apps e o `publicado criar` dão `https://<host>/<nome>/`. WebSocket (etapa 4): só em app com `websocket` e `Origin` igual ao host único (`verificar_upgrade_websocket`, senão `403`), com sessão (sem ela `401`, nunca rota pública) e handshake RFC 6455 (`400 app.ws_handshake_invalido`); depois do `101` do app o túnel lê os dois lados como WebSocket (quadro e mensagem até 1 MiB, sem extensão negociada), cai na hora quando a sessão web do portal que abriu a do app é derrubada (saída, revogação do C3), reconfere sessão, app no ar e acesso a cada 30 s e fecha em 12 h. Aviso no contrato da Ratoeira (etapa 5): `POST /_ratoeira/aviso` só de processo desta máquina no laço (`RATOEIRA_URL=http://127.0.0.1:<porta>`; TCP de loopback, `Host` de loopback, sem cabeçalho de proxy), com `x-ratoeira-app` e `x-ratoeira-assinatura` (HMAC do corpo cru com o segredo do app), `em` em ±5 min e o mesmo corpo uma vez só, entregue como o `POST /api/v1/apps/{app}/avisos`; responde `{"avisados", "ignorados"}` por e-mail; pelo endereço público `404`, no host por caminho `501`. O que o compat cobre e o que não cobre: [`hospedagem-por-caminho-apps.md`](hospedagem-por-caminho-apps.md). Faltam (`501`): transporte `uds` (`hospedagem.caminho_transporte_pendente`), app manual (`apps_manuais`), publicado com senha e app embutido; publicado `aovivo`/`docker` por caminho dá `404` |

**Cliente HTTP de saída comum** (com a F8 das contas, §2.9 de `docs/contas-compartilhadas.md`, e o
`orq.http` do cofre): a base comum é a guarda SSRF (`ClienteHttpSsrf`, `nuvem_provedores.rs`),
que os três já usam ou citam: DNS conferido e fixado, lista de hosts, `https`, redirecionamento
bloqueado, cabeçalho do pedido montado em buffer `Zeroizing`, teto de resposta. Os clientes da
Cloudflare (R6) e do Turnstile (R9) são consumidores dela, não a base. Para servir aos três falta
na guarda, nesta ordem: (1) um tipo `Segredo` comum (`Zeroizing`, `Debug`/`Display` = `***`, sem
`Serialize`), escrito direto no buffer do cabeçalho **ou do corpo**: hoje `RequisicaoHttpNuvem.corpo`
é `String` comum, e a chave do Turnstile vai no corpo; (2) erro em código fixo: hoje dois
`ErroProvedor` levam o `Display` do erro de E/S (`nuvem_provedores.rs`, envio e leitura), e a R6
repassa `mensagem` com o token trocado por `[REDACTED]`; o certo é `conexao`/`tls`/`tempo`/
`resposta_invalida` com no máximo o `ErrorKind`; (3) lista por chamada de host **e** caminho e
método (o `orq.http` usa `alvos_json`; a F8, a lista por provedor); (4) varredura do valor exato do
segredo na resposta (eco em 4xx), que nenhum dos dois clientes daqui faz; (5) resposta em partes
(SSE, long-poll, 64 MiB, 15 min) só para a F8: a guarda hoje lê a resposta inteira até o teto.
Até (1) e (2) existirem, R6 e R9 não registram pedido, corpo nem token, e o `Debug` dos dois
clientes não mostra o segredo.

**Leituras da documentação oficial da Cloudflare em 08/12/2026** (o que não está aqui segue como
"conferir" no texto acima, sem número inventado): limites de regras personalizadas do WAF (Free 5,
Pro 20, Business 100); limite de taxa no Free (1 regra, contagem e mitigação de 10 s, só por IP);
AOP em todos os planos; permissões do token (Conta · Cloudflare Tunnel · Edit, Conta · Access:
Apps and Policies · Edit, Zona · DNS · Edit, Zona · Zone · Read, Zona · Zone WAF · Edit); JWT do
Access (cabeçalho `Cf-Access-Jwt-Assertion`, chaves em `/cdn-cgi/access/certs`, RS256, `iss` e
`aud`); `siteverify` do Turnstile; API de túnel (`POST/GET /accounts/{conta}/cfd_tunnel`,
`PUT /accounts/{conta}/cfd_tunnel/{id}/configurations` com `ingress` e `service` `unix://`) e de DNS
(`GET/POST /zones/{zona}/dns_records`, `proxied`, `ttl` 1 = automático). **Não conferidos nesta
leitura:** `GET /user/tokens/verify`, `GET /zones`, `GET /accounts`, `/accounts/{conta}/access/apps`,
preços e limites de túnel, Zero Trust gratuito, certificado de origem, WARP.

**Colisão com a frente de rotas faltantes** (`feat/nucleo-rotas-faltantes-20261208`, hoje só o
doc): `crates/servico/src/c11_rede.rs` e `crates/servico/web/ativos/js/lazy/n4t-rede.js` (o item
"Fechar exposição" é o `POST /config/rede/portas {acao:"fechar"}` da tela de Exposição, que esta
frente mudou para mostrar a auditoria real). O que este ramo mudou nos dois, contra `2dd574c`:

`c11_rede.rs`
- Cabeçalho `//!`: o item "Sem ajudante (501)" perdeu `POST rede/exposicao/verificar`; entraram os
 itens "Coletor sem privilégio" e "Filtro de camada 7".
- `use`: `SituacaoExposicao` (de `banda_e_contagem`) e `crate::rede_aplicacao::{Aplicador,
 EfeitoRota, aplicacao, aplicadores_da_protecao, aplicadores_do_bloqueio, aplicadores_do_campo,
 efeito_da_rota}`.
- `ConfigC11Rede`: campos `coletor` (padrão `true`, `coletor_padrao`) e `raiz_proc`, e o `Default`.
- Novas depois de `sem_ajudante`: `aplicacao_da_rota` e `gestao_ligada`.
- Nova depois de `preparar_mutacao`: `pub(crate) exigir_admin_rede` (usada só por `borda.rs`).
- `exposicao` (GET): itens por `item_exposicao_json` e campo `firewall_conferido: false`.
- `exposicao_verificar`: reescrita (saiu do `501`; chama `srv.coletor_rede.auditar_sob_demanda`,
 `429` com `Retry-After`, `503 rede.coletor_indisponivel`). Nova logo abaixo:
 `item_exposicao_json`.
- `config_gravar_impl`: campo `aplicacao` (por `aplicadores_do_campo`) e `srv.filtro_l7.acordar`.
- `protecoes_dinamicas`: a consulta virou `pub(crate) origens_de_administradores` (o filtro L7 usa).
- `bloqueio_criar_impl`, `bloqueio_remover_impl`, `protegido_criar`, `protegido_remover`,
 `limite_gravar_impl`, `limite_remover`, `alteracao_cancelar`: campo `aplicacao` na resposta e, nos
 quatro primeiros, `srv.filtro_l7.acordar`.
- `ROTAS` e `rotas` não mudaram (as rotas da borda estão em `borda.rs`).

`n4t-rede.js`
- `import { painelBorda, ROTA_BORDA } from './n4t-borda.js'`.
- Nova `export function textoAplicacao(dados)`; `mutar` avisa com ela no lugar de `'Feito.'`.
- `ABAS_REDE` ganhou `['borda', 'Borda']` (antes de Versões); `this.rec.borda` e `desenhar.borda`.
- Bloqueios › proteções: "Remover" chama `DELETE /api/v1/config/rede/protegidos?id=` (antes mandava
 `{cidr}` no corpo, formato que o servidor não aceita).
- `exposicao`: aviso "Auditoria feita." e o parágrafo de `firewall_conferido === false`. A linha
 do botão "Fechar exposição" (`rede_fechar_exposicao`) não foi tocada.
