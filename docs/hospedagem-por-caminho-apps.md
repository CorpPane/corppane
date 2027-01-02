# Hospedagem por caminho: apps no host único

Apps escritos para o contrato nativo do núcleo (`C4-11.2`: `x-nucleo-identidade`, `window.nucleo` /
`window.orquestradorApp`, avisos por `POST /api/v1/apps/{app}/avisos`) rodam no host por caminho
(`https://<host>/<app>/`).

## O que cobre

| ponto | no host por caminho |
|---|---|
| identidade | `x-nucleo-identidade` (`C4-11.2`): `base64url(JSON).base64url(HMAC-SHA256(segredo do app, payload))`, sem `=`. O JSON leva `{v: 1, app, pessoa, nome, papel, papel_app, tipo_ator, usuario_so?, sessao_ref, iat, expira_em, nonce}` com `expira_em = iat + 60 s`. `usuario_so` só vai quando a conta Linux da pessoa existe no `/etc/passwd` com `uid` ≥ 1000 e bate com `uid_so` gravado, quando houver. O que o cliente manda em `x-nucleo-*` é descartado. |
| prefixo | O caminho vai inteiro (`/<app>/…`), com `X-Forwarded-Prefix: /<app>` (compatível com `NUCLEO_BASE=/<app>`). |
| anti-CSRF dos apps | Vão `X-Forwarded-Host` com o host público, num valor só, e `X-Forwarded-Proto: https`. |
| `/<app>/_nucleo/app.js` e `tema.css` | `window.nucleo` (com alias `window.orquestradorApp`) servido pelo núcleo com `PORTAL` e `BASE` injetados. Tem `rascunho`, `rotear`, `rotearStatus`, `conversas`, `abrirChat`, `tela`, `altura` e `tema`, conversando com o portal pelas mensagens `nucleo:*` do palco. `/<app>/_nucleo/tema.css` entrega as variáveis CSS do tema do núcleo. |
| WebSocket | Só em app com `websocket` ligado, com `Origin` igual ao host e sessão do app (`__Secure-app_<app>`). O handshake segue a RFC 6455. Cada quadro e cada mensagem vão até 1 MiB, sem extensão negociada. O túnel cai na hora quando a sessão web do portal que abriu a do app é derrubada (saída ou revogação). Também reconfere sessão, app no ar e acesso a cada 30 s, e fecha em 12 h. |
| aviso no sino | `POST /api/v1/apps/{app}/avisos` no portal/laço local com assinatura HMAC (`C4-17`) usando `nucleo-segredo`, teto de 60 por hora e destinatário só com acesso ao app. |

## Limites do modo por caminho

| ponto | situação |
|---|---|
| mesma origem com o portal | Os apps ficam numa origem diferente da do portal (`https://<host>/<app>/`). O que um app fazia no DOM ou na `localStorage` do portal não é compartilhado. |
| isolamento entre apps | Todos os apps do host dividem uma origem (`--mesmo-site-aceito`). O isolamento completo entre apps é o do modo subdomínio. |
| perda de acesso no WS | Papel tirado ou app parado, sem mexer na sessão web, derrubam o túnel só na reconferência de 30 s. |
| entrega do segredo ao processo | A unidade systemd do app entrega o segredo do app (cofre, escopo `app:<app>`) em `$CREDENTIALS_DIRECTORY/nucleo-segredo` e configura `HOST_MODO=nucleo` + `NUCLEO_BASE=/<app>` + `NUCLEO_URL=http://127.0.0.1:<porta>`. |
| contas de diretório | O `uid` de conferência para `usuario_so` sai do `/etc/passwd`. Conta só em LDAP/NSS vai sem `usuario_so`. |
