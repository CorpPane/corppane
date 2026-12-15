# Hospedagem por caminho: compatibilidade com apps da Ratoeira

Etapas 4 e 5 do. Um app escrito para o contrato de apps da Ratoeira (`APPS.md` dela:
identidade assinada, `window.ratoeira`, aviso no sino) roda no host por caminho do núcleo
(`https://<host>/<app>/`) sem mudar o código. Esta tabela diz o que o compat cobre e o que não
cobre. A medição app por app fica fora deste repositório.

## O que cobre

| ponto | no host por caminho |
|---|---|
| identidade | `x-ratoeira-identidade` = `base64url(JSON).base64url(HMAC-SHA256(segredo do app, payload))`, sem `=`. O JSON leva `{email, nome, app: "/<app>", papel, exp}`, com `exp` = agora + 60 s e `papel` = papel efetivo da pessoa no app. Quando a pessoa tem conta Linux no host, vão também `usuario` (`auth_contas.usuario_so`) e `uid`. O `uid` sai do `/etc/passwd` e só vai se for ≥ 1000 e igual ao `uid_so` gravado, quando houver. O que o cliente manda em `x-ratoeira-*` e `x-nucleo-*` é descartado. |
| prefixo | O caminho vai inteiro (`/<app>/…`), com `X-Forwarded-Prefix: /<app>`, como no `RATOEIRA_BASE`. |
| anti-CSRF dos apps | Vão `X-Forwarded-Host` com o host público, num valor só, e `X-Forwarded-Proto: https`. |
| `/_ratoeira/app.js` | `window.ratoeira` escrito do zero a partir do contrato. Tem `tela`, `tema`, `aoMudarTema`, `aoTerminar` e `embutido`, e conversa com o portal pelas mensagens `nucleo:*` do palco. |
| WebSocket | Só em app com `websocket` ligado, com `Origin` igual ao host e sessão do app. O handshake segue a RFC 6455. Cada quadro e cada mensagem vão até 1 MiB, sem extensão negociada. O túnel cai na hora quando a sessão web do portal que abriu a do app é derrubada (saída ou revogação). Também reconfere sessão, app no ar e acesso a cada 30 s, e fecha em 12 h. |
| aviso no sino | `POST $RATOEIRA_URL/_ratoeira/aviso` é atendido no laço local do servico (`RATOEIRA_URL=http://127.0.0.1:<porta>`): só TCP de loopback, `Host` de loopback e sem cabeçalho de proxy. Segue o contrato da Ratoeira: `x-ratoeira-app`, `x-ratoeira-assinatura` com o HMAC do corpo cru, `em` em ±5 min e o mesmo corpo uma vez só. A entrega é a do `POST /api/v1/apps/{app}/avisos`, com teto de 60 por hora e destinatário só com acesso ao app. A resposta é `{"avisados": [...], "ignorados": [...]}`, por e-mail. Pelo endereço público dá `404`; no host por caminho, `501`. |

## O que não cobre

| ponto | situação |
|---|---|
| `x-nucleo-identidade` | Não vai no modo caminho. Há apps que, ao ver esse cabeçalho, validam só com o segredo do núcleo e dão `401` a um processo que tem só o `ratoeira-segredo`. |
| chat da Ratoeira | `chat.nova`, `chat.escrever` e `chat.abrir` existem, mas não fazem nada e devolvem `false`; `chat.disponivel` é `false`. `/_ratoeira/{conversas/*, mcp, entrar, sair, api/*}` dá `501 hospedagem.ponte_ratoeira_indisponivel`. |
| tema e fontes da Ratoeira | `/_ratoeira/tema.css` e as fontes dão `404`, e o app usa o próprio tema. `x-ratoeira-tema` e `x-ratoeira-mensagem` não vão. |
| mesma origem com o portal | Os apps ficam numa origem diferente da do portal. O que um app fazia no DOM, na `localStorage` ou no `window.top` do portal da Ratoeira não funciona. |
| moldura no portal | O portal ainda não emoldura app por caminho (`frame-ancestors 'none'`), então `embutido` dá `false`. |
| isolamento entre apps | Todos os apps do host dividem uma origem (`--mesmo-site-aceito`). O isolamento entre apps é o do modo subdomínio. |
| perda de acesso no WS | Papel tirado ou app parado, sem mexer na sessão web, derrubam o túnel só na reconferência de 30 s. |
| entrega do segredo ao processo | Quem roda o app põe o segredo do app (o do cofre, escopo `app:<app>`) em `$CREDENTIALS_DIRECTORY/ratoeira-segredo` e `RATOEIRA_URL` no laço. Não põe `NUCLEO_*` nem `nucleo-segredo` no ambiente, que fazem o app trocar para o modo núcleo. O núcleo ainda não roda apps hospedados. |
| contas de diretório | O `uid` só sai do `/etc/passwd`. Conta só em LDAP/NSS vai sem `uid`. |
