# Como contribuir

O CorpPane é software de código-fonte disponível: você pode ler, estudar e propor mudanças. A licença está em `LICENSE`: permite usar e modificar de graça para os fins internos do próprio negócio, e não permite vender, revender nem oferecer o sistema a terceiros (resumo em `COMMERCIAL.md`). Contribuição é bem-vinda nesses termos.

## Antes de escrever código

- **Defeito:** abra uma issue pelo modelo "Defeito".
- **Mudança ou função nova:** abra uma issue pelo modelo "Proposta" e espere a resposta de quem mantém antes de investir tempo. Nem toda proposta entra.
- **Falha de segurança:** não abra issue. Siga `SECURITY.md`.

## Acordo de contribuição

Toda contribuição entra sob o `CLA.md`. Em resumo: você continua dono do que escreveu e dá ao titular (Nerd Software House LTDA) o direito de usar, modificar e **relicenciar** a contribuição. Isso existe para o projeto poder mudar de licença ou conceder licença comercial sem ter de localizar cada pessoa que já contribuiu.

Você concorda marcando a caixa do modelo de pull request. Uma verificação automática (`.github/workflows/cla.yml`) confere a caixa; sem ela o pull request não é aceito.

Por que CLA e não DCO:

| | CLA curto (adotado) | DCO (`Signed-off-by`) |
|---|---|---|
| O que a pessoa declara | que pode contribuir **e** que licencia a contribuição ao titular, com direito de relicenciar | só que tem o direito de enviar a contribuição sob a licença do projeto |
| Titular pode trocar a licença depois | sim | não, sem pedir a cada contribuidor |
| Titular pode vender licença comercial incluindo a contribuição | sim | não |
| Atrito para quem contribui | uma caixa marcada por pull request | uma linha por commit |
| Onde fica a prova | na descrição do pull request, guardada pelo GitHub | na mensagem de cada commit |

O DCO sozinho não serve a um projeto cuja licença pública proíbe revenda e cujo titular vende licença de revenda e serviços com o mesmo código: a contribuição ficaria presa à licença pública. Por isso o CLA.

## Ambiente

Requisitos e comandos: `README.md` (Requisitos, Compilar, Testar) e `docs/desenvolvimento.md` (clone limpo, o que cada teste precisa).

## O que todo pull request precisa

1. Caixa do acordo de contribuição marcada.
2. `cargo fmt --all --check` e `cargo clippy --workspace --all-targets --locked -- -D warnings` limpos.
3. Testes do crate alterado passando (`cargo test -p <crate> --locked`) e os de tela se mexeu no portal (`node --test portal-testes/*.test.mjs`).
4. `node scripts/gate-p10.mjs`, `node scripts/validar-esquema-api-v1.mjs` e `node scripts/conferir-publicacao.mjs` passando.
5. Rota nova ou alterada em `/api/v1`: esquema regerado com `scripts/esquema-api-v1.mjs`.
6. Dependência nova: licença permissiva, versão exata, linha em `THIRD-PARTY-NOTICES.md` e fonte em `PROVENANCE.md`. Dependência copyleft não entra.
7. Nenhum segredo, caminho da sua máquina, nome de cliente ou dado real em código, teste, print ou mensagem de commit.

A integração contínua roda tudo isso. Pull request de fork roda sem segredo nenhum e com permissão só de leitura.

## Regras do código

- Rust: sem `unsafe`, `unwrap`, `expect`, `panic!`, `todo!` nem `unimplemented!` em código de produção (os lints do `Cargo.toml` negam).
- Banco: consulta tipada (`sqlx`), nunca SQL montado com texto de entrada. Toda rota confere a entrada antes de chegar ao banco.
- Portal: HTML, CSS e JavaScript puros, sem etapa de build e sem estilo ou script embutido na página.
- Nenhum código copiado de terceiros. Só especificação e documentação públicas, registradas em `PROVENANCE.md`.
- Testes não usam rede externa nem credencial real. Valor de teste com formato de credencial precisa ser claramente falso.
- Idioma: português no código, nos comentários, nas mensagens de commit e na documentação.

## Commits e revisão

Mensagem no imperativo, com o componente na frente (`servico: …`, `portal: …`). Um assunto por commit. Quem mantém pode pedir mudança, reescrever ou recusar; recusa vem com o motivo.

## Conduta

`CODE_OF_CONDUCT.md`.
