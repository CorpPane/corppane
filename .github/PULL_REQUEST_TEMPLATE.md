## O que muda

<!-- Uma ou duas frases. O que quem usa percebe de diferente? -->

## Por quê

<!-- O problema que isto resolve. Link para a issue, se houver. -->

## Como foi testado

<!-- Comandos rodados e resultado. "Não testei X porque Y" também vale. -->

## Acordo de contribuição

<!-- Obrigatório. Sem esta caixa marcada, a verificação automática reprova. -->

- [ ] Li e concordo com o acordo de contribuição (CLA.md)

## Conferência

- [ ] `cargo fmt --all --check` e `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] testes do crate alterado (`cargo test -p <crate> --locked`)
- [ ] testes de tela, se mexeu no portal (`node --test portal-testes/*.test.mjs`)
- [ ] `node scripts/gate-p10.mjs`, `node scripts/validar-esquema-api-v1.mjs` e `node scripts/conferir-publicacao.mjs`
- [ ] rota nova ou alterada: esquema regerado
- [ ] dependência nova: licença conferida, `THIRD-PARTY-NOTICES.md` e `PROVENANCE.md` atualizados
- [ ] nenhum segredo, caminho de máquina, nome de cliente ou dado real em código, teste, print ou mensagem de commit
- [ ] `CHANGELOG.md` atualizado, se quem usa percebe a mudança
