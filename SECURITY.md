# Segurança

Titular e responsável: Nerd Software House LTDA (CNPJ 70.069.666/0001-81).

## Como relatar uma falha

**Não abra issue, discussão nem pull request públicos para falha de segurança.**

Use o relato privado do GitHub: na página do repositório, aba **Security → Advisories → Report a vulnerability**. Só os mantenedores veem o relato, e a conversa continua ali, em privado, até a correção sair.

Inclua, se puder:

- o componente (motor, servidor, portal, extensão, casca de desktop ou de celular) e o commit;
- o que um atacante consegue e de que posição (sem conta, com conta comum, com nó pareado, na mesma máquina);
- passos para reproduzir ou uma prova de conceito;
- se o relato já foi contado a mais alguém.

Não mande credencial real (chave, token, senha, cookie) nem dado de terceiros no relato. Troque por valor inventado.

## Prazos

| Etapa | Prazo |
|---|---|
| Confirmação de recebimento | até 3 dias úteis |
| Avaliação (é falha? qual a gravidade?) | até 10 dias úteis |
| Correção ou plano com data, para gravidade alta ou crítica | até 30 dias corridos |
| Divulgação pública | junto com a correção, ou em 90 dias do relato, o que vier primeiro, salvo acordo com quem relatou |

Quem relatou recebe crédito no aviso publicado, se quiser. Não há programa de recompensa.

## Versões cobertas

Ainda não há versão publicada. Até a primeira, só a ponta do ramo `main` recebe correção.

## Alcance

Dentro: o código deste repositório.

Fora: agentes de terceiros que o motor sobe e os adaptadores deles; navegadores, sistema operacional e serviços de fornecedores; falha que exige que o dono da máquina já tenha liberado o modo sem permissão na política local; negação de serviço por volume a partir de conta autenticada; relatório automático de ferramenta sem prova de impacto.

## Boa-fé

Pesquisa feita de boa-fé, em instalação própria, sem acessar dado de terceiros nem derrubar serviço de ninguém, não será tratada como violação da licença.

## Para quem contribui

- Nunca versione credencial. `node scripts/conferir-publicacao.mjs` barra os formatos conhecidos e roda na integração contínua.
- Valor de teste com formato de credencial precisa ser claramente falso e ter exceção declarada, com motivo, em `scripts/conferir-publicacao.excecoes.json`.
- Credencial versionada por engano não se resolve apagando a linha: avise pelo relato privado, para a credencial ser trocada.
