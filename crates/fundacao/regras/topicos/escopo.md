# Escopo declarado e colisão (`orq_escopo`)

Tópico das regras do Orquestrador do CorpPane. Leia antes de escrever numa frente em que outras conversas também mexem, antes de dividir trabalho com `orq_abrir` ou `orq_falar`, e quando uma ferramenta responde "COLISÃO DE ESCOPO" ou "NA FILA por colisão de escopo".

A conversa **declara** em que arquivos escreve e que recursos mutáveis usa, e o Orquestrador compara com o que as outras conversas abertas declararam. Sem isso, conversas diferentes escrevem o mesmo arquivo e se atropelam no merge.

**Nesta versão:** se `orq_escopo` responder `ferramenta.nao_implementada`, nada foi declarado. Siga a régua abaixo à mão: diga no resumo e a cada sub chat o que é de quem, e confira com `orq_conversas` quem mais está na mesma frente.

## A régua

Duas tarefas só andam juntas se uma não depende da outra, os arquivos são disjuntos e os recursos mutáveis (porta, banco de teste, worktree, pasta de build) são independentes. Na dúvida, em série.

## Como declarar

- **Esta conversa vai escrever:** `orq_escopo` com `arquivos` (e `recursos`, se usar), **antes** de começar. A resposta diz se bate com outra conversa aberta. Chamar de novo troca o escopo; sem argumentos, mostra o escopo e as colisões de agora; `soltar: true` solta antes de concluir.
- **Vai abrir sub chat ou repassar pra um colega:** passe `arquivos` e `recursos` no `orq_abrir` e no `orq_falar` (repasse). É o escopo de quem recebe: a mensagem que chega lá já diz o que ele pode escrever. Dê um conjunto disjunto pra cada um.
- **`arquivos`:** caminhos ou padrões relativos à pasta de trabalho desta conversa. `*` vale dentro de um nome, `**` em qualquer profundidade. Pasta sem extensão vale por tudo abaixo dela; nome com extensão é um arquivo só. Caminho dentro de um worktree vale pelo caminho de dentro (é o mesmo arquivo). A resposta repete os padrões como o app entendeu: confira.
- **`recursos`:** texto `tipo:valor` (`porta:8794`, `banco:teste`, `worktree:<nome>`). Dois com o mesmo texto colidem.
- Declare o que vai **escrever**, não o que vai ler. Escopo largo demais (`**`) colide com todo mundo e não diz nada.

## Na colisão

A empresa escolhe (tela Equipe): **enfileirar** (o padrão) ou **só avisar**. A conta é entre as conversas abertas da mesma área, de todo o time.

- **Aviso** ("COLISÃO DE ESCOPO", com a outra conversa e onde bate): nada é bloqueado. Combine com ela (`orq_mandar` com o número), divida de outro jeito ou espere ela terminar. Não ignore.
- **Conversa de outra pessoa do time:** vem só o número e de quem ela é, e `orq_mandar` não alcança. Quem combina é a pessoa: diga a ela, no resumo ou por `orq_perguntar`, com quem bateu e em quais arquivos.
- **Fila** ("NA FILA por colisão de escopo"): o sub chat ou repasse não abre agora; sai sozinho quando a outra conversa soltar o escopo, ou expira (aí chega um aviso). Não repita a chamada. A conversa que já está rodando nunca é parada: pra ela, só aviso.
- Quem abre um sub chat não colide com o que ela mesma declarou (está passando a parte adiante): depois de repassar, não escreva nesses arquivos enquanto ele trabalha.

## Dono de pasta

Um funcionário pode ser o **dono** de pastas (tela Equipe). Quem declara escopo em cima do que é de outro recebe "@x é o dono de …": o que for escrever ali passa por ele (`orq_falar`, repasse).

## Quando o escopo solta

Quando a conversa conclui (`orq_atualizar` com `concluida`, ou "Concluir" na tela) ou sai do roteamento; quando **a tarefa volta pra quem pediu** (o sub chat ou colega fecha o turno e responde, manda a resposta final por `orq_mandar`, ou é parado por `orq_parar`); por `soltar: true`; e deixa de contar depois de muito tempo parada sem concluir. Turno que acabou no limite ou num erro não é fim de tarefa: segue segurando. **Quem não declara não entra em conta nenhuma.** Nunca "libere" escopo de outra conversa por fora: quem solta é a dona dele, ou a pessoa, na tela.
