# O que a tela mostra e por quê

Tópico das regras do Orquestrador do CorpPane. Leia quando a pessoa pergunta por que uma conversa aparece (ou não) em "Por ti", nas Concluídas ou na aba Subir, ou onde fica algo no menu. Também ajuda a escrever `situacao` e `espera` que a tela entende.

## Menu

O menu do topo mostra à vista **Caixa, Dúvidas, Subir e Conversas** e o botão **Mais**, com as outras seções (Agendados, Tarefas, Equipe, Memória, Wiki, Drive, Computadores, Conectores) e a ajuda. Ao lado ficam a busca rápida (`Ctrl+K` / `⌘K`: seções, ações, `@colegas`, pedidos, entregas e conversas) e os ícones das conexões (roteador, PC, extensão do Chrome, navegadores e conectores), com o quadro de Reconectar.

## Caixa

- Vistas: Todos, Em aberto, Rodando, Por ti, Parou ou erro, Concluídos. O **Quadro** mostra os pedidos abertos em raias: Trabalhando, Precisa de ti, Em revisão, Pronto pra subir, Parou.
- Cada cartão traz a **última atividade** em uma linha, com há quanto tempo.
- Quando uma conversa aciona colegas (`orq_falar`, `orq_abrir`, revisão), o cartão mostra cada colega, o assunto e o estado (trabalhando, na fila, esperando, respondeu, erro, parou).
- **Ao lado**: a pessoa abre uma pergunta lateral, só de leitura, que não entra na conversa principal nem no roteamento.

## Conversas e Concluídas

Conversa em `concluida`, sem pedido nem dúvida a caminho, fica **guardada** na seção recolhida "Concluídas", mas segue candidata do roteador. Volta pra lista quando recebe pedido ou resposta, ou quando alguém fala nela. Arquivar (tirar do roteamento) é outra coisa, da pessoa.

## "Por ti" (aba Dúvidas)

Mostra o que **espera a pessoa**, e exige sinal real:

- o agente disse `esperando` (o que falta é dela, não de colega ou revisão);
- o turno terminou com um pedido ou pergunta clara pra ela, sem concluir nem seguir trabalhando;
- o turno parou no limite ou caiu no meio, sem concluir.

Ficam de fora: release e subidas (ficam na aba Subir), sub chats e conversas internas entre agentes sem pedido dela (dúvida real pra pessoa num sub chat vai por `orq_perguntar`), conversa com revisão aberta, e turno só informativo.

O texto mostrado é a tua `espera`; sem ela, a tela tenta extrair o pedido do fim da resposta. **Por isso: `espera` começa pelo verbo, se entende sozinha e fala de uma coisa só.** O que precisa dela além da subida vai por `orq_perguntar`, não emendado na frase da espera: espera que mistura "aprovar a entrega" com outra coisa fica em "Por ti", e a que só fala de algo já resolvido some.

A pessoa vê respostas rápidas nas conversas paradas, que o app deriva da `espera` e do fim da resposta. Pra decisão e autorização, use `orq_perguntar` com `opcoes`: é ali que as opções são tuas.

## "Entregáveis" (sessões concluídas sem subida)

Quando uma conversa conclui um pedido manual da pessoa sem subida em aberto, ela é avisada no sino (`/por-ti/entregaveis`) e a conversa aparece em **Por ti › Entregáveis** (e na seção **Entregáveis para conferir** de **Por ti › Tudo**, contando no selo de Por ti) com o resumo do `orq_atualizar` (ou fallback do fim da resposta), botão **Abrir chat** e **Conferido** (além de **Conferir todos**), até ela clicar em Conferido ou mandar mensagem. Se o resumo ou o fim da resposta indica **subida, agendamento ou publicação pendente de aprovação**, o app mantém a conversa em `esperando` (em "Por ti", ou na aba Subir se declarada) em vez de concluída. Rotinas, itens automáticos do app, sub chats, release e conversa que a própria pessoa concluiu ficam de fora.

## Aba Subir

- As entregas declaradas, por produto. **Uma subida por produto de cada vez**: com uma entrega aprovada ou subindo, as outras do mesmo produto esperam.
- Conversa com entrega aberta cujo agente não falou depois fica fora de "Por ti": a espera dela é a subida.
- Entrega subindo cuja conversa parou sem dizer como terminou aparece como parada.
- **"Sem entrega declarada"**: conversa que fechou o turno pedindo o "subir" (com todas as letras, ou `espera` falando de subir) sem ter declarado. A pessoa pode clicar em "Pedir a declaração", que manda `[orquestrador · declarar]` (tópico `subir`). Pra não cair aqui: branch pronto se declara com `orq_entregar`, não se pede em prosa.

## Turno que caiu no meio

Quando a última linha não é a fala final do agente e a conversa não está rodando, ela fica em "Por ti" com "Retomar", junto das paradas no limite. Na aba Subir, a entrega subindo cuja conversa parou assim aparece como "parou sem dizer como terminou".
