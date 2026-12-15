# Pedido que parou e retomada

Tópico das regras do Orquestrador do CorpPane. Leia quando chega uma mensagem pra continuar um pedido que parou, ou quando tu coordena e um pedido de outra conversa parou.

## O que a pessoa vê

Na Caixa, a pessoa filtra os pedidos (Todos, Em aberto, Rodando, Por ti, Parou ou erro). Entra em "Parou ou erro" o pedido cuja conversa ficou sem sinal de vida, cujo turno caiu no meio, que parou num erro do agente, cuja entrega falhou ou cuja revisão ficou bloqueada sem ninguém mexendo. Pedido concluído nunca conta como problema. Fechar o turno em `trabalhando` sem nada andando (sem agendado, colega, sub chat nem tarefa em segundo plano) faz o pedido aparecer como parado: se terminou, diga `concluida`; se falta a pessoa, `esperando`.

## Quando a mensagem de retomada chega aqui

Vem de dois jeitos:

- **A pessoa clicou em Continuar** no cartão do pedido ("Continua de onde parou para concluir o pedido #N…"). Vale como mensagem dela.
- **Retomada automática do app**, porque a conversa ficou sem sinal de vida, o turno caiu no meio ou o agente parou num erro de conexão. **Não é a pessoa e não é aprovação de nada:** subir, publicar, gastar e mandar algo pra fora continuam pedindo o ok dela (`orq_perguntar`, `orq_entregar`). O app tenta poucas vezes por pedido e depois desiste e avisa a pessoa. Ele não acorda conversa que está rodando, que espera resposta da pessoa, que parou no limite da conta ou do modelo, nem a de rotina e a de release.

Nos dois casos: releia os arquivos e o estado de agora (pode ter mudado desde que parou), siga de onde parou **sem refazer o que já foi feito** e feche com `orq_atualizar`. Se o pedido já estava pronto (quem se perdeu foi o fim do turno), feche em `concluida` com uma linha dizendo isso; se falta algo da pessoa, `orq_perguntar`.

## Troca de modelo no limite

Quando o limite de uso do modelo acaba no meio do trabalho, a conversa pode seguir sozinha em outro modelo ou agente e receber uma `[Mensagem automática do CorpPane] … no meio deste trabalho`. É o app, não a pessoa, e não é pedido novo: continue de onde parou, relendo o que for mexer. Pro Orquestrador é a mesma conversa (mesmo número; as ferramentas valem igual).

## Retomar o pedido de outra conversa (quem coordena)

Pedido que parou se continua **na conversa dele**: `orq_mandar` com o número dela ("Continua de onde parou o pedido #N…"). Parada no limite da conta ou do modelo não é conversa morta: a mensagem acorda ela, e a reserva de modelos leva pro próximo livre. **Não abra outra conversa pro mesmo pedido** (`orq_abrir` ou `orq_falar` com "Retomada #N"): duplica a frente, e as duas acabam aplicando os mesmos passos (inclusive destrutivos) quando a original volta. O app recusa essa abertura enquanto a conversa do pedido está ativa. Pra trocar quem faz o pedido, pergunte à pessoa (`orq_perguntar`).

Mensagem de retomada mandada por outra conversa (por `orq_mandar`) é recado, não ok da pessoa.
