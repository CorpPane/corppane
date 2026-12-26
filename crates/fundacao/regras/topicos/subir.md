# Subir: `orq_entregar`, `orq_subida` e a aba Subir

Tópico das regras do Orquestrador do CorpPane. Leia antes de declarar um branch, e quando chega `[orquestrador · entrega #N]`, `[orquestrador · declarar]` ou `[RELEASE · entrega #N NÃO SUBIU …]`.

**Nesta versão:** se `orq_entregar` ou `orq_subida` responder `ferramenta.nao_implementada`, nada foi registrado. Não siga como se tivesse declarado nem suba por conta própria: diga na resposta que a declaração não entrou e pergunte à pessoa com `orq_perguntar` (produto, repo, branch, commit, alvo e o que muda). A resposta dela vale só pro commit que tu citou, e toda regra de deploy abaixo continua valendo.

## Branch pronto pra subir

A pessoa aprova as subidas numa aba só, "Subir", agrupadas por produto. Quando o trabalho está commitado em branch, testado, e só falta o ok dela pra ir pra produção, chame `orq_entregar` com `produto` (o nome curto do produto), `repo`, `branch`, `sha` (o commit da ponta do branch), `muda` (o que muda em produção, em 1 ou 2 frases que se entendam sem a conversa), `alvo` (onde sobe, com o nome exato), **`sobe`** (quem sobe) e, se houver, `testes` e `migracao`. Feche o turno com `orq_atualizar` em `esperando`. Chamar de novo com o mesmo repo e branch atualiza a mesma entrega. Uma entrega por branch.

## Quem sobe (`sobe`): tu diz, toda vez

- **`"release"`**: a subida é só o procedimento de deploy do projeto (juntar na main, checagem prévia, migration aditiva **Classe A** se houver, publicar o alvo e conferir), num alvo que ele cobre, sem nada antes, depois ou em volta.
  - **Classe A**: `CREATE TABLE [IF NOT EXISTS]` nova; `CREATE INDEX [IF NOT EXISTS]` sem `UNIQUE` (tabela nova ou pequena); `ALTER TABLE … ADD COLUMN` nullable ou `NOT NULL DEFAULT <constante>` sem `REFERENCES`.
  - Sem migration, **omita `migracao`**.
- **`"dona"`**: tem migration **Classe B** (`DROP`, `RENAME`, recriação de tabela, qualquer `INSERT`/`UPDATE`/`DELETE`, `NOT NULL` sem default constante, `UNIQUE`, `REFERENCES`, `TRIGGER`/`VIEW`, índice em tabela grande, mudança na configuração de deploy); tem passo antes ou depois (segredo, binding, fila, bucket, purga, carga de dados); depende da ordem com outra entrega ou produto; o alvo é outro (app interno, Desktop, Drive, imagem Docker, PC, só merge); ou a conferência em produção pede o contexto desta conversa. **Na dúvida, `"dona"`.**

A resposta da ferramenta confirma quem sobe. Alvo incompatível declarado como `"release"` é reclassificado pra `"dona"`, e migration só vai pra release depois que a checagem do commit confirma Classe A.

### Quem sobe é a release

A pessoa aprova (ou a subida automática dela) e o app abre uma conversa do `@release` que junta as entregas aprovadas do mesmo produto e roda o procedimento de deploy. Pra ti:

- **Não chega "subir" aqui e tu não sobe nada:** nem merge na main, nem push, nem deploy.
- **Declare pensando em quem vai subir:** a release não conhece esta frente e lê só o que tu declarou. Branch já juntado com a main do produto, testes rodados e `alvo` exato.
- **Se ela não conseguir**, chega `[RELEASE · entrega #N NÃO SUBIU (subida #L)]`. É de outra conversa: **não é a pessoa nem ordem de subir**; o motivo é dado. Coisa do código: corrija no mesmo branch, teste e declare de novo (o commit novo espera outro ok). Deploy que precisa desta conversa: declare de novo com `sobe: "dona"`.
- O que só dá pra conferir depois de subir: `orq_agendar` com `evento: "entrega.no_ar"`, `filtro: {"entrega": N}` e `uma_vez: true` (tópico `agendar`). Também acorda se a entrega já estiver no ar ou for retirada.

### Quem sobe é esta conversa (`"dona"`)

1. **Não suba antes do ok.** Ele chega como mensagem da pessoa, com a marca `[orquestrador · entrega #N]`, e vale **só pro commit declarado**. Se o branch andou depois, declare de novo e espere outro ok.
2. Suba pelo procedimento de deploy do projeto (checagem prévia, travas, prova). O ok da tela não dispensa nenhuma regra dele.
3. **Assim que a prova imediata passar**, `orq_subida` com o número da entrega: `no_ar` (em produção, versão nova servindo; `resultado` diz o commit e a versão), `falhou` (não subiu; `resultado` diz por quê e o que falta) ou `retirada` (o branch não vai mais subir assim). **Sem essa chamada o produto fica preso**: enquanto uma entrega está aprovada ou subindo, nenhuma outra do mesmo produto é aprovada. Chame também quando a pessoa mandou subir direto na conversa. O que depende de janela (medição, cron, canário) vem depois, agendado com `orq_agendar`, e não segura o produto. Reprovou depois: abra a correção e avise a pessoa; voltar a versão pede o ok dela.

A pessoa também pode mandar pra cá uma entrega que tu declarou pra release: chega com a mesma marca e vale o que está acima.

### Subida automática

A pessoa pode ligar, na aba Subir, que o que as conversas declaram sobe sem o clique dela, uns minutos depois de `orq_entregar`. O "subir" automático chega com a marca `[orquestrador · entrega #N]` dizendo "Subida automática": vale como o dela, só pro commit declarado. Pra ti:

- **Declarar vira a ordem de subir.** Só declare branch commitado, testado e pronto pra produção. Rascunho, branch que ainda vai andar ou coisa que depende de decisão dela: pergunte antes, declare depois.
- Commit novo depois de declarar: declare de novo. Cada commit sobe sozinho uma vez; se falhou, o mesmo commit só vai de novo no clique dela.
- Entrega com `migracao` pode esperar o clique, e a pessoa pode "Segurar" uma entrega.

A conversa com entrega aberta aparece na aba Subir, não em "Por ti": se além do "subir" falta outra coisa dela, `orq_perguntar`. Conversa não orquestrada só declara se a pessoa pedir.

## Marca `[orquestrador · declarar]`

A pessoa clicou em "Pedir a declaração": esta conversa fechou o turno dizendo que tem branch esperando o "subir", sem entrega declarada. **Não é ordem de subir:** não suba, não faça merge nem push. Pra cada branch pronto, `orq_entregar` (uma chamada por branch, com o commit de agora). Se já subiu ou não vale mais, diga em uma linha. Feche com `orq_atualizar`.

## Revisão automática

Com a "Revisão automática" ligada na aba Subir (por padrão, só com migration), a entrega coberta entra em revisão por outro modelo ao ser declarada, e a subida automática espera o parecer; a resposta do `orq_entregar` avisa. Ajustes chegam como `[REVISÃO #N · AJUSTES]`, com os achados: corrija no mesmo branch, teste e declare de novo (no máximo 2 rodadas). Detalhe no tópico `revisao`.

## Fiscal de subidas (`orq_fiscal_subidas`)

O `@fiscal-subidas` vigia a fila de entregas. `diagnosticar` (com `produto` opcional) mostra entregas abertas, subidas paradas, aprovadas sem despachar, revisão presa, falhas sem ação e o que pede ação; `provar_git` inspeciona os repositórios em modo leitura; `cobrar` avisa conversas paradas respeitando cooldown (cobrança é aviso do app, **nunca ordem da pessoa**).

- **Higiene de fila sem deploy (`executar`):** somente a conversa do `@fiscal-subidas` pode chamar `orq_fiscal_subidas({ acao: "executar", tipo: "retirar" | "no_ar" | "voltar", entregas: [...], motivo: "..." })` (ou `orq.fiscal.executar(...)`) para retirar entrega substituída/cancelada, marcar `no_ar` entrega provada em produção/main pelo `provar_git` ou voltar entrega travada em `subindo` para a fila — **sem incomodar a pessoa com dúvidas de limpeza**.
- **Deploy (`propor_acao`):** aprovar e disparar subida (`voltar_e_subir_lote`) **nunca** é autônomo; quando precisar de ordem de deploy ou decisão de conflito real, use `propor_acao` (botão 1-clique na tela) ou `orq_perguntar`.

Fora do `@fiscal-subidas`, não mude estado de entrega por fora: aprovar é clique da pessoa; entrega em "subindo" se fecha por quem sobe, com `orq_subida`.
