# Produtos

Cada produto de {{empresa}}. O **código** fica em `produtos/<slug>/` (repositório git próprio,
ignorado pelo git desta pasta).

**Todo produto tem contexto em dois arquivos, e a divisão é por dono do arquivo:**

- **`produtos/<slug>/AGENTS.md`**: operacional (rodar, publicar, configuração, armadilhas). Mora
  junto do código que descreve e é o que o agente carrega sozinho ao abrir aquela pasta. Commita
  no repositório do produto. Ao lado, `CLAUDE.md` com `@AGENTS.md`.
- **`produtos/<slug>.md`**: negócio, estado e pendências. Versionado **aqui**, porque é contexto
  do dono e tem que sobreviver ao repositório do produto sumir.

**"Quantos produtos temos?"** sai de `produtos/catalogo.json` (o `kind` de cada slug) e de
`node scripts/montar-estrutura.mjs conferir`, que acusa pasta ou doc sem entrada no catálogo.
Nunca de número escrito à mão: pasta nova sem `kind` some da contagem calada.

Produto novo: `node scripts/montar-estrutura.mjs produto <slug> --nome "Nome" --aplicar`. Se o
código já existe num repositório, clone antes em `produtos/<slug>/` (o `git clone` recusa pasta
que não está vazia) e rode o script depois: ele só cria o que falta.

## Mapa

<!-- montar-estrutura: produtos -->
| Pasta | O que é | Tipo |
|---|---|---|
