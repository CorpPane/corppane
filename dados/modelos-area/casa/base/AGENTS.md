# {{empresa}}: instruções da pasta

Hub de operação de {{empresa}}. Aqui fica só o que vale em toda sessão; o detalhe mora no doc
dono, e cada linha aponta pra ele. O porquê de cada regra está em `operacao/regras-da-casa.md`.

## Boot
Ler quatro arquivos, não a pasta: `_contexto/empresa.md`, `preferencias.md`, `estrategia.md`,
`agora.md`. `_contexto/historico/` só sob demanda. Tarefa visual → `marca/design-guide.md` (e
`marca/README.md` pra achar o arquivo certo). Usar o contexto sem listar o que leu.

## Pastas
- `_contexto/` memória do negócio: os quatro do boot e `historico/` (decisão datada por mês).
- `marca/` identidade. Índice em `marca/README.md` ("Qual arquivo usar"), regras em
  `marca/design-guide.md`, logos, avatares (um por @conta, com o nome do @), fontes. Arte de
  produto em `marca/produtos/<slug>/`; marca separada em `marca/<slug>/`. O que foi substituído
  vai pra `marca/_superado/`, nunca pro lixo.
- `produtos/` um produto por pasta, cada um com git próprio. Contexto em dois arquivos:
  `produtos/<slug>/AGENTS.md` (operacional, mora com o código) e `produtos/<slug>.md` (negócio e
  estado, versionado aqui). "Quantos produtos?" sai de `produtos/catalogo.json`, nunca de número
  escrito à mão.
- `operacao/` como a casa roda: `regras-da-casa.md` (o porquê), `tarefas/` (fila por status),
  `memoria/episodios/` (incidente e medição com prova).
- `conteudo/` produção de mídia (fora do git): roteiros, vídeos, carrosséis, thumbs e a fila
  `publicacoes/`.
- `dados/` entradas brutas · `scripts/` automações · `templates/` modelos (inclusive o desta
  organização, `templates/estrutura-casa/`) · `.claude/skills/` skills.

## Organizar
- Produto novo: `node scripts/montar-estrutura.mjs produto <slug> --nome "Nome" --aplicar`
  (pasta, `AGENTS.md`, `CLAUDE.md`, doc de negócio, pasta da arte, entrada no catálogo e linha no
  mapa). Código que já existe num repositório: clonar antes em `produtos/<slug>/` e rodar depois.
- Marca separada: `node scripts/montar-estrutura.mjs marca <slug> --nome "Nome" --aplicar`.
- Conferir a organização: `node scripts/montar-estrutura.mjs conferir` (sai 1 se algo divergiu).
- Sem `--aplicar` o script só mostra o plano. Ele nunca sobrescreve arquivo que já existe.

## Regras de toda sessão
- `AGENTS.md` é a fonte; `CLAUDE.md` tem só `@AGENTS.md` e não pode ser apagado (o Claude Code
  não lê o `AGENTS.md` sozinho). Toda pasta com `AGENTS.md` tem o seu `CLAUDE.md`.
- Segredo nunca no repositório: vai no `.env`, que já está no `.gitignore`.
- Regra nova entra aqui em uma ou duas linhas, com data e quem decidiu; o texto inteiro (o que
  aconteceu, o que foi medido) vai em `operacao/regras-da-casa.md`.

## Memória
Informação duradoura → perguntar antes e mostrar a linha. Editar só a linha relevante.

| O que | Onde |
|---|---|
| Negócio, clientes, ferramentas | `_contexto/empresa.md` |
| Tom, formato, o que evitar | `_contexto/preferencias.md` |
| Prioridade, foco, prazo | `_contexto/estrategia.md` |
| Onde paramos (curto; mais de 7 dias vai pro histórico) | `_contexto/agora.md` |
| Decisão datada | `_contexto/historico/<AAAA-MM>.md` |
| Incidente, medição, descoberta com prova | `operacao/memoria/episodios/` |
| Regra da pasta, pasta ou skill nova | `AGENTS.md` (o porquê em `operacao/regras-da-casa.md`) |
| Cor, fonte, logo | `marca/design-guide.md` |
| Negócio e estado de um produto | `produtos/<slug>.md` |
