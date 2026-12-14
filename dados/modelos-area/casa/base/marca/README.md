# marca/: índice

Identidade visual, formato de post, som e ativos de marca de {{empresa}} e dos produtos.
**Comece por aqui** para saber qual arquivo usar.

> **Regra de ouro:** peça nova usa a identidade oficial. O que ela substituiu vai pra
> `_superado/`, com uma linha no índice de lá, nunca pro lixo: alguém sempre precisa saber de
> onde veio.

## Qual arquivo usar

<!-- montar-estrutura: marcas -->
| Preciso de… | Use | Detalhe |
|---|---|---|
| Logo de {{empresa}} | `logos/` | `-horizontal`, `-vertical`, `-simbolo`; `-claro` pra fundo escuro, `-escuro` pra fundo claro. Vetor (SVG) sempre que existir |
| Foto de perfil de rede | `avatares/<handle>.png` | Um arquivo por @conta, com o nome do @ sem a arroba: quem gera post monta o caminho pelo handle. 1080×1080 |
| Cor, fonte e o que nunca fazer | [design-guide.md](design-guide.md) | As skills que geram peça visual leem este arquivo antes |
| Arquivo de fonte | `fontes/` | Com a licença ao lado |
| Logo e arte de um produto | `produtos/<slug>/` | Uma pasta por produto, com o mesmo slug de `produtos/` da raiz |

## Mapa das pastas

"Quem lê" lista as skills e os scripts que montam o caminho no código. Mover ou renomear o que
tem leitor exige ajustar o leitor junto.

<!-- montar-estrutura: pastas -->
| Pasta ou arquivo | O que é | Estado | Quem lê |
|---|---|---|---|
| `design-guide.md` | regras de cor, fonte, logo e o que nunca fazer | em uso | skills de peça visual; `AGENTS.md` |
| `logos/` | logo principal em todas as versões | em uso | |
| `avatares/` | um avatar por @conta | em uso | |
| `fontes/` | arquivos de fonte e licença | em uso | |
| `produtos/` | logo e arte de cada produto | em uso | |
| `_superado/` | o que foi substituído, com data | só registro | nenhum |
