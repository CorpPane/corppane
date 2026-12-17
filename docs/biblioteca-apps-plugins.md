# Biblioteca de Apps e Plugins do CorpPane

A Biblioteca pública do repositório mora em [`catalogo/biblioteca.json`](../catalogo/biblioteca.json) e alimenta a aba **Apps › Biblioteca** (`GET /api/v1/biblioteca`).

## Diferença arquitetural: Apps vs Plugins

| Tipo | Campo `tipo` | Isolamento | Impacto no CorpPane |
|---|---|---|---|
| **App isolado** | `"app"` | Roda em processo / endereço isolado (sandbox), com ícone próprio (`/api/v1/apps/{slug}/icone`) e abertura na aba atual, **Ao lado** ou **Nova janela**. | Não altera o núcleo nem acessa segredos internos diretamente. |
| **Plugin de núcleo** | `"plugin"` | Integra diretamente ao painel, rotinas ou ferramentas MCP do CorpPane. | **Afeta diretamente o CorpPane** e exige auditoria rigorosa de código e permissões antes de aplicar. |

## Revisão obrigatória por IA antes de instalar

Todo item do catálogo declara `"revisao_ia_obrigatoria": true`.

Ao clicar em **Instalar com revisão de IA** (ou **Revisar repositório customizado**) em **Apps › Biblioteca**:
1. O portal abre uma conversa com o prompt estruturado (`promptRevisaoBiblioteca`).
2. O agente deve **clonar/ler o repositório em modo somente leitura**.
3. O agente audita:
   - permissões solicitadas vs código real;
   - chamadas externas de rede e coleta de dados;
   - acesso ao cofre, tokens ou rotas administrativas;
   - comandos de build/instalação (sem executar scripts não revisados).
4. O agente apresenta o resumo dos achados e **só instala após aprovação explícita do usuário**.

## Formato do catálogo (`catalogo/biblioteca.json`)

```json
{
  "versao": 1,
  "itens": [
    {
      "id": "meu-app-ou-plugin",
      "tipo": "app",
      "nome": "Nome exibido",
      "descricao": "Resumo curto e objetivo do que faz.",
      "repositorio": "https://github.com/org/repo",
      "versao": "0.1.0",
      "icone": "icone.svg",
      "pasta_sugerida": "apps/meu-app",
      "permissoes": ["leitura:ofertas"],
      "revisao_ia_obrigatoria": true
    }
  ]
}
```

### Regras para adicionar um item público
- `id`: kebab-case curto, único em `catalogo/biblioteca.json`.
- `tipo`: estritamente `"app"` ou `"plugin"`.
- `repositorio`: URL HTTPS pública e auditável.
- `revisao_ia_obrigatoria`: sempre `true`.
- Ícones de apps instalados são servidos de forma confinada em `GET /api/v1/apps/{app}/icone` (até `256 KiB`, SVG/PNG/ICO/WebP com `X-Content-Type-Options: nosniff`).
