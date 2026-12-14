# Extensão Chrome v0.4.2 — Controle da Meta Muse AI (`muse`) e Agente `@muse`

Integração direta da **Extensão CorpPane Chrome (`v0.4.2`)** com a **Meta Muse AI (`https://muse.ai/*`)** e preset nativo de agente dedicado (`@muse`), mantendo a extensão pública de organização da barra lateral totalmente separada e 100% local.

## 1. Ação `chrome(acao: "muse", operacao: ...)`

`muse` integra a lista fechada `ACOES_CHROME` (`25` ações) e `ACOES_COM_DADO_EXTERNO` (`14` ações): toda resposta volta cercada em `<resultado-do-chrome>` com sanitização em ponto fixo.

### Sub-operações (`OPERACOES_MUSE`)

| `operacao` | Tipo | Parâmetros principais | O que faz |
|---|---|---|---|
| `estado` | Leitura | `tabId?`, `atualizar_cota?` | Instala a ponte `MAIN` sob demanda na aba `muse.ai`, lê thread ativa, `gerando`, `nao_lidas`, cartões pendentes classificados (`leitura`/`escrita`/`bloqueado_pagamento`), cota semanal e política vigente. |
| `abrir` | Escrita | `ativa?` (padrão `false`) | Reutiliza aba `https://muse.ai/*` visível ou abre em 2º plano no grupo roxo `CorpPane` com emulação de foco (`Emulation.setFocusEmulationEnabled`), respeitando `modo`, `dominios_bloqueados` e `perguntar_dominio_novo`. |
| `listar_conversas` | Leitura | `tabId?` | Carimba UUIDs via `__reactFiber` (`data-muse-thread-id`) e lista conversas paralelas e canais (`id`, `titulo`, `ativa`, `nao_lida`, `tempo`, `canal`). |
| `abrir_conversa` | Escrita | `conversa_id?`, `titulo?`, `tabId?` | Abre a conversa da barra lateral por UUID exato ou correspondência de título. |
| `nova_conversa` | Escrita | `tabId?` | Inicia uma nova conversa paralela (`[data-testid="hatch-chat-compose"]`). |
| `enviar` | Escrita | `texto` (`1..=16000` chars), `tabId?` | Insere o texto no composer (`textarea` ou `contenteditable`) e envia por botão ou `Enter`. |
| `ler_mensagens` | Leitura | `limite?` (`1..=60`, padrão `20`), `tabId?` | Extrai as mensagens recentes da conversa aberta, truncadas com segurança, mais `gerando` e contagem de aprovações pendentes. |
| `esperar` | Leitura | `timeout_ms?` (`1000..=25000`, padrão `15000`), `observar_nao_lida?`, `tabId?` | Usa `MutationObserver` (sem polling em loop) e devolve imediatamente quando a Muse conclui (`concluido`), abre cartão (`aprovacao_pendente`) ou recebe não-lida (`nova_nao_lida`); se seguir gerando no prazo, devolve `em_andamento`. |
| `aprovar` | Escrita | `indice?` (`0..=64`, padrão `0`), `tabId?` | Inspeciona o cartão `[data-testid="hatch-inline-approval-card"]`, classifica risco, aplica política humana do Side Panel, valida anti-TOCTOU e clica apenas no botão primário de uso único (jamais aciona "Sempre permitir"). |
| `recusar` | Escrita | `indice?` (`0..=64`, padrão `0`), `tabId?` | Inspeciona com anti-TOCTOU e aciona o botão de recusa/cancelamento do cartão. |
| `parar` | Escrita | `tabId?` | Aciona o botão `Stop`/`Parar` quando há geração em andamento. |
| `cota` | Leitura | `tabId?` | Solicita atualização da cota RSC na ponte `MAIN` e devolve `{ percent_used, unlimited, reset_at, plan, topup_balance, status_subtitle, captured_at }`. |

## 2. Travas de segurança

1. **Restrição estrita de origem:** `muse` recusa qualquer aba fora de `https://muse.ai/*` (`ehUrlMuse`) e respeita `dominios_bloqueados`, `modo: grupo` e `modo: aprovar`.
2. **Bloqueio duro de pagamentos e conta:** cartões contendo termos de compra, pagamento, cartão, PIX, cobrança, fatura, assinatura, transferência ou exclusão/encerramento de conta são classificados como `bloqueado_pagamento` e **recusados incondicionalmente** (o agente deve acionar `chrome(acao: "ajuda")` ou `perguntar`).
3. **Política configurável no Side Panel (`muse_aprovacao`):**
   - `perguntar` (**padrão fail-closed**): toda aprovação de cartão da Muse AI exibe confirmação dedicada no Side Panel antes do clique.
   - `somente_leitura`: libera automaticamente apenas cartões classificados como `leitura`; cartões de `escrita` (ou sem texto suficiente) seguem exigindo confirmação no Side Panel.
4. **Anti-TOCTOU e uso único:** antes de clicar, o script na página revalida se o conteúdo do cartão não mudou desde a inspeção; e nunca abre o menu "Sempre permitir".
5. **Anti-exfiltração no Code Mode:** em `orq.chrome({ acao: "muse", operacao })`, as operações de escrita (`abrir`, `abrir_conversa`, `nova_conversa`, `enviar`, `aprovar`, `recusar`, `parar`) exigem sessão sem contaminação externa; operações de leitura (`estado`, `listar_conversas`, `ler_mensagens`, `esperar`, `cota`) seguem livres para leitura.
6. **Convivência na mesma aba:** a ponte `MAIN` é idempotente (`__corppaneMusePonteV1`), não injeta elementos na barra lateral e também escuta passivamente `muse-groups:quota-data` caso a extensão de organização de pastas esteja instalada na mesma aba.

## 3. Agente dedicado `@muse`

O preset canônico `"muse"` (`crates/equipe/src/modelos_agente.rs`) define o funcionário dedicado `@muse` (**Operador Meta Muse AI**, papel `executor`, especialidade `triagem`, `nivel_aprovacao: "arriscado"`, `usar_worktree: false`):

- Criação via API de equipe (`POST /equipe/funcionarios`):

```json
{
  "modeloAgente": "muse"
}
```

- Criação idempotente no serviço (`ServicoEquipe::garantir_agente_dedicado(&pessoa, "muse", ...)`): devolve o `@muse` existente sem sobrescrever customizações ou cria a partir do preset na primeira chamada.
- Os demais agentes da equipe delegam tarefas para `@muse` via `falar`, garantindo posse única da aba `muse.ai`, threads separadas por assunto e acompanhamento da cota semanal.
