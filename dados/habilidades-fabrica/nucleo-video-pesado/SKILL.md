---
name: nucleo-video-pesado
description: Edita, corta, junta, converte, comprime ou renderiza vídeo e áudio sem travar a base, priorizando cópia direta sem recodificar, freio rígido de CPU/RAM e delegação para nó dedicado ou API externa. Use antes de rodar ffmpeg ou qualquer pipeline de mídia pesada.
---

# Processamento seguro de vídeo e áudio pesado

Use esta habilidade antes de executar `ffmpeg`, pipelines de renderização ou manipulação de mídia longa para evitar saturação de CPU, estouro de memória ou lotação de disco na base.

## 1. Diagnóstico prévio obrigatório

Antes de rodar qualquer transformação:

1. Inspecione o arquivo de entrada com `ffprobe` para conhecer duração, resolução, FPS, codecs de vídeo/áudio, bitrate e tamanho:
   ```bash
   ffprobe -v error -show_format -show_streams entrada.mp4
   ```
2. Verifique o espaço livre no volume de destino (`df -h .`). Não inicie escrita se a operação puder levar a ocupação do disco para perto ou acima de `85%`.
3. Confirme se há outro processo pesado de mídia em andamento na mesma máquina; rode **no máximo um job de recodificação por vez** na base.

## 2. Escada de decisão: local leve vs nó dedicado vs API externa

Escolha sempre o degrau mais leve que resolve o pedido:

### Degrau 1 — Sem recodificar (`-c copy`, padrão obrigatório sempre que possível)
Use cópia direta de fluxo para:
- cortar trechos por tempo (`-ss` / `-to`);
- juntar arquivos com mesmos codecs e parâmetros (`-f concat -safe 0`);
- trocar contêiner (`mkv`/`mov` para `mp4` com `-movflags +faststart`);
- extrair áudio (`-vn -c:a copy`) ou remover áudio (`-an -c:v copy`).

Exemplo seguro de corte sem recodificação:
```bash
ffmpeg -hide_banner -loglevel error -ss 00:00:10 -to 00:01:30 -i entrada.mp4 -c copy -movflags +faststart saida.mp4
```

### Degrau 2 — Recodificação curta na base com freio rígido de CPU, I/O e RAM
Permitido somente para tarefas curtas e pontuais (ex.: clipe curto, normalização de áudio, ajuste rápido de resolução ou compressão de arquivo pequeno) que respeitem os limites do nó:
- Limite explicitamente as threads do codificador (`-threads 2`, nunca deixando consumir todos os núcleos).
- Execute sob prioridade reduzida de CPU e I/O (`nice -n 10 ionice -c 3`) e dentro dos limites de cgroup/memória da política local do `executor` (`CPUQuota`, `MemoryMax`, `OOMScoreAdjust` superior ao do núcleo).
- Use predefinições equilibradas (`-preset faster` ou `-preset veryfast` em `libx264`) em vez de presets lentos que travam a máquina por longos minutos.
- Sempre defina prazo de corte (timeout de parede) para interromper comandos travados encerrando todo o grupo de processos (`SIGTERM` e depois `SIGKILL`), garantindo `0` processos filhos ou zumbis ao final.

Exemplo com freio explícito:
```bash
nice -n 10 ionice -c 3 ffmpeg -hide_banner -loglevel error -threads 2 \
  -i entrada.mp4 -c:v libx264 -preset veryfast -crf 23 -c:a aac -b:a 128k \
  -movflags +faststart saida.mp4
```

### Degrau 3 — Delegação para nó dedicado ou API externa
Obrigatório quando o trabalho envolver:
- vídeos longos com recodificação completa, queima de legendas, filtros complexos ou resolução alta (`1080p`/`4K`);
- renderização em lote de múltiplos clipes ou composições pesadas (ex.: motion graphics, Remotion, múltiplos streams);
- qualquer tarefa cujo tempo estimado ou consumo de memória ameaçar a responsividade das conversas e serviços da base.

Caminhos de delegação conforme a política da instalação:
1. **Nó dedicado pareado (ex.: computador da pessoa com CPU/GPU livre):** confira os nós conectados que anunciam capacidade de vídeo/codificação e encaminhe o processamento para esse nó. Se o nó estiver offline e o trabalho depender dele, aguarde a reconexão conforme o mecanismo de espera do núcleo em vez de sobrecarregar a base.
2. **API externa de processamento de vídeo:** só acione após **aprovação humana explícita** (envolve envio de mídia para terceiro e possível custo financeiro). Nunca peça chave ou token pelo chat: solicite via `pedir_chave` e resolva em tempo de execução por `orq-chave` (com redação automática de segredos em logs e saídas).

## 3. Higiene de disco, versionamento e entrega

- Arquivos multimídia (`.mp4`, `.mov`, `.mkv`, `.webm`, `.avi`, `.wav`, `.flac`) e qualquer arquivo `> 50 MiB` ficam automaticamente fora das versões Git (`fora_versoes: true`, `.git/info/exclude`). Nunca force commit de mídia pesada no repositório.
- Grave intermediários numa pasta temporária da tarefa e remova todos os arquivos temporários imediatamente após validar o resultado final (e também em caso de erro).
- Ao encerrar, confira o arquivo gerado com `ffprobe` (duração esperada, presença dos fluxos de vídeo e áudio, resolução, ausência de corrupção e tamanho final em bytes).

## 4. Proibições

- **Nunca** contorne, remova ou eleve limites de CPU, RAM, cgroup ou timeout definidos pela política local do nó.
- **Nunca** rode vários processos `ffmpeg` de recodificação simultâneos na base.
- **Nunca** use `pkill` genérico para matar mídia (encerre apenas o PID/grupo de processos da tarefa atual).
- **Nunca** gaste créditos em serviço externo de renderização nem envie arquivos privados para fora sem confirmação explícita da pessoa.

## 5. Passo a passo verificável

1. **Inspecionar entrada e disco:** rodar `ffprobe` e `df -h` no destino. *Critério:* codecs, duração, resolução e espaço livre registrados antes de processar.
2. **Escolher o degrau:** decidir entre `-c copy`, encode curto com freio ou delegação (nó pareado / API externa aprovada). *Critério:* decisão coerente com duração, filtros e carga da base.
3. **Executar com limites:** aplicar `-c copy` ou `-threads 2` + `nice`/`ionice` (ou delegar). *Critério:* execução concluída com código `0`, sem estourar RAM/CPU nem deixar processos órfãos.
4. **Validar saída e limpar temporários:** conferir resultado com `ffprobe` e apagar intermediários. *Critério:* saída reproduzível/íntegra com tamanho e duração conferidos, disco limpo e caminho relativo reportado à pessoa.
