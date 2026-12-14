---
name: nucleo-playground
description: Empacota e opera programas em contêiner com isolamento local estrito em 127.0.0.1, sem privilégios extras, limites de CPU e RAM, hibernação por ociosidade e persistência limpa. Use quando for subir, ajustar ou revisar serviços em Docker publicados pela borda do núcleo.
---

# Empacotamento e operação segura de programas em contêiner

Use esta habilidade ao empacotar, configurar ou manter programas em contêiner (ex.: ferramentas self-hosted, protótipos com backend ou serviços auxiliares publicados no modo `docker` de `Publicados`), garantindo isolamento local estrito e previsibilidade de recursos na base.

## 1. Rede estritamente em loopback (`127.0.0.1`)

1. **Bind exclusivo em `127.0.0.1`:** toda publicação de porta de contêiner DEVE usar `-p 127.0.0.1:<porta_local>:<porta_interna>` (ou equivalente no `compose.yml`).
   - **Nunca** use `-p <porta>:<porta>` nem `0.0.0.0:<porta>`: o Docker cria regras NAT que contornam o firewall de entrada do host e expõem o serviço diretamente na internet (`exposto_por_conteiner`).
2. **Alocação limpa de porta (`1024..=65535`):**
   - Escolha uma `porta_local` única que não colida com o núcleo, apps hospedados, apps manuais nem outros publicados.
   - Nunca publique nem exponha portas proibidas (`2375`, `4243`, `2379`, `2380`, `10250`, `10255`) nem deixe bancos, caches ou filas (ex.: `5432`, `6379`, `3306`, `27017`, `9200`) acessíveis fora da rede interna da pilha.
3. **Isolamento de rede do contêiner:**
   - Crie uma rede bridge dedicada por serviço/pilha.
   - **Nunca** use `--network=host`.
   - Bloqueie acesso do contêiner ao endereço de metadata (`169.254.169.254`) e a serviços internos de outros projetos.
   - Toda exposição HTTP/HTTPS para usuários passa exclusivamente pela borda do núcleo (`Publicados` modo `docker`, habilidade `nucleo-publicar`).

## 2. Endurecimento e mínimo privilégio

Aplique por padrão em todo contêiner:
- `--security-opt=no-new-privileges:true`
- `--cap-drop=ALL` (adicione apenas uma capacidade mínima se tecnicamente inevitável e justificada; **nunca** `--privileged`)
- imagem base fixada por versão/tag estável ou digest SHA-256 (evite `:latest` solto em serviço persistente)
- processo interno rodando sem root sempre que a imagem suportar
- **proibição de montagens perigosas:** nunca monte `/var/run/docker.sock`, `/etc`, `/root`, pastas de cofres/bancos do núcleo nem raízes de áreas não relacionadas.

## 3. Limites rígidos de CPU, RAM, processos e logs

Defina limites explícitos em todo contêiner para impedir que um serviço trave a base (alinhados ao contrato `C4-28.1`):
- **Memória (`MemoryMax`):** faixa `64..=4096 MiB` (padrão `512 MiB`), com swap desabilitado (`--memory-swap` igual a `--memory` / `MemorySwapMax=0`).
- **CPU (`CPUQuota`):** faixa `10..=400%` (padrão `100%`, ex.: `--cpus=1.0`).
- **Processos (`PidsLimit`):** padrão `128` (`--pids-limit=128`).
- **Rotação de logs:** configure driver `json-file` com `max-size: "10m"` e `max-file: "3"` para evitar consumo descontrolado de disco.

Exemplo mínimo seguro de especificação:
```yaml
services:
  app:
    image: exemplo/servico:1.4.2
    ports:
      - "127.0.0.1:18080:8080"
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    mem_limit: 512m
    memswap_limit: 512m
    cpus: 1.0
    pids_limit: 128
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    volumes:
      - dados_servico:/data
    networks:
      - rede_servico

volumes:
  dados_servico:

networks:
  rede_servico:
    driver: bridge
```

## 4. Hibernação por ociosidade e wake sob demanda

- No modo `docker` de `Publicados`, o núcleo hiberna automaticamente contêineres sem acesso há **`7 dias`** (`hibernar_inativo = 1`), executando `docker stop` com timeout de `15 s` **sem apagar o contêiner nem o volume de dados**.
- Ao chegar requisição **já autorizada** (respeitando `visibilidade` e liberação `PUB-15`), o proxy acorda o contêiner em regime `single-flight` e aguarda a porta local responder por até `30 s` (devolvendo `503` com `Retry-After: 3` se ainda estiver inicializando). Visitante não autorizado nunca acorda o contêiner.
- Garanta que o entrypoint do contêiner trate `SIGTERM` (PID 1 limpo ou `init: true`) para fechar conexões e descarregar escrita em `<= 15 s`.
- Desligue a hibernação (`hibernar_inativo = 0`) apenas com decisão administrativa explícita quando o programa precisar operar sem interrupção (ex.: jobs internos contínuos ou webhooks).

## 5. Segredos, persistência e backup limpo

1. **Dados persistentes:** grave estado exclusivamente em volume nomeado próprio ou pasta de dados dedicada fora do repositório Git; nunca confie na camada gravável efêmera do contêiner.
2. **Segredos fora do repositório:** nunca coloque senhas, tokens ou chaves no `Dockerfile`, `compose.yml` versionado nem `nucleo-play.json`. Peça credenciais via `pedir_chave` e injete em tempo de execução a partir do cofre (`orq-chave` ou arquivo de ambiente `0600` fora das versões).
3. **Backup consistente antes de mudar versão ou remover:**
   - Para SQLite em WAL: extraia snapshot exclusivamente com `VACUUM INTO` seguido de `PRAGMA integrity_check` (nunca `cp` direto de `.db` aberto).
   - Para bancos em contêiner (ex.: Postgres): gere dump lógico verificado antes de atualizar a imagem.
4. **Remoção segura:** excluir um publicado `docker` exige confirmação explícita declarando se o volume de dados será preservado ou apagado (Nível 3 administrativo ao remover volume ou item público).

## 6. Passo a passo verificável

1. **Definir arquitetura e porta:** escolher imagem versionada, porta loopback livre (`1024..=65535`), rede dedicada e limites de RAM/CPU/PIDs. *Critério:* zero uso de `0.0.0.0`, `--network=host`, `--privileged` ou `docker.sock`.
2. **Configurar segredos e volumes:** separar estado em volume nomeado e obter credenciais via cofre (`pedir_chave` / `orq-chave`). *Critério:* zero segredo em arquivos versionados.
3. **Subir e conferir exposição local:** iniciar o contêiner e verificar com `docker ps` e `ss -ltn` que a porta escuta exclusivamente em `127.0.0.1:<porta_local>`. *Critério:* resposta saudável no laço local e `0` portas expostas em `0.0.0.0`/`[::]`.
4. **Conferir desligamento gracioso e borda:** validar resposta a `SIGTERM` dentro de `15 s` e publicar via `Publicados` (`nucleo-publicar`) com a visibilidade confirmada pela pessoa. *Critério:* acesso funcionando somente pela borda isolada, com persistência intacta após reinício.
