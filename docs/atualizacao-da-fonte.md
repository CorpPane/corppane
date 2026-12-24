# Atualização segura compilada do código-fonte (Linux x86_64 e ARM64)

O CorpPane suporta dois modelos de atualização:

1. **Pelo código-fonte (`scripts/atualizar-da-fonte.sh`) — padrão atual para self-hosted (`x86_64` e `aarch64`/ARM64):** compila direto na máquina sem depender de pacotes binários publicados.
2. **Por feed assinado Minisign (`Configurações › Atualizações`):** opcional para quem mantém um servidor próprio de releases binários assinados (`scripts/gerar-chaves-minisign-e-feed.mjs` + `[cadernos.c8_instalacao]` em `servico.toml`).

> Se a sua instalação roda compilada do código-fonte sem `[cadernos.c8_instalacao]` preenchido, o botão **Procurar agora** na tela responde `atualizacao.nao_configurada` de propósito (falha fechada sem baixar binário não assinado). Use o script abaixo.

---

## Uso rápido

### 1. Simular antes sem tocar em nada
```bash
bash scripts/atualizar-da-fonte.sh --seco
```

### 2. Aplicar atualização com backup e rollback automático
```bash
sudo bash scripts/atualizar-da-fonte.sh \
  --repo /caminho/do/corppane \
  --branch main \
  --bin-dir /usr/local/bin \
  --dados /var/lib/corppane/prod \
  --servico corppane-servico@prod \
  --saude-url http://127.0.0.1:4190/saude
```

Para reiniciar também a unidade do `motor` após confirmar que o servidor subiu saudável:
```bash
sudo bash scripts/atualizar-da-fonte.sh \
  --servico-motor motor.service \
  --motor-user
```

---

## O que o script garante

1. **Zero indisponibilidade durante a compilação:** `cargo build --release --locked` roda enquanto o `servico` atual continua atendendo normalmente. Em máquinas com menos de 6 GiB de RAM, ajusta automaticamente `CARGO_BUILD_JOBS=2`.
2. **Sanidade antes da troca:** valida os executáveis recém-compilados (`--help`) antes de parar qualquer serviço.
3. **Backup consistente de binários e bancos SQLite:** grava um retrato com timestamp em `<dados>/backups-atualizacao/<timestamp>-<sha>/` usando `sqlite3 .backup` quando `sqlite3` está disponível (ou cópia completa de `*.db*` como fallback).
4. **Troca atômica + verificação de `/saude`:** instala para `.novo` e faz `mv -f`, reinicia a unidade `systemd` e aguarda até `120 s` (configurável por `--timeout-saude`) por HTTP 200 em `/saude` — tempo folgado para migrações de banco.
5. **Rollback completo (binário + banco):** se `/saude` não responder 200 no prazo, o script para o serviço, devolve **os binários anteriores e o retrato pré-migração dos bancos SQLite** (evitando que a versão antiga tente abrir esquema já migrado pela versão nova) e sobe o serviço anterior de volta.

---

## Dica: religada sem erros 5xx (`systemd` socket activation)

Para eliminar os 2–9 segundos de erro 5xx durante o `systemctl restart`, ative a unidade de socket em `deploy/systemd/`:

- `deploy/systemd/corppane-servico@.socket` — mantém a porta TCP aberta no `systemd` enquanto o `servico` reinicia;
- `deploy/systemd/corppane-servico@.service.d/40-soquete.conf` — entrega o descritor herdado ao processo novo;
- `deploy/systemd/corppane-servico@.service.d/45-killmode-mixed.conf` — evita encerrar scripts filhos de rotina durante a troca de versão.

Com o socket ativo, requisições que chegam no instante da troca aguardam na fila do kernel e são atendidas normalmente assim que o novo binário termina de subir.
