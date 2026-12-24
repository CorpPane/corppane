# Atualização 1-clique sem depender de GitHub pago (Linux x86_64 e ARM64)

O botão **Configurações › Atualizações** do CorpPane funciona **100% sem GitHub Actions pago e sem GitHub Releases**, em dois modos oficiais:

1. **Modo `fonte` (Git local + compilação nativa — US$ 0/mês, `x86_64` e `aarch64`/ARM64):** funciona com **qualquer servidor Git** (Forgejo/Gitea próprio, Codeberg, GitLab, espelho bare via SSH na sua VPS ou GitHub via Git padrão). O botão **Procurar agora** faz `git fetch` do remoto configurado, lista os novos commits em **O que muda** e o botão **Atualizar para …** compila sem derrubar o serviço, faz backup, troca atomicamente, valida `/saude` e reverte sozinho se falhar.
2. **Modo `feed` (binários pré-compilados + assinatura Minisign Ed25519):** também **não depende do GitHub** — pode apontar `feed_url` para qualquer HTTPS estático gratuito, como **Cloudflare R2** (US$ 0 de egress) ou seu próprio servidor (`scripts/gerar-chaves-minisign-e-feed.mjs`).

---

## Como ativar o botão "Atualizar" em 2 passos (modo `fonte`)

### Passo 1 — Configurar `[cadernos.c8_instalacao]` em `servico.toml`

```toml
[cadernos.c8_instalacao]
repo_dir = "/opt/corppane/src"
# Qualquer remoto Git ou URL (ex.: "origin", "codeberg", "https://git.exemplo.com/corppane/corppane.git")
repo_remoto = "origin"
repo_branch = "main"
# Gatilho vigiado pelo systemd fora do cgroup do servidor (zero sudo no usuário do CorpPane)
gatilho_atualizacao = "/var/lib/corppane/prod/atualizar-pedido.json"
```

### Passo 2 — Ativar a unidade vigia do systemd (1 vez só)

```bash
sudo install -m 0644 deploy/systemd/corppane-atualizar.path /etc/systemd/system/
sudo install -m 0644 deploy/systemd/corppane-atualizar.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now corppane-atualizar.path
```

Por que usar `corppane-atualizar.path`?
- O `servico` roda sem privilégio (`corppane-prod`) e **não precisa de `sudo`**.
- Quando você clica em **Atualizar para …** na tela, o `servico` grava atomicamente `atualizar-pedido.json`.
- O `systemd` dispara `corppane-atualizar.service` **no próprio cgroup isolado**, garantindo que o `systemctl restart corppane-servico@prod` nunca mate o processo atualizador no meio da troca.

*(Em instalações de usuário único sem `corppane-atualizar.path`, basta omitir `gatilho_atualizacao`: o servidor aciona diretamente `<repo_dir>/scripts/atualizar-da-fonte.sh`.)*

---

## Uso manual direto no terminal

### Simular antes sem alterar nada
```bash
bash scripts/atualizar-da-fonte.sh --seco
```

### Atualizar com backup e rollback automático
```bash
sudo bash scripts/atualizar-da-fonte.sh \
  --repo /opt/corppane/src \
  --remoto origin \
  --branch main \
  --bin-dir /usr/local/bin \
  --dados /var/lib/corppane/prod \
  --servico corppane-servico@prod \
  --saude-url http://127.0.0.1:4190/saude
```

---

## Garantias de segurança do atualizador

1. **Zero indisponibilidade durante a compilação:** `cargo build --release --locked` roda com o `servico` atual no ar. Em VPS com < 6 GiB de RAM, ajusta `CARGO_BUILD_JOBS=2` automaticamente.
2. **Validação pré-troca:** testa `--help` nos binários compilados antes de parar qualquer serviço.
3. **Backup consistente de binários e bancos SQLite:** snapshot com timestamp em `<dados>/backups-atualizacao/<timestamp>-<sha>/` via `sqlite3 .backup` (ou cópia completa de `*.db*` como fallback).
4. **Troca atômica + `/saude` (até 120 s):** `install` para `.novo` + `mv -f`, reinício e espera por HTTP 200 (tempo folgado para migrações).
5. **Rollback completo (binário + banco):** se `/saude` falhar, devolve os binários **e** o retrato pré-migração dos bancos SQLite (evitando abrir esquema migrado no binário antigo) e sobe a versão anterior.
6. **Religada sem erros 5xx:** combinando com `deploy/systemd/corppane-servico@.socket` + `40-soquete.conf` + `45-killmode-mixed.conf`, as conexões ficam na fila do kernel durante a troca e passam com 0 erros 5xx.
