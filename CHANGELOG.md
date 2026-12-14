# Registro de mudanças

O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e o projeto pretende seguir [Versionamento Semântico](https://semver.org/lang/pt-BR/) a partir da primeira versão publicada.

Ainda não há versão publicada. Todos os pacotes estão em `0.1.0` e a API `/api/v1` e o contrato motor ↔ servidor podem mudar sem aviso.

## [Não publicado]

### Adicionado

- Motor de agentes: sessões pelo Agent Client Protocol, política local do dono da máquina, pareamento com o servidor e contrato versão 1 (`docs/contrato.md`).
- Servidor com API `/api/v1`, portal web embutido e armazenamento em SQLite.
- Crates de domínio: pessoas e permissões, agenda, conectores e cofre, arquivos e eventos, wiki, regras, publicação, navegadores, ferramentas MCP, acesso a servidores por SSH.
- Extensão de navegador (painel lateral).
- Cascas de desktop (Tauri 2) e de celular (Capacitor 8), ainda sem aplicativo instalável.
- Licença Sustainable Use License 1.0, titular Nerd Software House LTDA (`LICENSE`, `NOTICE`, `TRADEMARKS.md`) e acordo de contribuição (`CLA.md`).
- Preparo para hospedagem em repositório remoto: `README.md` do produto, `SECURITY.md`, integração contínua em `.github/workflows/ci.yml`, conferência de publicação (`scripts/conferir-publicacao.mjs`) e roteiros em `docs/publicacao/`.

### Em aberto

- Instaladores e canal de atualização.
- Suporte a Windows e macOS no motor.
