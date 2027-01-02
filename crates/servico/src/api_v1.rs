//! Contrato HTTP/SSE fechado `/api/v1/*` (Caderno 2, C-18 a C-26).
//!
//! C-2: nenhuma regra de negócio nova aqui. Cada rota chama a mesma função
//! da interface de consumo do Caderno 1 (autorização S-21 a S-24, S-8,
//! idempotência S-29 a S-31, projeção S-35, limites S-45, erro S-44) e só
//! ajusta o formato da resposta ao contrato v1.1. A lista `ROTAS` é a mesma
//! de `docs/api-v1.schema.json`, conferida em teste (C-26).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde_json::{Value, json};

use crate::api::{self, ErroApi, OpFluxo, R};
use crate::autenticacao::Ator;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, util};

pub mod c3_aparencia;
pub mod passos_atualizacao;
pub mod sessoes_lembretes;

/// Todas as rotas `/api/v1/*` (método, caminho no formato OpenAPI).
pub const ROTAS: &[(&str, &str)] = &[
    ("POST", "/api/v1/sessao-web/entrar"),
    ("GET", "/api/v1/sessao-web/atual"),
    ("POST", "/api/v1/sessao-web/sair"),
    ("PUT", "/api/v1/sessao-web/area-ativa"),
    ("GET", "/api/v1/areas"),
    ("POST", "/api/v1/areas"),
    ("PATCH", "/api/v1/areas/{id}"),
    ("POST", "/api/v1/areas/{id}/arquivar"),
    ("POST", "/api/v1/areas/{id}/desarquivar"),
    ("GET", "/api/v1/areas/{area}/arquivos/arvore"),
    ("GET", "/api/v1/areas/{area}/arquivos/buscar"),
    ("GET", "/api/v1/areas/{area}/arquivos/texto"),
    ("GET", "/api/v1/areas/{area}/arquivos/conteudo"),
    ("HEAD", "/api/v1/areas/{area}/arquivos/conteudo"),
    ("PUT", "/api/v1/areas/{area}/arquivos/conteudo"),
    ("GET", "/api/v1/areas/{area}/arquivos/previa"),
    ("GET", "/api/v1/areas/{area}/arquivos/miniatura"),
    ("GET", "/api/v1/areas/{area}/arquivos/pdf/meta"),
    ("GET", "/api/v1/areas/{area}/arquivos/pdf/pagina/{n}"),
    ("GET", "/api/v1/areas/{area}/arquivos/pdf/original"),
    ("POST", "/api/v1/areas/{area}/arquivos/criar"),
    ("POST", "/api/v1/areas/{area}/arquivos/renomear"),
    ("DELETE", "/api/v1/areas/{area}/arquivos/item"),
    ("GET", "/api/v1/areas/{area}/arquivos/versoes"),
    ("GET", "/api/v1/nos"),
    ("PATCH", "/api/v1/nos/{no}"),
    ("GET", "/api/v1/nos/{no}/estado"),
    ("GET", "/api/v1/nos/{no}/metricas"),
    ("POST", "/api/v1/nos/{no}/sondar"),
    ("POST", "/api/v1/nos/{no}/logins-cli/github"),
    ("POST", "/api/v1/nos/{no}/logins-cli/wrangler"),
    ("POST", "/api/v1/nos/{no}/logins-cli/conferir"),
    ("PUT", "/api/v1/nos/{no}/autorizados"),
    ("POST", "/api/v1/nos/{no}/revogar"),
    ("POST", "/api/v1/nos/pareamento"),
    ("GET", "/api/v1/nos/pareamentos"),
    ("POST", "/api/v1/nos/pareamentos/{id}/confirmar"),
    ("POST", "/api/v1/nos/pareamentos/{id}/recusar"),
    ("GET", "/api/v1/sessoes"),
    ("POST", "/api/v1/sessoes"),
    ("GET", "/api/v1/sessoes/{sessao}"),
    ("PATCH", "/api/v1/sessoes/{sessao}"),
    ("GET", "/api/v1/sessoes/{sessao}/eventos"),
    ("GET", "/api/v1/sessoes/{sessao}/fluxo"),
    ("POST", "/api/v1/sessoes/{sessao}/mensagens"),
    ("POST", "/api/v1/sessoes/{sessao}/parar"),
    ("POST", "/api/v1/sessoes/{sessao}/fechar"),
    ("POST", "/api/v1/sessoes/{sessao}/concluir"),
    ("PUT", "/api/v1/sessoes/{sessao}/visibilidade"),
    ("GET", "/api/v1/sessoes/{sessao}/fila"),
    ("PATCH", "/api/v1/sessoes/{sessao}/fila/{item}"),
    ("DELETE", "/api/v1/sessoes/{sessao}/fila/{item}"),
    ("POST", "/api/v1/sessoes/{sessao}/fila/soltar"),
    ("POST", "/api/v1/sessoes/{sessao}/fila/{item}/promover"),
    ("GET", "/api/v1/permissoes"),
    ("POST", "/api/v1/permissoes/{pedido}/responder"),
    ("GET", "/api/v1/fluxo"),
    // CADERNO-10 v1.6 (`C10-29`): contas de agentes, login conduzido, verificação e conta da conversa.
    ("GET", "/api/v1/config/agentes/contas"),
    ("POST", "/api/v1/config/agentes/contas"),
    ("PATCH", "/api/v1/config/agentes/contas/{conta_id}"),
    ("DELETE", "/api/v1/config/agentes/contas/{conta_id}"),
    ("PUT", "/api/v1/config/agentes/contas/{conta_id}/chave"),
    ("PUT", "/api/v1/config/agentes/contas/{conta_id}/acessos"),
    // Compartilhar conta de IA pessoal (`docs/contas-compartilhadas.md`).
    ("GET", "/api/v1/config/agentes/contas/{conta_id}/concessoes"),
    (
        "POST",
        "/api/v1/config/agentes/contas/{conta_id}/concessoes",
    ),
    ("GET", "/api/v1/config/agentes/concessoes"),
    ("DELETE", "/api/v1/config/agentes/concessoes/{id}"),
    (
        "PUT",
        "/api/v1/config/agentes/contas/{conta_id}/tetos-pessoa",
    ),
    (
        "GET",
        "/api/v1/config/agentes/contas/{conta_id}/consumo-pessoas",
    ),
    (
        "POST",
        "/api/v1/config/agentes/contas/{conta_id}/reautenticar",
    ),
    (
        "POST",
        "/api/v1/config/agentes/contas/{conta_id}/materializar",
    ),
    ("GET", "/api/v1/config/agentes/contas/logins/{login_id}"),
    (
        "POST",
        "/api/v1/config/agentes/contas/logins/{login_id}/assumir",
    ),
    (
        "POST",
        "/api/v1/config/agentes/contas/logins/{login_id}/codigo",
    ),
    (
        "POST",
        "/api/v1/config/agentes/contas/logins/{login_id}/conferir",
    ),
    (
        "POST",
        "/api/v1/config/agentes/contas/logins/{login_id}/cancelar",
    ),
    ("POST", "/api/v1/config/agentes/contas/{conta_id}/conferir"),
    (
        "POST",
        "/api/v1/config/agentes/contas/{conta_id}/redefinicao-limite",
    ),
    (
        "POST",
        "/api/v1/config/agentes/contas/{conta_id}/verificacao",
    ),
    (
        "POST",
        "/api/v1/config/agentes/contas/{conta_id}/verificacao-concluida",
    ),
    ("GET", "/api/v1/config/agentes/contas/{conta_id}/modelos"),
    ("POST", "/api/v1/config/agentes/contas/importar"),
    ("POST", "/api/v1/config/agentes/contas/adotar"),
    ("POST", "/api/v1/config/agentes/contas/{conta_id}/residuos"),
    (
        "POST",
        "/api/v1/config/agentes/provedores/{provedor}/provar",
    ),
    (
        "POST",
        "/api/v1/config/agentes/provedores/{provedor}/liberar",
    ),
    ("GET", "/api/v1/config/agentes/regras"),
    ("PUT", "/api/v1/config/agentes/regras"),
    ("PUT", "/api/v1/config/agentes/fila"),
    ("GET", "/api/v1/config/agentes/consumo"),
    ("GET", "/api/v1/sessoes/{sessao}/conta"),
    ("PUT", "/api/v1/sessoes/{sessao}/conta"),
    // Troca inline de agente/modelo com 1 thread -> N sessões (`troca_agente.rs`).
    ("GET", "/api/v1/sessoes/{sessao}/agentes"),
    ("POST", "/api/v1/sessoes/{sessao}/trocar-agente"),
    ("DELETE", "/api/v1/sessoes/{sessao}/trocar-agente"),
    // CADERNO-6 v1.5 (`C6-22`, `C6-24`): limites consolidados por grupo_cota e esperas por limite.
    ("GET", "/api/v1/agentes/limites"),
    ("GET", "/api/v1/agenda/esperas/limite"),
    ("DELETE", "/api/v1/agenda/esperas/limite/{id}"),
    // Onda 3 (`PS-N1..N5`, `PS-C1..C5`, `CM-20.5`, `CM-22.4..22.6`): navegador interno, terminal PTY e apps/ponte.
    ("GET", "/api/v1/areas/{area}/navegador/estado"),
    ("GET", "/api/v1/areas/{area}/navegador/abas"),
    ("POST", "/api/v1/areas/{area}/navegador/abas"),
    ("DELETE", "/api/v1/areas/{area}/navegador/abas/{aba_id}"),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/ativar",
    ),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/navegar",
    ),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/voltar",
    ),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/avancar",
    ),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/recarregar",
    ),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/redimensionar",
    ),
    ("POST", "/api/v1/areas/{area}/navegador/abas/{aba_id}/modo"),
    ("GET", "/api/v1/areas/{area}/navegador/abas/{aba_id}/fluxo"),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/entrada",
    ),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/copiar",
    ),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/captura",
    ),
    (
        "POST",
        "/api/v1/areas/{area}/navegador/abas/{aba_id}/upload",
    ),
    ("POST", "/api/v1/areas/{area}/navegador/encerrar"),
    ("GET", "/api/v1/areas/{area}/terminal/sessoes"),
    ("POST", "/api/v1/areas/{area}/terminal/sessoes"),
    ("GET", "/api/v1/areas/{area}/terminal/sessoes/{id}/fluxo"),
    ("POST", "/api/v1/areas/{area}/terminal/sessoes/{id}/entrada"),
    (
        "POST",
        "/api/v1/areas/{area}/terminal/sessoes/{id}/redimensionar",
    ),
    ("POST", "/api/v1/areas/{area}/terminal/sessoes/{id}/sinal"),
    ("POST", "/api/v1/areas/{area}/terminal/sessoes/{id}/fechar"),
    ("GET", "/api/v1/apps"),
    ("PUT", "/api/v1/apps/fixados"),
    ("GET", "/api/v1/apps/telas"),
    ("POST", "/api/v1/apps/{app}/bilhete"),
    ("POST", "/api/v1/conversas/rascunhos/{id}/abrir"),
    // I-2 (PLANO-I2 §4): cadernos 3 a 7 e 11. Registradas pela fatia zero (I-2·0) e respondendo
    // `501 servidor.nao_ligado` até a fatia de cada bloco ligar; cada bloco é o `ROTAS` do módulo.
    // I-2a (`c3_pessoas.rs`): C3 pessoas, convites, política de segurança, e-mail de envio e desafios Nível 3/titular.
    ("GET", "/api/v1/config/pessoas"),
    ("GET", "/api/v1/config/pessoas/{pessoa}"),
    ("PATCH", "/api/v1/config/pessoas/{pessoa}"),
    ("GET", "/api/v1/config/pessoas/{pessoa}/impacto-desativacao"),
    ("POST", "/api/v1/config/pessoas/{pessoa}/encerrar-sessoes"),
    ("POST", "/api/v1/config/pessoas/{pessoa}/link-redefinicao"),
    ("POST", "/api/v1/config/pessoas/{pessoa}/reativar"),
    ("POST", "/api/v1/config/pessoas/{pessoa}/resetar-2fa"),
    ("POST", "/api/v1/config/pessoas/{pessoa}/suspender"),
    ("GET", "/api/v1/config/convites"),
    ("POST", "/api/v1/config/convites"),
    ("DELETE", "/api/v1/config/convites/{id}"),
    ("POST", "/api/v1/convites/validar"),
    ("POST", "/api/v1/convites/aceitar"),
    ("PUT", "/api/v1/config/seguranca/politica"),
    ("GET", "/api/v1/config/email-envio"),
    ("PUT", "/api/v1/config/email-envio"),
    ("DELETE", "/api/v1/config/email-envio"),
    ("POST", "/api/v1/auth/nivel3/desafios"),
    ("GET", "/api/v1/auth/nivel3/desafios/{id}"),
    ("POST", "/api/v1/auth/nivel3/desafios/{id}/confirmar"),
    ("POST", "/api/v1/auth/titular/desafios"),
    ("GET", "/api/v1/auth/titular/desafios/{id}"),
    ("POST", "/api/v1/auth/titular/desafios/{id}/confirmar"),
    // I-2b (`c3_conta.rs`): C3 a própria conta (senha, sessões, TOTP, códigos, passkeys) e o login forte.
    ("GET", "/api/v1/config/conta"),
    ("PATCH", "/api/v1/config/conta"),
    ("POST", "/api/v1/config/conta/senha"),
    ("GET", "/api/v1/config/conta/sessoes"),
    ("DELETE", "/api/v1/config/conta/sessoes"),
    ("DELETE", "/api/v1/config/conta/sessoes/outras"),
    ("DELETE", "/api/v1/config/conta/sessoes/{id}"),
    ("POST", "/api/v1/config/conta/dois-passos/iniciar"),
    ("POST", "/api/v1/config/conta/dois-passos/confirmar"),
    ("POST", "/api/v1/config/conta/dois-passos/desativar"),
    (
        "POST",
        "/api/v1/config/conta/dois-passos/codigos-recuperacao/regenerar",
    ),
    ("GET", "/api/v1/config/conta/passkeys"),
    ("DELETE", "/api/v1/config/conta/passkeys/{id}"),
    ("POST", "/api/v1/config/conta/passkeys/registrar/iniciar"),
    ("POST", "/api/v1/config/conta/passkeys/registrar/concluir"),
    ("POST", "/api/v1/sessao-web/dois-passos/verificar"),
    ("POST", "/api/v1/sessao-web/passkey/iniciar"),
    ("POST", "/api/v1/sessao-web/passkey/concluir"),
    ("POST", "/api/v1/sessao-web/recuperar-senha"),
    ("POST", "/api/v1/sessao-web/redefinir-senha"),
    // I-2c (`c3_admin.rs`): C3 áreas (leitura e membros, com cascatas), backup R2 e ajudante.
    ("GET", "/api/v1/areas/{id}"),
    ("PUT", "/api/v1/areas/{id}/membros"),
    ("DELETE", "/api/v1/areas/{id}/membros/{pessoa}"),
    ("GET", "/api/v1/config/backup"),
    ("PUT", "/api/v1/config/backup"),
    ("POST", "/api/v1/config/backup/agora"),
    ("POST", "/api/v1/config/backup/restaurar"),
    ("GET", "/api/v1/config/ajudante/estado"),
    ("GET", "/api/v1/config/ajudante/operacoes"),
    ("POST", "/api/v1/config/ajudante/pacotes"),
    ("POST", "/api/v1/config/ajudante/isolamento/conferir"),
    // I-2d (`c4_apps.rs`): C4 administração de apps, atalhos e publicados.
    ("GET", "/api/v1/apps/manifestos"),
    ("GET", "/api/v1/apps/{app}"),
    ("GET", "/api/v1/apps/{app}/icone"),
    ("DELETE", "/api/v1/apps/{app}"),
    ("POST", "/api/v1/apps/{app}/publicar"),
    ("POST", "/api/v1/apps/{app}/parar"),
    ("POST", "/api/v1/apps/{app}/apagar/preparar"),
    ("PUT", "/api/v1/apps/{app}/acessos"),
    ("GET", "/api/v1/apps/{app}/publicacoes"),
    ("GET", "/api/v1/apps/{app}/registros"),
    ("GET", "/api/v1/apps/{app}/chaves"),
    ("POST", "/api/v1/apps/{app}/chaves"),
    ("DELETE", "/api/v1/apps/{app}/chaves/{nome}"),
    ("GET", "/api/v1/apps/atalhos"),
    ("POST", "/api/v1/apps/atalhos"),
    ("PATCH", "/api/v1/apps/atalhos/{id}"),
    ("DELETE", "/api/v1/apps/atalhos/{id}"),
    ("GET", "/api/v1/biblioteca"),
    ("GET", "/api/v1/publicados"),
    ("POST", "/api/v1/publicados"),
    ("PATCH", "/api/v1/publicados/{slug}"),
    ("DELETE", "/api/v1/publicados/{slug}"),
    ("POST", "/api/v1/publicados/{slug}/bilhete"),
    ("POST", "/api/v1/publicados/{slug}/liberar"),
    ("POST", "/api/v1/publicados/{slug}/ligar"),
    ("POST", "/api/v1/publicados/{slug}/republicar"),
    ("PUT", "/api/v1/publicados/{slug}/dominio"),
    ("DELETE", "/api/v1/publicados/{slug}/dominio"),
    // F1 da frente de plugins (`c4_plugins.rs`): plugins da pessoa e do agente dela, níveis 1 e 2.
    ("GET", "/api/v1/plugins"),
    ("POST", "/api/v1/plugins/inspecionar"),
    ("POST", "/api/v1/plugins/instalar"),
    ("POST", "/api/v1/plugins/{id}/ligar"),
    ("POST", "/api/v1/plugins/{id}/desligar"),
    ("DELETE", "/api/v1/plugins/{id}"),
    ("DELETE", "/api/v1/plugins/{id}/concessoes/{nome}"),
    ("POST", "/api/v1/plugins/{id}/ponte"),
    // : casca com bilhete (A1), rascunho por id (A2), administrador e chave geral (M8).
    ("POST", "/api/v1/plugins/{id}/abrir"),
    ("GET", "/api/v1/plugins/rascunhos"),
    ("GET", "/api/v1/plugins/rascunhos/{id}"),
    ("POST", "/api/v1/plugins/rascunhos/{id}/enviar"),
    ("POST", "/api/v1/plugins/rascunhos/{id}/dispensar"),
    ("GET", "/api/v1/plugins/admin"),
    ("POST", "/api/v1/plugins/admin/chave"),
    ("GET", "/api/v1/plugins/inspecoes/{id}/revisao"),
    ("POST", "/api/v1/plugins/inspecoes/{id}/revisar"),
    ("GET", "/api/v1/plugins/admin/revisor"),
    ("POST", "/api/v1/plugins/admin/revisor"),
    ("POST", "/api/v1/plugins/admin/revisao/liberar"),
    // I-2e (`c4_ponte.rs`): C4 ponte `/_nucleo/*` no domínio de apps, lançadores de troca única e prévia isolada.
    (
        "POST",
        "/api/v1/areas/{area}/arquivos/previa-isolada/bilhete",
    ),
    // I-2f (`c5_conteudo.rs`): C5 uploads retomáveis, prompts, habilidades, instruções e catálogo.
    ("POST", "/api/v1/uploads"),
    ("HEAD", "/api/v1/uploads/{id}"),
    ("PATCH", "/api/v1/uploads/{id}"),
    ("DELETE", "/api/v1/uploads/{id}"),
    ("POST", "/api/v1/uploads/{id}/concluir"),
    ("GET", "/api/v1/prompts"),
    ("POST", "/api/v1/prompts"),
    ("PATCH", "/api/v1/prompts/{id}"),
    ("DELETE", "/api/v1/prompts/{id}"),
    ("GET", "/api/v1/habilidades"),
    ("GET", "/api/v1/habilidades/integridade"),
    ("POST", "/api/v1/habilidades/inspecionar"),
    ("POST", "/api/v1/habilidades/instalar"),
    ("POST", "/api/v1/habilidades/pacote/inspecionar"),
    ("POST", "/api/v1/habilidades/pacote/instalar"),
    ("PATCH", "/api/v1/habilidades/{id}"),
    ("DELETE", "/api/v1/habilidades/{id}"),
    ("GET", "/api/v1/habilidades/{id}/roteiro"),
    ("POST", "/api/v1/habilidades/{id}/promover"),
    ("GET", "/api/v1/instrucoes/estado"),
    ("POST", "/api/v1/instrucoes/regenerar"),
    ("GET", "/api/v1/catalogo"),
    ("GET", "/api/v1/catalogo/itens/{id}"),
    ("GET", "/api/v1/catalogo/perfis"),
    ("POST", "/api/v1/catalogo/aplicar"),
    // I-2g (`c5_cofres.rs`): C5 cofres externos, chaves, pedidos de chave e descoberta de integrações.
    ("GET", "/api/v1/conexoes/cofres"),
    ("POST", "/api/v1/conexoes/cofres"),
    ("PATCH", "/api/v1/conexoes/cofres/{id}"),
    ("DELETE", "/api/v1/conexoes/cofres/{id}"),
    ("POST", "/api/v1/conexoes/cofres/{id}/testar"),
    ("GET", "/api/v1/conexoes/cofres/{id}/itens"),
    ("PUT", "/api/v1/conexoes/cofres/{id}/acessos"),
    ("PUT", "/api/v1/conexoes/cofres/{id}/credencial"),
    ("PUT", "/api/v1/conexoes/cofres/{id}/preferido"),
    ("GET", "/api/v1/conexoes/chaves"),
    ("POST", "/api/v1/conexoes/chaves"),
    ("PUT", "/api/v1/conexoes/chaves/{id}"),
    ("DELETE", "/api/v1/conexoes/chaves/{id}"),
    ("GET", "/api/v1/conexoes/chaves/pedidos"),
    ("POST", "/api/v1/conexoes/chaves/pedidos/{id}/guardar"),
    ("POST", "/api/v1/conexoes/chaves/pedidos/{id}/dispensar"),
    ("PUT", "/api/v1/conexoes/chaves/{id}/modelo"),
    ("GET", "/api/v1/conexoes/chaves/{id}/concessoes"),
    ("POST", "/api/v1/conexoes/chaves/{id}/concessoes"),
    ("DELETE", "/api/v1/conexoes/chaves/concessoes/{id}"),
    ("GET", "/api/v1/conexoes/integracoes/estado"),
    ("GET", "/api/v1/areas/{area}/chaves/soltas"),
    ("GET", "/api/v1/areas/{area}/integracoes/descoberta"),
    // I-2h (`c5_ditado.rs`): C5 ditado (transcrição) e glossário.
    ("GET", "/api/v1/config/ditado"),
    ("PUT", "/api/v1/config/ditado"),
    ("GET", "/api/v1/ditado/glossario"),
    ("POST", "/api/v1/ditado/glossario"),
    ("DELETE", "/api/v1/ditado/glossario/{id}"),
    // Z8 M6: edição de termo (`C5:472`, "edita ou remove").
    ("PATCH", "/api/v1/ditado/glossario/{id}"),
    ("POST", "/api/v1/ditado/transcrever"),
    ("POST", "/api/v1/ditado/aquecer"),
    // I-2i (`c5_versoes.rs`): C5 versões (diff, restaurar), prévia de Office e sincronização da área.
    ("GET", "/api/v1/areas/{area}/arquivos/versoes/{sha}/diff"),
    ("POST", "/api/v1/areas/{area}/arquivos/versoes/restaurar"),
    ("GET", "/api/v1/areas/{area}/arquivos/office/previa"),
    ("GET", "/api/v1/areas/{area}/versoes/sincronizacao"),
    ("PUT", "/api/v1/areas/{area}/versoes/sincronizacao"),
    ("POST", "/api/v1/areas/{area}/versoes/sincronizacao/pausar"),
    ("POST", "/api/v1/areas/{area}/versoes/sincronizar"),
    // I-2k (`c6_agenda.rs`): C6 rotinas, scripts, agendados, gatilhos, webhooks, bastidores e esperas por nó.
    ("GET", "/api/v1/agenda/rotinas"),
    ("POST", "/api/v1/agenda/rotinas"),
    ("DELETE", "/api/v1/agenda/rotinas/{id}"),
    ("GET", "/api/v1/agenda/rotinas/{id}/execucoes"),
    ("POST", "/api/v1/agenda/rotinas/{id}/aprovar"),
    ("POST", "/api/v1/agenda/rotinas/{id}/rodar"),
    ("POST", "/api/v1/agenda/rotinas/{id}/token"),
    ("POST", "/api/v1/agenda/rotinas/{id}/pausar"),
    ("POST", "/api/v1/agenda/rotinas/{id}/ligar"),
    ("GET", "/api/v1/agenda/scripts"),
    ("POST", "/api/v1/agenda/scripts"),
    ("PATCH", "/api/v1/agenda/scripts/{id}"),
    ("DELETE", "/api/v1/agenda/scripts/{id}"),
    ("POST", "/api/v1/agenda/scripts/{id}/aprovar"),
    ("POST", "/api/v1/agenda/scripts/{id}/rodar"),
    ("POST", "/api/v1/agenda/scripts/{id}/pausar"),
    ("POST", "/api/v1/agenda/scripts/{id}/ligar"),
    ("GET", "/api/v1/agenda/scripts/{id}/logs"),
    ("GET", "/api/v1/agenda/app-timers"),
    ("GET", "/api/v1/agenda/bastidores"),
    ("GET", "/api/v1/agenda/eventos"),
    ("GET", "/api/v1/areas/{area}/agenda/externas"),
    ("POST", "/api/v1/agenda/dono-lote"),
    ("POST", "/api/v1/agenda/aprovar-lote"),
    ("POST", "/api/v1/agenda/esperas/no"),
    ("POST", "/api/v1/agenda/esperas/no/{id}/cancelar"),
    ("POST", "/api/v1/agenda/esperas/no/{id}/seguir-sem-no"),
    ("GET", "/api/v1/agenda/gatilhos/fontes"),
    ("POST", "/api/v1/agenda/gatilhos/fontes"),
    ("PATCH", "/api/v1/agenda/gatilhos/fontes/{id}"),
    ("DELETE", "/api/v1/agenda/gatilhos/fontes/{id}"),
    ("GET", "/api/v1/agenda/gatilhos/chaves"),
    ("POST", "/api/v1/agenda/gatilhos/chaves"),
    ("PATCH", "/api/v1/agenda/gatilhos/chaves/{id}"),
    ("DELETE", "/api/v1/agenda/gatilhos/chaves/{id}"),
    ("GET", "/api/v1/agenda/gatilhos/regras"),
    ("POST", "/api/v1/agenda/gatilhos/regras"),
    ("PATCH", "/api/v1/agenda/gatilhos/regras/{id}"),
    ("DELETE", "/api/v1/agenda/gatilhos/regras/{id}"),
    ("POST", "/api/v1/webhooks/{slug}"),
    ("POST", "/api/v1/script/texto"),
    ("GET", "/api/v1/apps/{app}/tarefas"),
    ("GET", "/api/v1/agenda/agendados"),
    ("POST", "/api/v1/agenda/agendados"),
    ("PATCH", "/api/v1/agenda/agendados/{id}"),
    ("DELETE", "/api/v1/agenda/agendados/{id}"),
    ("POST", "/api/v1/agenda/agendados/{id}/mandar-agora"),
    ("POST", "/api/v1/agenda/tarefas/{id}/acao"),
    // I-2l (`c6_avisos.rs`): C6 avisos, Por ti e leituras.
    ("GET", "/api/v1/avisos/{ref}"),
    ("POST", "/api/v1/avisos/emitir"),
    ("GET", "/api/v1/por-ti/avisos"),
    ("POST", "/api/v1/por-ti/avisos/marcar-lidos"),
    ("POST", "/api/v1/leituras"),
    ("POST", "/api/v1/apps/{app}/avisos"),
    // Apps usando o roteador do CorpPane com chats visíveis ou ocultos (`c4_roteador.rs`).
    ("GET", "/api/v1/apps/{app}/roteador"),
    ("PUT", "/api/v1/apps/{app}/roteador/aprovacao"),
    ("PUT", "/api/v1/apps/{app}/roteador/consentimento"),
    ("POST", "/api/v1/apps/{app}/rotear"),
    ("POST", "/api/v1/apps/{app}/conversas"),
    ("POST", "/api/v1/apps/{app}/texto"),
    // M-rotas (`equipe_v1.rs`): Equipe da N3B sobre o `ServicoEquipe`, com a lista de modelos do
    // funcionário (M4) e a aplicação em massa pelo benchmark (M5).
    ("GET", "/api/v1/equipe/agentes"),
    ("POST", "/api/v1/equipe/funcionarios"),
    ("PATCH", "/api/v1/equipe/funcionarios/{id}"),
    ("GET", "/api/v1/equipe/funcionarios/{id}/reserva"),
    ("PUT", "/api/v1/equipe/funcionarios/{id}/reserva"),
    (
        "POST",
        "/api/v1/equipe/funcionarios/{id}/reserva/recalcular",
    ),
    ("POST", "/api/v1/equipe/setores"),
    ("PATCH", "/api/v1/equipe/setores/{id}"),
    ("POST", "/api/v1/equipe/projetos"),
    ("PATCH", "/api/v1/equipe/projetos/{id}"),
    ("PUT", "/api/v1/equipe/modelos"),
    ("PUT", "/api/v1/equipe/modelos/{slug}"),
    ("POST", "/api/v1/equipe/modelos/{slug}/proposta"),
    ("POST", "/api/v1/equipe/reservas/previa"),
    ("POST", "/api/v1/equipe/reservas/aplicar"),
    ("GET", "/api/v1/equipe/aplicacoes"),
    ("POST", "/api/v1/equipe/aplicacoes/{id}/desfazer"),
    // S1 (`n3a_por_ti.rs`): Por ti › Dúvidas e Envios da N3-A (sobre `duvidas` e `conector_chamadas`).
    ("GET", "/api/v1/por-ti/duvidas"),
    ("POST", "/api/v1/por-ti/duvidas/{id}/responder"),
    ("POST", "/api/v1/por-ti/duvidas/{id}/descartar"),
    ("GET", "/api/v1/por-ti/envios"),
    ("POST", "/api/v1/por-ti/envios/{id}/responder"),
    // I-2m (`c7_conexoes.rs`): C7 navegadores do nó (perfis, ajudas, sessões CDP) e proxy do computador.
    ("GET", "/api/v1/conexoes/navegadores"),
    ("POST", "/api/v1/conexoes/navegadores/perfis"),
    ("DELETE", "/api/v1/conexoes/navegadores/perfis/{id}"),
    ("GET", "/api/v1/conexoes/navegadores/ajudas"),
    ("POST", "/api/v1/conexoes/navegadores/ajudas/{id}/resolver"),
    ("POST", "/api/v1/conexoes/navegadores/{id}/cookies/importar"),
    ("POST", "/api/v1/conexoes/navegadores/{id}/sessoes"),
    (
        "GET",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/fluxo",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/entrada",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/upload",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/assumir",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/devolver",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/captura",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/copiar",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/navegar",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/voltar",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/avancar",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/recarregar",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/redimensionar",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/visibilidade",
    ),
    ("POST", "/api/v1/conexoes/nos/{no_id}/chrome/abrir"),
    ("POST", "/api/v1/conexoes/nos/{no_id}/chrome/fechar"),
    ("POST", "/api/v1/conexoes/nos/{no_id}/proxy/credencial"),
    ("GET", "/api/v1/conexoes/nos/{no_id}/proxy/pedidos"),
    (
        "POST",
        "/api/v1/conexoes/nos/{no_id}/proxy/pedidos/{id}/decidir",
    ),
    ("PUT", "/api/v1/conexoes/nos/{no_id}/proxy/preferencias"),
    ("GET", "/api/v1/conexoes/nos/{no_id}/proxy/consentimentos"),
    ("POST", "/api/v1/conexoes/nos/{no_id}/proxy/consentimentos"),
    (
        "DELETE",
        "/api/v1/conexoes/nos/{no_id}/proxy/consentimentos/{id}",
    ),
    ("GET", "/api/v1/conexoes/proxy/rotas"),
    ("PUT", "/api/v1/conexoes/proxy/rotas/{id}"),
    ("DELETE", "/api/v1/conexoes/proxy/rotas/{id}"),
    // I-2n (`c7_extensao.rs`): C7 extensão do Chrome v3, Obscura, navegador em nuvem e proxy WARP.
    (
        "GET",
        "/api/v1/conexoes/navegadores/extensao/disponibilidade",
    ),
    ("GET", "/api/v1/conexoes/navegadores/extensao/pacote.zip"),
    ("GET", "/api/v1/conexoes/navegadores/extensao/sessoes"),
    (
        "PATCH",
        "/api/v1/conexoes/navegadores/extensao/sessoes/{id}",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/extensao/sessoes/{id}/revogar",
    ),
    ("POST", "/api/v1/conexoes/navegadores/extensao/caixa"),
    ("GET", "/api/v1/conexoes/navegadores/extensao/equipe"),
    ("POST", "/api/v1/conexoes/navegadores/extensao/comandos"),
    ("POST", "/api/v1/conexoes/navegadores/extensao/pareamentos"),
    ("POST", "/api/v1/conexoes/navegadores/extensao/parear"),
    ("POST", "/api/v1/conexoes/navegadores/extensao/poll"),
    (
        "POST",
        "/api/v1/conexoes/navegadores/extensao/comandos/{id}/responder",
    ),
    ("GET", "/api/v1/conexoes/navegadores/obscura/estado"),
    ("GET", "/api/v1/conexoes/navegadores/nuvem/chaves"),
    ("POST", "/api/v1/conexoes/navegadores/nuvem/chaves"),
    ("DELETE", "/api/v1/conexoes/navegadores/nuvem/chaves/{id}"),
    ("GET", "/api/v1/conexoes/navegadores/nuvem/sessoes"),
    ("POST", "/api/v1/conexoes/navegadores/nuvem/sessoes"),
    ("DELETE", "/api/v1/conexoes/navegadores/nuvem/sessoes/{id}"),
    ("GET", "/api/v1/conexoes/proxy/warp/estado"),
    ("PUT", "/api/v1/conexoes/proxy/warp/config"),
    ("POST", "/api/v1/conexoes/proxy/warp/testar"),
    ("POST", "/api/v1/conexoes/proxy/warp/iniciar"),
    ("POST", "/api/v1/conexoes/proxy/warp/parar"),
    ("POST", "/api/v1/conexoes/proxy/warp/reiniciar"),
    ("POST", "/api/v1/conexoes/proxy/warp/recadastrar"),
    // A1 (`c7_conectores.rs`): pedidos de conector (S-24) sobre o `ServicoConectores`.
    ("GET", "/api/v1/conexoes/conectores/pedidos"),
    ("POST", "/api/v1/conexoes/conectores/pedidos/{id}/responder"),
    // S3 (`c7_conectores.rs`): cadastro de conectores na tela (W-65.1) e integrações (W-65.2).
    ("GET", "/api/v1/conexoes/conectores"),
    ("GET", "/api/v1/conexoes/conectores/usos"),
    ("PUT", "/api/v1/conexoes/conectores/{id}/permissoes"),
    ("PUT", "/api/v1/conexoes/conectores/{id}/chaves"),
    ("PUT", "/api/v1/conexoes/conectores/{id}/modo"),
    ("DELETE", "/api/v1/conexoes/conectores/{id}"),
    ("GET", "/api/v1/conexoes/integracoes"),
    // I-2o (`c11_rede.rs`): C11 rede e tráfego da base (gestão `somente_leitura` até haver ajudante).
    ("GET", "/api/v1/rede/estado"),
    ("GET", "/api/v1/rede/uso"),
    ("GET", "/api/v1/rede/ao-vivo"),
    ("GET", "/api/v1/rede/conexoes"),
    ("GET", "/api/v1/rede/exposicao"),
    ("POST", "/api/v1/rede/exposicao/verificar"),
    ("GET", "/api/v1/config/rede"),
    ("PUT", "/api/v1/config/rede"),
    ("GET", "/api/v1/config/rede/portas"),
    ("POST", "/api/v1/config/rede/portas"),
    ("DELETE", "/api/v1/config/rede/portas/{id}"),
    ("GET", "/api/v1/config/rede/bloqueios"),
    ("POST", "/api/v1/config/rede/bloqueios"),
    ("DELETE", "/api/v1/config/rede/bloqueios/{id}"),
    ("GET", "/api/v1/config/rede/protegidos"),
    ("POST", "/api/v1/config/rede/protegidos"),
    ("DELETE", "/api/v1/config/rede/protegidos"),
    ("GET", "/api/v1/config/rede/banda/classes"),
    ("PUT", "/api/v1/config/rede/banda/classes"),
    ("GET", "/api/v1/config/rede/banda/limites"),
    ("POST", "/api/v1/config/rede/banda/limites"),
    ("PATCH", "/api/v1/config/rede/banda/limites"),
    ("DELETE", "/api/v1/config/rede/banda/limites"),
    ("POST", "/api/v1/config/rede/alteracoes/{id}/confirmar"),
    ("POST", "/api/v1/config/rede/alteracoes/{id}/cancelar"),
    ("GET", "/api/v1/config/rede/politica"),
    ("GET", "/api/v1/config/rede/unidades"),
    ("PUT", "/api/v1/config/rede/unidades"),
    // R5 (`borda.rs`): interface de borda (tipo, diagnóstico e plano).
    ("GET", "/api/v1/rede/borda"),
    ("PUT", "/api/v1/config/rede/borda"),
    // B3 (`c8_instalacao.rs`): C8 instalação e atualizações.
    ("GET", "/api/v1/config/instalacao"),
    ("PUT", "/api/v1/config/instalacao/modo"),
    ("PUT", "/api/v1/config/instalacao/endereco"),
    ("GET", "/api/v1/config/atualizacoes"),
    ("POST", "/api/v1/config/atualizacoes/verificar"),
    ("POST", "/api/v1/config/atualizacoes/aplicar"),
    // Equipe › Modelos e benchmarks (Kaggle Benchmarks + Artificial Analysis)
    ("POST", "/api/v1/equipe/modelos/sincronizar"),
    // CADERNO-13 · S2-WIRE: Servidores SSH remotos (`servidores_rotas::ROTAS_SERVIDORES`).
    ("GET", "/api/v1/servidores/painel"),
    ("GET", "/api/v1/servidores"),
    ("POST", "/api/v1/servidores"),
    ("POST", "/api/v1/servidores/testar-chave"),
    ("POST", "/api/v1/servidores/importar-config-local"),
    ("POST", "/api/v1/servidores/pedidos/limpar-antigos"),
    ("GET", "/api/v1/servidores/{id}"),
    ("PATCH", "/api/v1/servidores/{id}"),
    ("DELETE", "/api/v1/servidores/{id}"),
    ("POST", "/api/v1/servidores/{id}/confirmar-chave"),
    ("POST", "/api/v1/servidores/{id}/sondar"),
    ("GET", "/api/v1/servidores/{id}/permissoes"),
    ("PUT", "/api/v1/servidores/{id}/permissoes"),
    ("GET", "/api/v1/servidores/{id}/terminais"),
    ("POST", "/api/v1/servidores/{id}/terminais"),
    ("GET", "/api/v1/servidores/{id}/terminais/{tid}/fluxo"),
    ("POST", "/api/v1/servidores/{id}/terminais/{tid}/entrada"),
    (
        "POST",
        "/api/v1/servidores/{id}/terminais/{tid}/redimensionar",
    ),
    ("POST", "/api/v1/servidores/{id}/terminais/{tid}/fechar"),
    ("GET", "/api/v1/servidores/{id}/arquivos/listar"),
    ("GET", "/api/v1/servidores/{id}/arquivos/ler"),
    ("GET", "/api/v1/servidores/{id}/arquivos/baixar"),
    ("POST", "/api/v1/servidores/{id}/arquivos/enviar"),
    ("GET", "/api/v1/servidores/{id}/tarefas"),
    ("POST", "/api/v1/servidores/{id}/tarefas/{tarefa_id}/parar"),
    ("GET", "/api/v1/servidores/{id}/tuneis"),
    ("POST", "/api/v1/servidores/{id}/tuneis"),
    ("DELETE", "/api/v1/servidores/{id}/tuneis/{tunel_id}"),
    // M1-WIRE-1a: Clientes Nativos (`crate::m1_aparelhos`). As rotas
    // `/api/v1/auth/nivel3/desafios*` são do C3 (I-2a acima), não daqui.
    ("GET", "/api/v1/aparelhos"),
    ("POST", "/api/v1/aparelhos/renovar"),
    ("POST", "/api/v1/aparelhos/sair"),
    ("POST", "/api/v1/aparelhos/{id}/revogar"),
    ("POST", "/api/v1/aparelhos/parear"),
    ("POST", "/api/v1/aparelhos/parear/resgatar"),
    // M1-WIRE-1b-a: a tela confiável lê o pedido pendente e o `alvo` do Nível 3.
    ("GET", "/api/v1/aparelhos/parear/{id}"),
    ("POST", "/api/v1/aparelhos/parear/{id}/confirmar"),
    ("POST", "/api/v1/aparelhos/parear/{id}/recusar"),
    // M1-WIRE-2a: push direto (`crate::m1_push`) e delta (`crate::m1_delta`). O detalhe do aviso
    // (`GET /api/v1/avisos/{ref}`) e as leituras (`POST /api/v1/leituras`) seguem no bloco I-2l.
    ("GET", "/api/v1/push/vapid"),
    ("POST", "/api/v1/push/inscricoes"),
    ("DELETE", "/api/v1/push/inscricoes/{id}"),
    ("GET", "/api/v1/push/preferencias"),
    ("PUT", "/api/v1/push/preferencias"),
    ("GET", "/api/v1/config/avisos"),
    ("PUT", "/api/v1/config/avisos"),
    ("POST", "/api/v1/config/avisos/aparelhos"),
    ("GET", "/api/v1/sincronizar/delta"),
    ("GET", "/api/v1/midias/{id}"),
    ("HEAD", "/api/v1/midias/{id}"),
    // Visualizador de mídia: anexo de texto lido por faixa.
    ("GET", "/api/v1/midias/{id}/texto"),
    ("GET", "/api/v1/midias/{id}/miniatura"),
    // M1-WIRE-1b-b1: atestação da chave do aparelho (`CM-27`).
    ("POST", "/api/v1/aparelhos/atestacao/desafio"),
    ("POST", "/api/v1/aparelhos/atestacao"),
    // M1-WIRE-1b-b2: primeira entrada restrita por senha + TOTP (`crate::m1_primeira_entrada`).
    ("POST", "/api/v1/aparelhos/primeira-entrada"),
    ("POST", "/api/v1/aparelhos/dois-passos"),
    // N3B Subir W-61 (`subir_v1.rs`): "Sem entrega declarada" e política "Como sobe".
    ("GET", "/api/v1/subir/sem-declaracao"),
    ("POST", "/api/v1/subir/sem-declaracao/{conversa}/pedir"),
    ("DELETE", "/api/v1/subir/sem-declaracao/{conversa}"),
    ("GET", "/api/v1/subir/politica"),
    ("PUT", "/api/v1/subir/politica"),
    // D3 da distribuição entre nós (`distribuicao_rotas.rs`): nó ↔ área e "Onde roda".
    ("GET", "/api/v1/nos/{no}/areas"),
    ("PUT", "/api/v1/nos/{no}/areas/{area}"),
    ("DELETE", "/api/v1/nos/{no}/areas/{area}"),
    ("GET", "/api/v1/distribuicao/preferencias/{area}"),
    ("PUT", "/api/v1/distribuicao/preferencias/{area}"),
    // CorpPane 0.17.1 Frente C: lembretes em conversas (088) e aparência padrão da empresa (090).
    ("GET", "/api/v1/sessoes/{sessao}/lembretes"),
    ("POST", "/api/v1/sessoes/{sessao}/lembretes"),
    ("PATCH", "/api/v1/sessoes/{sessao}/lembretes/{id}"),
    ("DELETE", "/api/v1/sessoes/{sessao}/lembretes/{id}"),
    ("GET", "/api/v1/publico/aparencia"),
    ("GET", "/api/v1/config/aparencia"),
    ("PUT", "/api/v1/config/aparencia"),
    // Ideias, Rotinas Prontas e Brainstorming Personalizado (`c5_ideias.rs`).
    ("GET", "/api/v1/ideias"),
    ("POST", "/api/v1/ideias"),
    ("GET", "/api/v1/ideias/brainstorming/rodadas"),
    ("POST", "/api/v1/ideias/brainstorming"),
    ("GET", "/api/v1/ideias/{id}"),
    ("PATCH", "/api/v1/ideias/{id}"),
    ("DELETE", "/api/v1/ideias/{id}"),
    ("POST", "/api/v1/ideias/{id}/instalar"),
    ("POST", "/api/v1/ideias/{id}/desinstalar"),
    ("POST", "/api/v1/ideias/{id}/dispensar"),
    ("POST", "/api/v1/ideias/{id}/restaurar"),
    ("POST", "/api/v1/ideias/{id}/vincular"),
    ("DELETE", "/api/v1/ideias/{id}/vincular"),
    // Sincronização e armazenamento em nuvem (`nuvem_rotas.rs`): R2, Google Drive e GitHub.
    ("GET", "/api/v1/nuvem/destinos"),
    ("POST", "/api/v1/nuvem/destinos"),
    ("DELETE", "/api/v1/nuvem/destinos/{id}"),
    ("POST", "/api/v1/nuvem/destinos/{id}/testar"),
    ("GET", "/api/v1/areas/{area}/nuvem/vinculos"),
    ("POST", "/api/v1/areas/{area}/nuvem/enviar"),
    ("POST", "/api/v1/areas/{area}/nuvem/trazer"),
    ("POST", "/api/v1/areas/{area}/nuvem/indexar"),
    ("DELETE", "/api/v1/areas/{area}/nuvem/vinculos/{id}"),
    ("GET", "/api/v1/areas/{area}/nuvem/politicas"),
    ("POST", "/api/v1/areas/{area}/nuvem/politicas"),
    ("DELETE", "/api/v1/areas/{area}/nuvem/politicas/{id}"),
    ("GET", "/api/v1/areas/{area}/nuvem/trabalhos"),
    // Google Colab GPU/TPU efêmera (`colab_rotas::ROTAS_COLAB`).
    ("GET", "/api/v1/conexoes/colab"),
    ("POST", "/api/v1/conexoes/colab/contas/iniciar-login"),
    ("POST", "/api/v1/conexoes/colab/logins/{login_id}/codigo"),
    ("POST", "/api/v1/conexoes/colab/contas/{id}/reautenticar"),
    ("PATCH", "/api/v1/conexoes/colab/contas/{id}"),
    ("DELETE", "/api/v1/conexoes/colab/contas/{id}"),
    ("PUT", "/api/v1/conexoes/colab/padrao"),
    ("DELETE", "/api/v1/conexoes/colab/padrao"),
    ("POST", "/api/v1/conexoes/colab/contas/{id}/conferir"),
    (
        "POST",
        "/api/v1/conexoes/colab/contas/{id}/sessoes/encerrar",
    ),
    ("POST", "/api/v1/conexoes/colab/execucoes"),
    ("GET", "/api/v1/conexoes/colab/execucoes/{id}"),
    ("POST", "/api/v1/conexoes/colab/execucoes/{id}/cancelar"),
    // CorpPane MCP Externo — Fase 1 (`mcp_externo.rs`): tokens gerenciáveis `cp_mcp_...`.
    ("GET", "/api/v1/mcp/tokens"),
    ("POST", "/api/v1/mcp/tokens"),
    ("POST", "/api/v1/mcp/tokens/{id}/revogar"),
    // Roteador externo de IA sem ferramenta (`roteador_externo.rs`): tokens `cp_rot_...` + `/texto`.
    ("GET", "/api/v1/roteador/tokens"),
    ("POST", "/api/v1/roteador/tokens"),
    ("POST", "/api/v1/roteador/tokens/{id}/revogar"),
    ("POST", "/api/v1/roteador/texto"),
    // Proxies conectados (`proxies_rotas.rs` + `proxies_provedores.rs`): listagem, CRUD, credenciais, exportação, sondas, túneis e provedores.
    ("GET", "/api/v1/conexoes/proxies"),
    ("POST", "/api/v1/conexoes/proxies"),
    ("POST", "/api/v1/conexoes/proxies/exportar"),
    ("PATCH", "/api/v1/conexoes/proxies/{id}"),
    ("DELETE", "/api/v1/conexoes/proxies/{id}"),
    ("POST", "/api/v1/conexoes/proxies/{id}/credenciais"),
    ("POST", "/api/v1/conexoes/proxies/{id}/testar"),
    ("POST", "/api/v1/conexoes/proxies/testar-todos"),
    ("DELETE", "/api/v1/conexoes/proxies/tuneis/{tunel_id}"),
    ("GET", "/api/v1/conexoes/proxies/provedores"),
    ("POST", "/api/v1/conexoes/proxies/provedores"),
    ("PATCH", "/api/v1/conexoes/proxies/provedores/{id}"),
    ("DELETE", "/api/v1/conexoes/proxies/provedores/{id}"),
    ("POST", "/api/v1/conexoes/proxies/provedores/{id}/sincronizar"),
    // Configurações globais de sistema e ajuda (`config_sistema.rs`).
    ("GET", "/api/v1/config/roteador"),
    ("PUT", "/api/v1/config/roteador"),
    ("GET", "/api/v1/config/empresa"),
    ("PUT", "/api/v1/config/empresa"),
    ("GET", "/api/v1/ajuda/sugestoes"),
    ("POST", "/api/v1/ajuda/sugestoes"),
    ("POST", "/api/v1/ajuda/relatos"),
    // Filtros configuráveis de dispensa de revisão (`filtros_revisao_rotas.rs`).
    ("GET", "/api/v1/config/filtros-revisao"),
    ("PUT", "/api/v1/config/filtros-revisao"),
    ("POST", "/api/v1/config/filtros-revisao/regras"),
    ("POST", "/api/v1/config/filtros-revisao/testar"),
    // Voz (STT local/API + TTS navegador/API, `voz.rs`).
    ("GET", "/api/v1/config/voz"),
    ("PUT", "/api/v1/config/voz"),
    ("POST", "/api/v1/voz/transcrever"),
    ("POST", "/api/v1/voz/falar"),
    // N3B Busca geral (`busca_v1.rs`).
    ("GET", "/api/v1/busca"),
];

pub fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/sessao-web/entrar", post(crate::sessao_web::entrar))
        .route("/api/v1/sessao-web/atual", get(crate::sessao_web::atual))
        .route("/api/v1/sessao-web/sair", post(crate::sessao_web::sair))
        .route(
            "/api/v1/sessao-web/area-ativa",
            put(crate::areas::definir_area_ativa),
        )
        .route(
            "/api/v1/areas",
            get(crate::areas::listar).post(crate::areas::criar),
        )
        .route(
            "/api/v1/areas/{id}",
            axum::routing::patch(crate::areas::editar),
        )
        .route("/api/v1/areas/{id}/arquivar", post(crate::areas::arquivar))
        .route(
            "/api/v1/areas/{id}/desarquivar",
            post(crate::areas::desarquivar),
        )
        .route(
            "/api/v1/areas/{area}/arquivos/arvore",
            get(crate::arquivos::arvore),
        )
        .route(
            "/api/v1/areas/{area}/arquivos/buscar",
            get(crate::arquivos::buscar),
        )
        .route(
            "/api/v1/areas/{area}/arquivos/texto",
            get(crate::arquivos::texto),
        )
        .route(
            "/api/v1/areas/{area}/arquivos/conteudo",
            get(crate::arquivos::conteudo_get)
                .head(crate::arquivos::conteudo_head)
                .put(crate::arquivos::conteudo_put),
        )
        .route(
            "/api/v1/areas/{area}/arquivos/previa",
            get(crate::arquivos::previa),
        )
        .route(
            "/api/v1/areas/{area}/arquivos/miniatura",
            get(crate::arquivos::miniatura),
        )
        .route(
            "/api/v1/areas/{area}/arquivos/pdf/meta",
            get(crate::arquivos::pdf_meta),
        )
        .route(
            "/api/v1/areas/{area}/arquivos/pdf/pagina/{n}",
            get(crate::arquivos::pdf_pagina),
        )
        .route(
            "/api/v1/areas/{area}/arquivos/pdf/original",
            get(crate::arquivos::pdf_original),
        )
        .route(
            "/api/v1/areas/{area}/arquivos/criar",
            post(crate::arquivos::criar),
        )
        .route(
            "/api/v1/areas/{area}/arquivos/renomear",
            post(crate::arquivos::renomear),
        )
        .route(
            "/api/v1/areas/{area}/arquivos/item",
            axum::routing::delete(crate::arquivos::apagar),
        )
        .route(
            "/api/v1/areas/{area}/arquivos/versoes",
            get(crate::arquivos::versoes),
        )
        .route("/api/v1/nos", get(nos))
        .route("/api/v1/nos/pareamento", post(pareamento))
        .route("/api/v1/nos/pareamentos", get(pareamentos))
        .route(
            "/api/v1/nos/pareamentos/{id}/confirmar",
            post(api::confirmar_pareamento),
        )
        .route(
            "/api/v1/nos/pareamentos/{id}/recusar",
            post(api::recusar_pareamento),
        )
        .route("/api/v1/nos/{no}", axum::routing::patch(api::renomear_no))
        .route("/api/v1/nos/{no}/estado", get(estado_no))
        .route(
            "/api/v1/nos/{no}/metricas",
            get(crate::nos_metricas::obter_metricas_no),
        )
        .route("/api/v1/nos/{no}/sondar", post(sondar))
        .route("/api/v1/nos/{no}/autorizados", put(api::autorizados))
        .route("/api/v1/nos/{no}/revogar", post(api::revogar_no))
        .route("/api/v1/sessoes", get(sessoes).post(abrir))
        .route("/api/v1/sessoes/{s}", get(sessao).patch(definir))
        .route("/api/v1/sessoes/{s}/eventos", get(eventos))
        .route("/api/v1/sessoes/{s}/fluxo", get(fluxo_sessao))
        .route("/api/v1/sessoes/{s}/mensagens", post(mensagens))
        .route("/api/v1/sessoes/{s}/parar", post(parar))
        .route("/api/v1/sessoes/{s}/fechar", post(fechar))
        .route("/api/v1/sessoes/{s}/concluir", post(concluir_sessao))
        .route("/api/v1/sessoes/{s}/visibilidade", put(visibilidade_sessao))
        .route("/api/v1/sessoes/{s}/fila", get(fila))
        .route("/api/v1/sessoes/{s}/fila/soltar", post(soltar))
        .route(
            "/api/v1/sessoes/{s}/fila/{item}",
            axum::routing::patch(editar_item).delete(tirar_item),
        )
        .route(
            "/api/v1/sessoes/{s}/fila/{item}/promover",
            post(promover_item),
        )
        .route("/api/v1/permissoes", get(permissoes))
        .route("/api/v1/permissoes/{pedido}/responder", post(responder))
        .route("/api/v1/fluxo", get(fluxo_global))
        // CADERNO-10 v1.6 (`C10-29`): contas de agentes, login conduzido, verificação e conta da conversa.
        .route(
            "/api/v1/config/agentes/contas",
            get(crate::agentes_rotas::listar_contas).post(crate::agentes_rotas::criar_conta),
        )
        .route(
            "/api/v1/config/agentes/contas/importar",
            post(crate::agentes_rotas_extra::importar_conta),
        )
        .route(
            "/api/v1/config/agentes/contas/adotar",
            post(crate::agentes_rotas_extra::adotar_conta),
        )
        .route(
            "/api/v1/config/agentes/contas/logins/{login_id}",
            get(crate::agentes_rotas::ver_login),
        )
        .route(
            "/api/v1/config/agentes/contas/logins/{login_id}/assumir",
            post(crate::agentes_rotas::assumir_login),
        )
        .route(
            "/api/v1/config/agentes/contas/logins/{login_id}/codigo",
            post(crate::agentes_rotas::enviar_codigo_login),
        )
        .route(
            "/api/v1/config/agentes/contas/logins/{login_id}/conferir",
            post(crate::agentes_rotas::conferir_login),
        )
        .route(
            "/api/v1/config/agentes/contas/logins/{login_id}/cancelar",
            post(crate::agentes_rotas::cancelar_login),
        )
        .route(
            "/api/v1/config/agentes/contas/{conta_id}",
            axum::routing::patch(crate::agentes_rotas::editar_conta)
                .delete(crate::agentes_rotas::remover_conta),
        )
        .route(
            "/api/v1/config/agentes/contas/{conta_id}/chave",
            put(crate::agentes_rotas::trocar_chave),
        )
        .route(
            "/api/v1/config/agentes/contas/{conta_id}/acessos",
            put(crate::agentes_rotas::definir_acessos),
        )
        .route(
            "/api/v1/config/agentes/contas/{conta_id}/concessoes",
            get(crate::agentes_concessoes::listar_concessoes_da_conta)
                .post(crate::agentes_concessoes::conceder),
        )
        .route(
            "/api/v1/config/agentes/concessoes",
            get(crate::agentes_concessoes::listar_minhas_concessoes),
        )
        .route(
            "/api/v1/config/agentes/concessoes/{id}",
            axum::routing::delete(crate::agentes_concessoes::revogar),
        )
        .route(
            "/api/v1/config/agentes/contas/{conta_id}/tetos-pessoa",
            put(crate::agentes_concessoes::definir_teto_pessoa),
        )
        .route(
            "/api/v1/config/agentes/contas/{conta_id}/consumo-pessoas",
            get(crate::agentes_concessoes::consumo_por_pessoa),
        )
        .route(
            "/api/v1/config/agentes/contas/{conta_id}/reautenticar",
            post(crate::agentes_rotas::reautenticar_conta),
        )
        .route(
            "/api/v1/config/agentes/contas/{conta_id}/materializar",
            post(crate::agentes_rotas::materializar_conta),
        )
        .route(
            "/api/v1/config/agentes/contas/{conta_id}/conferir",
            post(crate::agentes_rotas::conferir_conta),
        )
        .route(
            "/api/v1/config/agentes/contas/{conta_id}/redefinicao-limite",
            post(crate::agentes_redefinicao::acionar_redefinicao_limite),
        )
        .route(
            "/api/v1/config/agentes/contas/{conta_id}/verificacao",
            post(crate::agentes_rotas::consultar_verificacao),
        )
        .route(
            "/api/v1/config/agentes/contas/{conta_id}/verificacao-concluida",
            post(crate::agentes_rotas::verificacao_concluida),
        )
        .route(
            "/api/v1/config/agentes/contas/{conta_id}/modelos",
            get(crate::agentes_rotas::listar_modelos_conta),
        )
        .route(
            "/api/v1/config/agentes/contas/{conta_id}/residuos",
            post(crate::agentes_rotas_extra::resolver_residuo),
        )
        .route(
            "/api/v1/config/agentes/provedores/{provedor}/provar",
            post(crate::agentes_rotas_extra::provar_provedor),
        )
        .route(
            "/api/v1/config/agentes/provedores/{provedor}/liberar",
            post(crate::agentes_rotas_extra::liberar_provedor),
        )
        .route(
            "/api/v1/config/agentes/regras",
            get(crate::agentes_rotas_extra::listar_regras)
                .put(crate::agentes_rotas_extra::definir_regras),
        )
        .route(
            "/api/v1/equipe/modelos/sincronizar",
            post(sincronizar_modelos_equipe),
        )
        .route(
            "/api/v1/config/agentes/fila",
            put(crate::agentes_rotas_extra::definir_fila),
        )
        .route(
            "/api/v1/config/agentes/consumo",
            get(crate::agentes_rotas_extra::obter_consumo),
        )
        .route(
            "/api/v1/sessoes/{sessao}/conta",
            get(crate::agentes_rotas_extra::obter_conta_sessao)
                .put(crate::agentes_rotas_extra::trocar_conta_sessao),
        )
        // Troca inline de agente/modelo com 1 thread -> N sessões (`troca_agente.rs`).
        .route(
            "/api/v1/sessoes/{sessao}/agentes",
            get(crate::troca_agente::listar_agentes_sessao),
        )
        .route(
            "/api/v1/sessoes/{sessao}/trocar-agente",
            post(crate::troca_agente::trocar_agente_rota)
                .delete(crate::troca_agente::cancelar_troca_pendente_rota),
        )
        // CADERNO-6 v1.5 (`C6-22`, `C6-24`): limites consolidados e esperas por limite.
        .route(
            "/api/v1/agentes/limites",
            get(crate::agentes_limites::obter_limites_agentes),
        )
        .route(
            "/api/v1/agenda/esperas/limite",
            get(crate::agentes_limites::listar_esperas_limite),
        )
        .route(
            "/api/v1/agenda/esperas/limite/{id}",
            axum::routing::delete(crate::agentes_limites::cancelar_espera_limite),
        )
        .merge(crate::login_cli::rotas())
        .merge(crate::navegador::rotas())
        .merge(crate::terminal::rotas())
        // CADERNO-13 · S2-WIRE: Servidores SSH remotos.
        .merge(crate::servidores_rotas::rotas())
        // Google Colab GPU/TPU efêmera.
        .merge(crate::colab_rotas::rotas())
        .merge(crate::apps::rotas())
        // I-2·0: um sub-roteador por fatia (as rotas `/_nucleo/*` e os lançadores vêm em `c4_ponte`).
        .merge(crate::c3_pessoas::rotas())
        .merge(crate::c3_conta::rotas())
        .merge(crate::c3_admin::rotas())
        .merge(crate::c4_apps::rotas())
        .merge(crate::c4_roteador::rotas())
        .merge(crate::c4_plugins::rotas())
        .merge(crate::c4_ponte::rotas())
        .merge(crate::c5_conteudo::rotas())
        .merge(crate::c5_cofres::rotas())
        .merge(crate::c5_ditado::rotas())
        .merge(crate::c5_versoes::rotas())
        .merge(crate::c6_agenda::rotas())
        .merge(crate::c6_avisos::rotas())
        .merge(crate::n3a_por_ti::rotas())
        // M-rotas: Equipe (N3B), reservas de modelo (M4) e aplicação em massa (M5).
        .merge(crate::equipe_v1::rotas())
        .merge(crate::c7_conexoes::rotas())
        .merge(crate::c7_conectores::rotas())
        .merge(crate::c7_extensao::rotas())
        .merge(crate::c11_rede::rotas())
        .merge(crate::borda::rotas())
        // B3: instalação e atualizações (C8, P11).
        .merge(crate::c8_instalacao::rotas())
        // M1-WIRE-1a: aparelhos e pareamento dos Clientes Nativos (Nível 3 é do C3).
        .merge(crate::m1_aparelhos::rotas())
        .merge(crate::m1_primeira_entrada::rotas())
        // M1-WIRE-2a: push e delta dos Clientes Nativos.
        .merge(crate::m1_push::rotas())
        .merge(crate::m1_delta::rotas())
        .merge(crate::m1_midias::rotas())
        // N3B Subir W-61: "Sem entrega declarada".
        .merge(crate::subir_v1::rotas())
        .merge(crate::distribuicao_rotas::rotas())
        // CorpPane 0.17.1 Frente C: lembretes de sessões e aparência padrão no login.
        .route(
            "/api/v1/sessoes/{sessao}/lembretes",
            get(sessoes_lembretes::listar).post(sessoes_lembretes::criar),
        )
        .route(
            "/api/v1/sessoes/{sessao}/lembretes/{id}",
            axum::routing::patch(sessoes_lembretes::mudar).delete(sessoes_lembretes::cancelar),
        )
        .route(
            "/api/v1/publico/aparencia",
            get(c3_aparencia::obter_publica),
        )
        .route(
            "/api/v1/config/aparencia",
            get(c3_aparencia::obter_config).put(c3_aparencia::definir_config),
        )
        // Ideias, Rotinas Prontas e Brainstorming Personalizado.
        .merge(crate::c5_ideias::rotas())
        .merge(crate::nuvem_rotas::rotas())
        .merge(crate::mcp_externo::rotas_api_v1())
        .merge(crate::roteador_externo::rotas())
        .merge(crate::proxies_rotas::rotas())
        .merge(crate::config_sistema::rotas())
        .merge(crate::filtros_revisao_rotas::rotas())
        .merge(crate::voz::rotas())
        .merge(crate::busca_v1::rotas())
}

// ------------------------------------------------------------ formato

async fn json_de(r: Response) -> (StatusCode, Value) {
    let status = r.status();
    let b = axum::body::to_bytes(r.into_body(), 64 * 1024 * 1024)
        .await
        .unwrap_or_default();
    (status, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

/// Resposta do Caderno 1 → formato v1.1: `200` passa por `f`; `202`
/// (S-31) vira `{ ok, em_andamento, chave }` (C-25); erro (S-44) passa
/// como veio.
async fn adaptar(r: R, f: impl FnOnce(Value) -> Value) -> Response {
    let r = match r {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    match r.status() {
        StatusCode::OK => {
            let (_, v) = json_de(r).await;
            (StatusCode::OK, axum::Json(f(v))).into_response()
        }
        StatusCode::ACCEPTED => {
            let (_, v) = json_de(r).await;
            (
                StatusCode::ACCEPTED,
                axum::Json(json!({"ok": true, "em_andamento": true, "chave": v["chave"]})),
            )
                .into_response()
        }
        _ => r,
    }
}

fn igual(v: Value) -> Value {
    v
}

fn com_corpo(d: Value) -> Bytes {
    Bytes::from(d.to_string())
}

// ------------------------------------------------------------ nós (C-18)

async fn nos(
    State(srv): State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
) -> Response {
    let r = api::listar_nos(State(srv), c, uri, ident).await;
    adaptar(r, |v| {
        let lista: Vec<Value> = v["nos"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|n| {
                // S-22: `ultimo_estado` só para dono ou autorizados (a
                // função do Caderno 1 só preenche nesse caso).
                let mut o = json!({"no": n["no"], "maquina": n["maquina"], "nome": n["nome"], "usuario": n["usuario"], "dono": n["dono"],
                    "estado": n["estado"], "estado_conexao": n["estado_conexao"], "versao_motor": n["motor"],
                    "ultimo_sinal_em": n["sinal_de_vida"], "impressao_digital": n["impressao_digital"],
                    "ultimo_estado": n.get("ultimo_no_estado").cloned().unwrap_or(Value::Null)});
                if let Some(a) = n.get("autorizados") {
                    o["autorizados"] = a.clone();
                }
                o
            })
            .collect();
        json!({"ok": true, "nos": lista})
    })
    .await
}

async fn estado_no(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    no: Path<String>,
) -> Response {
    adaptar(api::estado_no(srv, c, uri, ident, no).await, igual).await
}

/// TTL padrão do cache de `POST /api/v1/nos/{no}/sondar` (Tarefa 13).
/// Janela curta (40 s, dentro de 30–45 s) que absorve polls repetidos do portal (< 20 ms)
/// sem esconder nó caído por mais de 60 s (desconexão/reconexão/falha de heartbeat invalidam
/// imediatamente).
const TTL_CACHE_SONDA_PADRAO: Duration = Duration::from_secs(40);
/// Se o último `sinal_de_vida` persistido do nó estiver atrasado mais que 60 s, o cache é
/// invalidado e a sonda vai ao vivo para refletir eventual queda silenciosa.
const MAX_ATRASO_SINAL_VIDA_SONDA_S: i64 = 60;
const MAX_ENTRADAS_CACHE_SONDA: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ChaveCacheSonda {
    servidor: String,
    no: String,
    agente: String,
}

#[derive(Clone)]
struct EntradaCacheSonda {
    geracao: u64,
    fechada: tokio::sync::watch::Receiver<bool>,
    motor: Option<String>,
    epoca: Option<String>,
    corpo: Value,
    guardado_em: Instant,
}

fn cache_sonda() -> &'static Mutex<HashMap<ChaveCacheSonda, EntradaCacheSonda>> {
    static CACHE: OnceLock<Mutex<HashMap<ChaveCacheSonda, EntradaCacheSonda>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn invalidar_cache_sonda_no(srv: &Srv, no: &str) {
    let mut mapa = cache_sonda().lock().unwrap_or_else(|e| e.into_inner());
    mapa.retain(|k, _| !(k.servidor == srv.servidor && k.no == no));
}

fn invalidar_cache_sonda_item(srv: &Srv, no: &str, agente: &str) {
    let mut mapa = cache_sonda().lock().unwrap_or_else(|e| e.into_inner());
    mapa.remove(&ChaveCacheSonda {
        servidor: srv.servidor.clone(),
        no: no.to_owned(),
        agente: agente.to_owned(),
    });
}

fn pedido_forca_sonda(uri: &Uri, corpo: &Value) -> bool {
    if let Some(q) = uri.query() {
        for par in q.split('&') {
            let (k, v) = par.split_once('=').unwrap_or((par, ""));
            if k == "forcar"
                && (v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("sim"))
            {
                return true;
            }
        }
    }
    corpo.get("forcar").is_some_and(|v| {
        v.as_bool() == Some(true)
            || v.as_i64() == Some(1)
            || v.as_str()
                .is_some_and(|s| s == "1" || s.eq_ignore_ascii_case("true"))
    })
}

fn sinal_de_vida_atrasado(no_reg: &crate::canal::No) -> bool {
    let Some(raw) = no_reg.sinal_de_vida.as_deref() else {
        return false;
    };
    let Ok(ts) = time::OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339)
    else {
        return false;
    };
    let atraso = (time::OffsetDateTime::now_utc() - ts).whole_seconds();
    atraso > MAX_ATRASO_SINAL_VIDA_SONDA_S
}

async fn exigir_nao_so_apps_v1(srv: &Srv, ator: &Ator) -> Result<(), ErroApi> {
    if ator.tem_escopo("so_apps") {
        return Err(ErroApi::novo(
            403,
            "acesso.somente_apps",
            "Conta só de apps não tem acesso a pareamento e gestão de nós.",
            false,
        ));
    }
    let pessoa_norm = ator.pessoa.trim().to_ascii_lowercase();
    let conta: Option<(String, String)> = sqlx::query_as(
        "SELECT escopo_acesso, estado FROM auth_contas \
          WHERE lower(pessoa) = ?1 OR lower(email) = ?1 LIMIT 1",
    )
    .bind(&pessoa_norm)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("ler auth_contas: {e}")))?;
    match conta {
        Some((escopo, _)) if escopo == "so_apps" => Err(ErroApi::novo(
            403,
            "acesso.somente_apps",
            "Conta só de apps não tem acesso a pareamento e gestão de nós.",
            false,
        )),
        Some((escopo, estado))
            if escopo == "completo"
                && (estado == "ativa"
                    || (estado == "convite_pendente"
                        && srv.cfg.token_pessoa_teste_permitido())) =>
        {
            Ok(())
        }
        Some((_, estado)) if estado != "ativa" => Err(ErroApi::proibido("Conta sem acesso ativo.")),
        Some(_) => Err(ErroApi::proibido("Esta rota exige acesso completo.")),
        None if !ator.humano() || srv.cfg.token_pessoa_teste_permitido() => Ok(()),
        None => Err(ErroApi::proibido("Conta sem acesso ativo.")),
    }
}

fn resposta_sonda_com_cabecalhos(
    corpo: Value,
    estado_cache: &'static str,
    idade_ms: u128,
    ttl: Duration,
) -> Response {
    let mut resp = (StatusCode::OK, axum::Json(corpo)).into_response();
    let hdrs = resp.headers_mut();
    hdrs.insert(
        HeaderName::from_static("x-sonda-cache"),
        HeaderValue::from_static(estado_cache),
    );
    if let Ok(v) = HeaderValue::from_str(&idade_ms.to_string()) {
        hdrs.insert(HeaderName::from_static("x-sonda-cache-idade-ms"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&ttl.as_secs().to_string()) {
        hdrs.insert(HeaderName::from_static("x-sonda-cache-ttl-s"), v);
    }
    resp
}

async fn sondar_com_ttl(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    no: Path<String>,
    b: Bytes,
    ttl: Duration,
) -> Response {
    let ator = match ident.ator() {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = exigir_nao_so_apps_v1(&srv, &ator).await {
        return e.into_response();
    }
    let d = match api::corpo(&b) {
        Ok(d) => d,
        Err(e) => return e.into_response(),
    };
    let no_reg = match api::no_utilizavel(&srv, &ator, &no) {
        Ok(n) => n,
        Err(e) => {
            if e.status == 404 || e.codigo == "no.revogado" {
                invalidar_cache_sonda_no(&srv, &no);
            }
            return e.into_response();
        }
    };
    let Some(agente) = d["agente"]
        .as_str()
        .filter(|s| util::id_valido(s))
        .map(str::to_owned)
    else {
        return ErroApi::invalido("Falta agente.").into_response();
    };

    let forcar = pedido_forca_sonda(&uri, &d);
    let chave = ChaveCacheSonda {
        servidor: srv.servidor.clone(),
        no: no.0.clone(),
        agente: agente.clone(),
    };

    let con_antes = srv.conexao(&no);
    let conexao_saudavel = con_antes.as_ref().is_some_and(|con| {
        !*con.fechada.borrow()
            && con.compativel
            && !no_reg.versao_incompativel
            && !sinal_de_vida_atrasado(&no_reg)
    });

    if !conexao_saudavel {
        invalidar_cache_sonda_no(&srv, &no);
    } else if !forcar
        && let Some(con) = con_antes.as_ref()
    {
        let agora = Instant::now();
        let hit = {
            let mut mapa = cache_sonda().lock().unwrap_or_else(|e| e.into_inner());
            match mapa.get(&chave) {
                Some(ent)
                    if agora.saturating_duration_since(ent.guardado_em) < ttl
                        && ent.geracao == con.geracao
                        && !*ent.fechada.borrow()
                        && ent.motor == no_reg.motor
                        && ent.epoca == no_reg.epoca =>
                {
                    let idade = agora.saturating_duration_since(ent.guardado_em).as_millis();
                    Some((ent.corpo.clone(), idade))
                }
                Some(_) => {
                    mapa.remove(&chave);
                    None
                }
                None => None,
            }
        };
        if let Some((corpo, idade_ms)) = hit {
            return resposta_sonda_com_cabecalhos(corpo, "hit", idade_ms, ttl);
        }
    }

    let resp = adaptar(
        api::sondar(srv.clone(), c, uri, ident, Path(no.clone()), b).await,
        igual,
    )
    .await;

    if resp.status() == StatusCode::OK {
        let (_, val) = json_de(resp).await;
        if val["ok"] == true
            && let Some(con_agora) = srv.conexao(&no)
            && !*con_agora.fechada.borrow()
            && con_agora.compativel
            && con_antes
                .as_ref()
                .is_none_or(|ant| ant.geracao == con_agora.geracao)
        {
            let agora = Instant::now();
            let mut mapa = cache_sonda().lock().unwrap_or_else(|e| e.into_inner());
            if mapa.len() >= MAX_ENTRADAS_CACHE_SONDA && !mapa.contains_key(&chave) {
                mapa.retain(|_, v| {
                    agora.saturating_duration_since(v.guardado_em) < ttl && !*v.fechada.borrow()
                });
                if mapa.len() >= MAX_ENTRADAS_CACHE_SONDA
                    && let Some(mais_antiga) = mapa
                        .iter()
                        .min_by_key(|(_, v)| v.guardado_em)
                        .map(|(k, _)| k.clone())
                {
                    mapa.remove(&mais_antiga);
                }
            }
            mapa.insert(
                chave,
                EntradaCacheSonda {
                    geracao: con_agora.geracao,
                    fechada: con_agora.fechada.clone(),
                    motor: no_reg.motor,
                    epoca: no_reg.epoca,
                    corpo: val.clone(),
                    guardado_em: agora,
                },
            );
        }
        return resposta_sonda_com_cabecalhos(
            val,
            if forcar { "bypass" } else { "miss" },
            0,
            ttl,
        );
    }

    if resp.status() == StatusCode::SERVICE_UNAVAILABLE {
        invalidar_cache_sonda_no(&srv, &no);
    } else {
        invalidar_cache_sonda_item(&srv, &no, &agente);
    }
    resp
}

async fn sondar(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    no: Path<String>,
    b: Bytes,
) -> Response {
    sondar_com_ttl(srv, c, uri, ident, no, b, TTL_CACHE_SONDA_PADRAO).await
}

async fn pareamento(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
) -> Response {
    adaptar(api::gerar_codigo(srv, c, uri, ident).await, |mut v| {
        // W-26: só o comando posicional (nunca `curl | sh`).
        let cmd = format!(
            "motor parear {} {}",
            v["endereco"].as_str().unwrap_or_default(),
            v["codigo"].as_str().unwrap_or_default()
        );
        v["comando"] = json!(cmd);
        // I3: o mesmo código como convite (fixa a chave do servidor e, se houver, a raiz TLS).
        // O texto vai pela entrada padrão, para o código não ficar na lista de processos.
        v["comando_convite"] = json!("motor parear --convite -");
        v
    })
    .await
}

async fn pareamentos(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
) -> Response {
    adaptar(api::listar_pareamentos(srv, c, uri, ident).await, |v| {
        let lista: Vec<Value> = v["pareamentos"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|t| {
                json!({"id": t["tentativa"], "maquina": t["maquina"], "usuario": t["usuario"],
                    "impressao_digital": t["impressao_digital"], "expira_em": t["expira_em"],
                    "criador": t["criador"], "criada_em": t["criada_em"], "versao_motor": t["motor"]})
            })
            .collect();
        json!({"ok": true, "pareamentos": lista})
    })
    .await
}

// ------------------------------------------------------------ sessões (C-19)

const LIMITE_PADRAO: usize = 50;
const LIMITE_MAX: usize = 200;

fn item_de_sessao(
    s: &Value,
    pendentes: usize,
    equipe: &crate::equipe::EquipeSessao,
    gasto: &crate::gasto::GastoSessaoLista,
) -> Value {
    let fila = s["fila"]["itens"]
        .as_array()
        .or_else(|| s["fila"]["fila"]["itens"].as_array())
        .map_or(0, Vec::len);
    json!({"sessao": s["sessao"], "no": s["no"], "area": s.get("area").cloned().unwrap_or(Value::Null),
        "titulo": s.get("titulo").cloned().unwrap_or(Value::Null),
        "agente": s["agente"], "perfil": s["perfil"], "pasta": s["pasta"], "estado": s["estado"],
        "interrompida": s.get("interrompida").cloned().unwrap_or(json!(false)),
        "modo": s["modo"], "modelo": s.get("modelo").cloned().unwrap_or(Value::Null),
        "esforco": s.get("esforco").cloned().unwrap_or(Value::Null),
        "contexto": s.get("contexto").cloned().unwrap_or(Value::Null),
        "itens_na_fila": fila, "permissoes_pendentes": pendentes,
        "substituida_por": s.get("substituida_por").cloned().unwrap_or(Value::Null),
        "continuacao_de": s.get("continuacao_de").cloned().unwrap_or(Value::Null),
        "equipe": equipe,
        "gasto": gasto,
        "criada_em": s["criada_em"], "ultima_atividade": s["ultima_atividade"]})
}

/// C-19, W-16 (Base-2, item 2.5): ordem `(max(ultima_atividade, lembrado_em), sessao)`
/// decrescente. A hora vira instante (nanossegundos desde 1970) para que RFC 3339 com e sem
/// fração, ou com outro fuso, ordenem certo; sem `ultima_atividade` legível, vale `criada_em`.
/// Quando um lembrete sem texto dispara (`lembrado_em` em ms), a conversa sobe ao topo.
fn chave_ordem(s: &Value, lembrado_em_ms: Option<i64>) -> (i128, String) {
    let instante = |k: &str| {
        s[k].as_str().and_then(|t| {
            time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok()
        })
    };
    let atividade_ns = instante("ultima_atividade")
        .or_else(|| instante("criada_em"))
        .map_or(0, time::OffsetDateTime::unix_timestamp_nanos);
    let lembrado_ns = lembrado_em_ms
        .filter(|ms| *ms > 0)
        .map_or(0, |ms| i128::from(ms) * 1_000_000);
    (
        atividade_ns.max(lembrado_ns),
        s["sessao"].as_str().unwrap_or_default().to_owned(),
    )
}

async fn sessoes(State(srv): State<Arc<Srv>>, uri: Uri, ident: Extension<Identidade>) -> Response {
    let q = api::consulta(&uri);
    let limite = match api::param(&q, "limite").map(str::parse::<usize>) {
        None => LIMITE_PADRAO,
        Some(Ok(n)) if (1..=LIMITE_MAX).contains(&n) => n,
        Some(_) => return ErroApi::invalido("limite de 1 a 200.").into_response(),
    };
    // Cursor opaco: a chave de ordem (`ultima_atividade` em nanossegundos
    // e `sessao`) do último item da página.
    let cursor = match api::param(&q, "cursor") {
        None => None,
        Some(t) => match util::de_b64(t)
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| {
                s.split_once('\n')
                    .and_then(|(a, b)| Some((a.parse::<i128>().ok()?, b.to_owned())))
            }) {
            Some(c) => Some(c),
            None => return ErroApi::invalido("cursor inválido.").into_response(),
        },
    };
    // Os filtros do Caderno 1 (`/v1/sessoes`); `estado` (v1.1) é o `estados` de lá (lista
    // separada por vírgula).
    let mut q_c1: Vec<(String, String)> = q
        .iter()
        .filter(|(k, _)| matches!(k.as_str(), "no" | "agente" | "pasta" | "area"))
        .cloned()
        .collect();
    if let Some(e) = api::param(&q, "estado").or_else(|| api::param(&q, "estados")) {
        q_c1.push(("estados".to_owned(), e.to_owned()));
    }
    let ator = match ident.0.ator() {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let tabela_precos = match srv.nucleo() {
        Some(n) => crate::gasto::TabelaPrecos::carregar_do_banco(n.pool_nucleo()).await,
        None => crate::gasto::TabelaPrecos::curada(),
    };
    let filtro = match api::FiltroSessoes::da_consulta(&srv, &ator, &q_c1).await {
        Ok(f) => f,
        Err(e) => return e.into_response(),
    };
    // #105059: as sessões do dono saem de uma leitura só, e é dela que a situação da conversa,
    // a equipe e o gasto de cada item são projetados. Antes a lista relia cada sessão três vezes
    // e ainda ia ao banco pelo nó, pelas filhas, pelas permissões e pela base semanal de cada
    // item: umas dez idas por item, todas pela ponte síncrona.
    let lote = match crate::sessoes_lote::LoteSessoes::carregar(&srv, &ator.pessoa).await {
        Ok(l) => l,
        Err(e) => return ErroApi::interno(&e).into_response(),
    };
    let incluir_ocultas = matches!(
        api::param(&q, "incluir_ocultas"),
        Some("1" | "true" | "sim")
    );
    let filtro_origem_app = api::param(&q, "origem_app")
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty());
    // Sessões fechadas automaticamente por troca cross-motor (`substituida_por`) ou hibernadas
    // em thread ativa (`thread_sessoes.estado = 'hibernada'`) continuam acessíveis por ID direto
    // (`GET /api/v1/sessoes/{s}`), mas não poluem a Caixa nem a barra lateral nem comem página.
    let hibernadas_set =
        crate::troca_agente::sessoes_hibernadas_da_pessoa(srv.banco.pool_nucleo(), &ator.pessoa)
            .await;
    let mut lista_bruta: Vec<Value> = lote
        .sessoes()
        .filter(|s| filtro.aceita(&srv, &ator, s))
        .filter(|s| {
            !(s["estado"].as_str() == Some("fechada")
                && s["substituida_por"]
                    .as_str()
                    .is_some_and(|x| !x.trim().is_empty()))
        })
        .filter(|s| {
            let sid = s["sessao"].as_str().unwrap_or_default();
            !hibernadas_set.contains(sid)
                && s.get("hibernada_em_thread")
                    .and_then(Value::as_str)
                    .is_none_or(|x| x.trim().is_empty())
        })
        .cloned()
        .map(|mut s| {
            api::normalizar_modo_sessao(&mut s);
            s
        })
        .collect();
    // Chats ocultos criados por apps (`conversas.oculta = 1`) saem da listagem padrão e da
    // barra lateral, mas seguem abríveis por link direto e aparecem quando `incluir_ocultas=1`.
    let mut ocultas_set: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut app_por_sessao: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    if let Some(n) = srv.nucleo()
        && let Ok(idt) = n.areas_srv.resolver_identidade_sync(&ator.pessoa)
        && let Ok(linhas) = sqlx::query_as::<_, (String, String, i64)>(
            "SELECT c.sessao, coa.origem_app, coa.oculta \
               FROM conversas_origem_app coa \
               JOIN conversas c ON c.id = coa.conversa_id \
              WHERE coa.email = ?1 AND c.sessao IS NOT NULL AND c.sessao != '' \
                AND (coa.oculta != 0 OR coa.origem_app != '')",
        )
        .bind(idt.email.trim().to_ascii_lowercase())
        .fetch_all(n.pool_nucleo())
        .await
    {
        for (sid, oapp, oc) in linhas {
            if oc != 0 {
                ocultas_set.insert(sid.clone());
            }
            if !oapp.is_empty() {
                app_por_sessao.insert(sid, oapp);
            }
        }
    }
    if let Some(ref alvo_app) = filtro_origem_app {
        lista_bruta.retain(|s| {
            s["sessao"]
                .as_str()
                .and_then(|sid| app_por_sessao.get(sid))
                .is_some_and(|a| a == alvo_app)
        });
    }
    let ocultas_total = lista_bruta
        .iter()
        .filter(|s| {
            s["sessao"]
                .as_str()
                .is_some_and(|sid| ocultas_set.contains(sid))
        })
        .count();
    if !incluir_ocultas && !ocultas_set.is_empty() {
        lista_bruta.retain(|s| {
            !s["sessao"]
                .as_str()
                .is_some_and(|sid| ocultas_set.contains(sid))
        });
    }
    let todos_ids: Vec<String> = lista_bruta
        .iter()
        .filter_map(|s| s["sessao"].as_str().map(str::to_owned))
        .collect();
    let marcas_lembrete =
        sessoes_lembretes::marcas_lembrete_sessoes(&srv, &ator.pessoa, &todos_ids).await;
    let lembrado_de = |s: &Value| -> Option<i64> {
        let sid = s["sessao"].as_str()?;
        marcas_lembrete.get(sid).and_then(|m| m.lembrado_em)
    };
    let (lista, proximo) = {
        let mut lista = lista_bruta;
        // Atividade mais recente (ou lembrete disparado mais recente) primeiro; ordem total (o
        // `sessao` desempata) e estável para o cursor.
        lista.sort_by_cached_key(|s| std::cmp::Reverse(chave_ordem(s, lembrado_de(s))));
        if let Some(c) = &cursor {
            lista.retain(|s| chave_ordem(s, lembrado_de(s)) < *c);
        }
        let mais = lista.len() > limite;
        lista.truncate(limite);
        let proximo = if mais {
            lista.last().map(|s| {
                let (a, b) = chave_ordem(s, lembrado_de(s));
                util::b64(format!("{a}\n{b}").as_bytes())
            })
        } else {
            None
        };
        (lista, proximo)
    };
    // : `orq` e `funcionario` da página inteira numa consulta só (dono pela identidade; as sessões já
    // passaram pelo filtro de dono e área da rota).
    let ids: Vec<String> = lista
        .iter()
        .filter_map(|s| s["sessao"].as_str().map(str::to_owned))
        .collect();
    let orq = crate::nucleo::situacao::orq_das_sessoes(&srv, &lote, &ator.pessoa, &ids).await;
    // Permissões, equipes e base semanal da página inteira, sem ida ao banco por item.
    let pendentes = crate::sessoes_lote::pendentes_das_sessoes(srv.banco.pool_nucleo(), &ids).await;
    let equipes = crate::equipe::projetar_sessoes_em_lote(&srv, &lote, &ator.pessoa, &ids).await;
    let semanal = crate::gasto_semanal::base_guardada_async(
        srv.banco.pool_nucleo(),
        srv.cfg.gasto.semanal_20x_usd,
    )
    .await;
    let sem_equipe = crate::equipe::EquipeSessao::vazia();
    let mut itens: Vec<Value> = lista
        .iter()
        .map(|s| {
            let sid = s["sessao"].as_str().unwrap_or_default();
            let n = pendentes.get(sid).copied().unwrap_or(0);
            let eq = equipes.get(sid).unwrap_or(&sem_equipe);
            let gs = crate::gasto::projetar_sessao_lista_de(
                &srv,
                &lote,
                &ator.pessoa,
                sid,
                &tabela_precos,
                || semanal.clone(),
            );
            let mut item = item_de_sessao(s, n, eq, &gs);
            crate::nucleo::situacao::DaConversa::aplicar(orq.get(sid), &mut item);
            item
        })
        .collect();
    sessoes_lembretes::enriquecer_lembretes_sessoes(
        &srv,
        &ator.pessoa,
        Some(&marcas_lembrete),
        &mut itens,
    )
    .await;
    (
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "sessoes": itens,
            "proximo_cursor": proximo,
            "ocultas_total": ocultas_total,
        })),
    )
        .into_response()
}

async fn abrir(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    _uri: Uri,
    ident: Extension<Identidade>,
    b: Bytes,
) -> Response {
    let d = match api::corpo(&b) {
        Ok(d) => d,
        Err(e) => return e.into_response(),
    };
    // D5: sem `no`, com a distribuição ligada, o servidor escolhe o nó.
    let distribuir = d.get("no").is_none_or(Value::is_null)
        && srv.0.cfg.distribuicao.ligada
        && srv.0.nucleo().is_some();
    let no = if distribuir {
        None
    } else {
        let Some(no) = d["no"].as_str().filter(|n| util::id_valido(n)) else {
            return ErroApi::invalido("Falta no.").into_response();
        };
        Some(no.to_owned())
    };
    // Mesma ordem de antes: corpo e `no` (400), depois o ator (401), depois o corpo da rota antiga.
    let a = match ident.0.ator() {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let r = match no {
        Some(no) => api::abrir_sessao_da_rota(srv.0, a, c, no, d).await,
        None => crate::distribuicao_abertura::abrir_pela_rota(srv.0, a, c, d).await,
    };
    adaptar(r, |mut v| {
        v["sessao"] = v["resultado"]["sessao"].clone();
        v
    })
    .await
}

async fn sessao(
    State(srv): State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    Path(s): Path<String>,
) -> Response {
    let ator = match ident.0.ator() {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let r = api::ler_sessao(
        State(srv.clone()),
        c.clone(),
        uri.clone(),
        ident.clone(),
        Path(s.clone()),
    )
    .await;
    let (st, mut v) = match r {
        Ok(r) if r.status() == StatusCode::OK => json_de(r).await,
        Ok(r) => return r,
        Err(e) => return e.into_response(),
    };
    // C-19: pendentes com todos os campos de S-35, da mesma projeção.
    let p = api::listar_permissoes(State(srv.clone()), c, uri, ident).await;
    let lista: Vec<Value> = match p {
        Ok(p) => json_de(p).await.1["permissoes"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|x| x["sessao"] == s.as_str())
            .collect(),
        Err(e) => return e.into_response(),
    };
    let tabela_precos = match srv.nucleo() {
        Some(n) => crate::gasto::TabelaPrecos::carregar_do_banco(n.pool_nucleo()).await,
        None => crate::gasto::TabelaPrecos::curada(),
    };
    let eq = crate::equipe::projetar_sessao_do_banco(&srv, &ator.pessoa, &s);
    let mut gasto = crate::gasto::projetar_sessao_detalhe(&srv, &ator.pessoa, &s, &tabela_precos);
    // : base do `%` do semanal 20x no fim de turno (calibrada pela conta 20x ou da config).
    let base_20x = crate::gasto_semanal::base_semanal_20x(
        srv.banco.pool_nucleo(),
        srv.cfg.gasto.semanal_20x_usd,
        crate::util::agora_unix(),
    )
    .await;
    gasto.aplicar_semanal_20x(base_20x);
    let sess = &mut v["sessao"];
    if let Some(obj) = sess.as_object_mut() {
        obj.remove("sessao_mae");
        obj.remove("delegacao");
        obj.remove(crate::gasto::CAMPO_GASTO_ESTADO);
    }
    sess["equipe"] = json!(eq);
    sess["gasto"] = json!(gasto);
    sess["permissoes_pendentes"] = json!(lista);
    // : situação e funcionário da conversa do Orquestrador ligada a esta sessão
    // (`null` sem conversa).
    let orq = crate::nucleo::situacao::orq_das_sessoes(
        &srv,
        &*srv,
        &ator.pessoa,
        std::slice::from_ref(&s),
    )
    .await;
    crate::nucleo::situacao::DaConversa::aplicar(orq.get(&s), sess);
    sessoes_lembretes::enriquecer_lembretes_sessoes(
        &srv,
        &ator.pessoa,
        None,
        std::slice::from_mut(sess),
    )
    .await;
    // : as conversas com que esta trocou fala (para o link de `de_conversa`).
    sess["conversas_ligadas"] =
        crate::nucleo::situacao::conversas_ligadas(&srv, &ator.pessoa, &s).await;
    crate::troca_agente::enriquecer_detalhe_sessao(&srv, &s, sess).await;
    if sess.get("ultimo_evento_id").is_none() {
        sess["ultimo_evento_id"] = json!(0);
    }
    (st, axum::Json(v)).into_response()
}

// ------------------------------------------------------------ eventos (C-20)

async fn eventos(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    s: Path<String>,
) -> Response {
    let q = api::consulta(&uri);
    let desde: u64 = api::param(&q, "desde_evento")
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    adaptar(api::historico(srv, c, uri, ident, s).await, move |v| {
        if v.get("saida").is_some() {
            return json!({"ok": true, "eventos": [], "mais": false, "ultimo_evento_id": desde, "saida": v["saida"]});
        }
        let ultimo = v["eventos"]
            .as_array()
            .and_then(|l| l.last())
            .and_then(|e| e["evento_id"].as_u64())
            .unwrap_or(desde);
        json!({
            "ok": true,
            "eventos": v["eventos"],
            "mais": v["mais"],
            "ultimo_evento_id": ultimo,
            "seq_atual": v["seq_atual"],
        })
    })
    .await
}

// ------------------------------------------------------------ fluxo (C-21)

/// C-13, S-42 (Base-2, item 2.3): assina a derrubada e só **depois**
/// relê a sessão no banco. `sair` grava a revogação antes de derrubar; se
/// a releitura ainda vê a sessão válida, a assinatura já está no mapa e a
/// derrubada a alcança. Revogada ou vencida entre o filtro e aqui: `401`.
#[allow(clippy::result_large_err)]
pub(crate) fn derrubar(
    srv: &Srv,
    cred: &Credencial,
) -> Result<Option<tokio::sync::watch::Receiver<bool>>, ErroApi> {
    let Some(resumo) = cred.sessao_web.as_ref() else {
        return Ok(None);
    };
    let d = srv.web.assinar_derrubada(resumo);
    crate::sessao_web::sessao_valida_em(&srv.banco, resumo, util::agora_unix())
        .map_err(|m| ErroApi::novo(401, "acesso.nao_autenticado", m, false))?;
    Ok(Some(d))
}

async fn fluxo_global(
    State(srv): State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    let a = match ident.ator() {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let d = match derrubar(&srv, &cred) {
        Ok(d) => d,
        Err(e) => return e.into_response(),
    };
    let q = api::consulta(&uri);
    let area_pedida = api::param(&q, "area")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    // C-B4 (G B-01): com o núcleo ligado, o fluxo sem `?area=` (cliente antigo) vale pela
    // área ativa da pessoa e assina a derrubada do mesmo jeito; nunca fica sem queda.
    let area_pedida = match (area_pedida, srv.nucleo()) {
        (Some(a_), _) => Some(a_),
        (None, Some(n)) => match n.areas_srv.area_ativa_efetiva(&a).await {
            Ok((ativa, _)) => Some(ativa),
            Err(e) => return e.into_response(),
        },
        (None, None) => None,
    };
    let (area, derrubar_area) = match area_pedida {
        Some(aid) => {
            if let Some(n) = srv.nucleo() {
                let (reg, _) = match n.areas_srv.autorizar_ativa(&a, &aid, false).await {
                    Ok(v) => v,
                    Err(e) => return e.into_response(),
                };
                // PS-C1: assina antes e revalida no cache para não perder remoção concorrente.
                let rx_area = srv.assinar_derrubada_area(&a.pessoa, &reg.id);
                if !n.areas_srv.eh_membro_sync(&a.pessoa, &reg.id) {
                    return ErroApi::novo(
                        403,
                        "acesso.proibido",
                        "Sem permissão para esta área.",
                        false,
                    )
                    .into_response();
                }
                (Some(reg.id), Some(rx_area))
            } else {
                (Some(aid), None)
            }
        }
        None => (None, None),
    };
    let op = OpFluxo {
        sessao: None,
        area,
        api_v1: true,
        derrubar: d,
        derrubar_area,
    };
    api::fluxo_com(srv, a, &c, &uri, op).unwrap_or_else(IntoResponse::into_response)
}

async fn fluxo_sessao(
    State(srv): State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(s): Path<String>,
) -> Response {
    let a = match ident.ator() {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let d = match derrubar(&srv, &cred) {
        Ok(d) => d,
        Err(e) => return e.into_response(),
    };
    // C-B3: a área da sessão é a derivada (sem rótulo: raiz pela pasta ou padrão), e a
    // derrubada vale para toda sessão, não só a rotulada.
    let derrubar_area = if let Some(n) = srv.nucleo()
        && let Ok(sess) = api::sessao_minha(&srv, &a, &s)
    {
        let aid = n.areas_srv.area_da_sessao_sync(&sess);
        let aid = aid.as_str();
        if let Err(e) = n.areas_srv.autorizar_ativa(&a, aid, false).await {
            return e.into_response();
        }
        let rx_area = srv.assinar_derrubada_area(&a.pessoa, aid);
        if !n.areas_srv.eh_membro_sync(&a.pessoa, aid) {
            return ErroApi::novo(
                403,
                "acesso.proibido",
                "Sem permissão para esta área.",
                false,
            )
            .into_response();
        }
        Some(rx_area)
    } else {
        None
    };
    let op = OpFluxo {
        sessao: Some(s),
        area: None,
        api_v1: true,
        derrubar: d,
        derrubar_area,
    };
    api::fluxo_com(srv, a, &c, &uri, op).unwrap_or_else(IntoResponse::into_response)
}

// ------------------------------------------------------------ comandos (C-22)

async fn comando(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    s: String,
    acao: &str,
    b: Bytes,
) -> Response {
    let r = api::comando_sessao(srv, c, uri, ident, Path((s, acao.to_owned())), b).await;
    adaptar(r, igual).await
}

async fn mensagens(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    Path(s): Path<String>,
    b: Bytes,
) -> Response {
    comando(srv, c, uri, ident, s, "enviar", b).await
}

async fn parar(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    Path(s): Path<String>,
    b: Bytes,
) -> Response {
    comando(srv, c, uri, ident, s, "parar", b).await
}

async fn definir(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    Path(s): Path<String>,
    b: Bytes,
) -> Response {
    comando(srv, c, uri, ident, s, "definir", b).await
}

async fn fechar(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    Path(s): Path<String>,
    b: Bytes,
) -> Response {
    comando(srv, c, uri, ident, s, "fechar", b).await
}

async fn concluir_sessao(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(s): Path<String>,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        crate::i2_comum::exigir_acao(&headers)?;
        let (ator, nucleo) = crate::i2_comum::exigir_humano(&srv, &ident)?;
        if cred.escopo_aparelho.as_deref() == Some("leitura") {
            return Err(ErroApi::novo(
                403,
                "auth.aparelho_somente_leitura",
                "Aparelho com acesso de leitura não pode concluir sessões.",
                false,
            ));
        }
        let idt = nucleo
            .areas_srv
            .resolver_identidade_sync(&ator.pessoa)
            .map_err(crate::nucleo::recusa_para_erro)?;
        let email = idt.email.trim().to_ascii_lowercase();
        let conv_id = match api::sessao_autorizada(&srv, &ator, &s, true).await {
            Ok(_) => sqlx::query_scalar::<_, i64>(
                "SELECT id FROM conversas WHERE email = ?1 AND sessao = ?2 ORDER BY id DESC LIMIT 1",
            )
            .bind(&email)
            .bind(&s)
            .fetch_optional(nucleo.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("Falha ao buscar conversa da sessão: {e}")))?
            .ok_or_else(|| ErroApi::nao_encontrado("Conversa da sessão não encontrada."))?,
            Err(e) if e.status == 404 => {
                let (id, area_trab) = sqlx::query_as::<_, (i64, String)>(
                    "SELECT c.id, COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') \
                     FROM conversas c LEFT JOIN conversas mae ON mae.id = c.mae_id \
                     WHERE c.email = ?1 AND c.sessao = ?2 ORDER BY c.id DESC LIMIT 1",
                )
                .bind(&email)
                .bind(&s)
                .fetch_optional(nucleo.pool_nucleo())
                .await
                .map_err(|err| {
                    ErroApi::interno(&format!("Falha ao buscar conversa da sessão: {err}"))
                })?
                .ok_or(e)?;
                let area_ef = if area_trab.trim().is_empty() {
                    nucleo.area_casa.as_str()
                } else {
                    area_trab.trim()
                };
                nucleo.areas_srv.autorizar_ativa(&ator, area_ef, true).await?;
                id
            }
            Err(e) => return Err(e),
        };
        let p = nucleo_agenda::agendados::PessoaAgenda {
            email: email.clone(),
            nome: ator.nome.clone(),
            via: "tela".to_owned(),
            usuario: idt.usuario,
            eh_ponte: false,
        };
        let ent = nucleo_regras::regras::EntradaMudarConversa {
            area: None,
            fora: None,
            concluir: true,
            visto: true,
        };
        nucleo
            .regras_vivas()
            .await
            .map_err(crate::nucleo::recusa_para_erro)?
            .mudar_conversa(&p, conv_id, &ent, crate::i2_comum::agora_ms())
            .await
            .map_err(crate::nucleo::recusa_para_erro)?;
        sqlx::query("UPDATE conversas SET pede_subir = '' WHERE id = ?1 AND email = ?2")
            .bind(conv_id)
            .bind(&email)
            .execute(nucleo.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("Falha ao limpar pede_subir: {e}")))?;
        nucleo.situacao.emitir_da_conversa(conv_id).await;
        crate::nucleo::ok_json(json!({
            "ok": true,
            "conversa_id": conv_id,
            "sessao": s,
            "situacao": "concluida",
        }))
    }
    .await;
    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn visibilidade_sessao(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(s): Path<String>,
    b: Bytes,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        crate::i2_comum::exigir_acao(&headers)?;
        let (ator, nucleo) = crate::i2_comum::exigir_humano(&srv, &ident)?;
        if cred.escopo_aparelho.as_deref() == Some("leitura") {
            return Err(ErroApi::novo(
                403,
                "auth.aparelho_somente_leitura",
                "Aparelho com acesso de leitura não pode alterar visibilidade da sessão.",
                false,
            ));
        }
        let corpo = api::corpo(&b)?;
        let Some(oculta) = corpo.get("oculta").and_then(Value::as_bool) else {
            return Err(ErroApi::invalido("Informe oculta: true ou false."));
        };
        let idt = nucleo
            .areas_srv
            .resolver_identidade_sync(&ator.pessoa)
            .map_err(crate::nucleo::recusa_para_erro)?;
        let email = idt.email.trim().to_ascii_lowercase();
        let conv_id = match api::sessao_autorizada(&srv, &ator, &s, true).await {
            Ok(_) => sqlx::query_scalar::<_, i64>(
                "SELECT id FROM conversas WHERE email = ?1 AND sessao = ?2 ORDER BY id DESC LIMIT 1",
            )
            .bind(&email)
            .bind(&s)
            .fetch_optional(nucleo.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("Falha ao buscar conversa da sessão: {e}")))?
            .ok_or_else(|| ErroApi::nao_encontrado("Conversa da sessão não encontrada."))?,
            Err(e) if e.status == 404 => {
                let (id, area_trab) = sqlx::query_as::<_, (i64, String)>(
                    "SELECT c.id, COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') \
                     FROM conversas c LEFT JOIN conversas mae ON mae.id = c.mae_id \
                     WHERE c.email = ?1 AND c.sessao = ?2 ORDER BY c.id DESC LIMIT 1",
                )
                .bind(&email)
                .bind(&s)
                .fetch_optional(nucleo.pool_nucleo())
                .await
                .map_err(|err| {
                    ErroApi::interno(&format!("Falha ao buscar conversa da sessão: {err}"))
                })?
                .ok_or(e)?;
                let area_ef = if area_trab.trim().is_empty() {
                    nucleo.area_casa.as_str()
                } else {
                    area_trab.trim()
                };
                nucleo.areas_srv.autorizar_ativa(&ator, area_ef, true).await?;
                id
            }
            Err(e) => return Err(e),
        };
        let agora = crate::i2_comum::agora_ms();
        sqlx::query(
            "INSERT INTO conversas_origem_app (conversa_id, email, origem_app, oculta, criado_em) \
             VALUES (?1, ?2, '', ?3, ?4) \
             ON CONFLICT(conversa_id) DO UPDATE SET oculta = excluded.oculta",
        )
        .bind(conv_id)
        .bind(&email)
        .bind(i64::from(oculta))
        .bind(agora)
        .execute(nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("Falha ao atualizar visibilidade da sessão: {e}")))?;
        let _ = sqlx::query("UPDATE conversas SET atualizado_em = ?1 WHERE id = ?2 AND email = ?3")
            .bind(agora)
            .bind(conv_id)
            .bind(&email)
            .execute(nucleo.pool_nucleo())
            .await;
        nucleo.situacao.emitir_da_conversa(conv_id).await;
        crate::nucleo::ok_json(json!({
            "ok": true,
            "conversa_id": conv_id,
            "sessao": s,
            "oculta": oculta,
        }))
    }
    .await;
    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

// ------------------------------------------------------------ fila (C-23)

async fn fila(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    s: Path<String>,
) -> Response {
    adaptar(api::listar_fila(srv, c, uri, ident, s).await, |v| {
        let r = v["resultado"].get("fila").unwrap_or(&v["resultado"]);
        let mut o = json!({"ok": true, "parada": r.get("parada").cloned().unwrap_or(json!(false)),
            "itens": r.get("itens").cloned().unwrap_or(json!([]))});
        if let Some(m) = r.get("motivo_espera").filter(|m| !m.is_null()) {
            o["motivo_espera"] = m.clone();
        }
        // P-2: o motivo da fila parada vai à tela, que só muda a frase na queda.
        if let Some(m) = r.get("parada_por").filter(|m| !m.is_null()) {
            o["parada_por"] = m.clone();
        }
        o
    })
    .await
}

async fn comando_de_fila(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    s: String,
    acao: &str,
    b: Bytes,
) -> Response {
    let r = api::comando_fila(srv, c, uri, ident, Path((s, acao.to_owned())), b).await;
    adaptar(r, igual).await
}

async fn editar_item(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    Path((s, item)): Path<(String, String)>,
    b: Bytes,
) -> Response {
    let d = match api::corpo(&b) {
        Ok(d) => d,
        Err(e) => return e.into_response(),
    };
    let corpo = com_corpo(json!({"item": item, "texto": d["texto"]}));
    comando_de_fila(srv, c, uri, ident, s, "editar", corpo).await
}

async fn tirar_item(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    Path((s, item)): Path<(String, String)>,
) -> Response {
    let corpo = com_corpo(json!({"item": item}));
    comando_de_fila(srv, c, uri, ident, s, "tirar", corpo).await
}

async fn soltar(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    Path(s): Path<String>,
) -> Response {
    comando_de_fila(srv, c, uri, ident, s, "soltar", Bytes::new()).await
}

async fn promover_item(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    Path((s, item)): Path<(String, String)>,
    b: Bytes,
) -> Response {
    let mut obj = json!({"item": item});
    if !b.is_empty()
        && let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(&b)
    {
        if let Some(v) = m.get("interromper").and_then(Value::as_bool) {
            obj["interromper"] = json!(v);
        }
        if let Some(v) = m.get("apenas_fila").and_then(Value::as_bool) {
            obj["apenas_fila"] = json!(v);
        }
    }
    let corpo = com_corpo(obj);
    comando_de_fila(srv, c, uri, ident, s, "promover", corpo).await
}

// ------------------------------------------------------------ permissões (C-24)

async fn permissoes(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
) -> Response {
    adaptar(api::listar_permissoes(srv, c, uri, ident).await, |v| {
        let mut l = v["permissoes"].as_array().cloned().unwrap_or_default();
        // Vencimento mais próximo primeiro (RFC 3339 em UTC ordena como texto).
        l.sort_by(|a, b| {
            a["vence_em"]
                .as_str()
                .unwrap_or("~")
                .cmp(b["vence_em"].as_str().unwrap_or("~"))
        });
        json!({"ok": true, "permissoes": l})
    })
    .await
}

async fn responder(
    srv: State<Arc<Srv>>,
    c: HeaderMap,
    uri: Uri,
    ident: Extension<Identidade>,
    cred: Option<Extension<Credencial>>,
    pedido: Path<String>,
    b: Bytes,
) -> Response {
    // CADERNO-13 · S2-WIRE (`C13-27.3`): pedidos `sp24_*` são dos Servidores SSH e se decidem
    // aqui, sem ir ao motor.
    if crate::servidores_rotas::eh_pedido_s24(&pedido.0) {
        return crate::servidores_rotas::responder_s24(
            srv.0.clone(),
            c,
            ident.0.clone(),
            cred.map(|Extension(x)| x),
            pedido.0.clone(),
            b,
        )
        .await;
    }
    adaptar(
        api::responder_permissao(srv, c, uri, ident, pedido, b).await,
        |v| {
            let r = &v["resultado"];
            let mut o = json!({"ok": true, "situacao": r["situacao"]});
            if let Some(m) = r.get("motivo").filter(|m| !m.is_null()) {
                o["motivo"] = m.clone();
            }
            if v["repetida"] == true {
                o["repetida"] = json!(true);
            }
            o
        },
    )
    .await
}

async fn sincronizar_modelos_equipe(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    Extension(ident): Extension<Identidade>,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        crate::i2_comum::exigir_acao(&headers)?;
        let (ator, nucleo) = crate::i2_comum::exigir_admin_pessoa(&srv, &ident)?;
        let chave = crate::i2_comum::exigir_chave_idempotencia(&headers)?;
        let idt = nucleo
            .areas_srv
            .resolver_identidade_sync(&ator.pessoa)
            .map_err(crate::nucleo::recusa_para_erro)?;
        let p = nucleo_equipe::empresa::PessoaEquipe {
            email: idt.email,
            nome: ator.nome.clone(),
            via: "tela".to_owned(),
        };
        let agora = crate::i2_comum::agora_ms();
        let resumo = crate::util::sha256_hex(b"{}");
        let out = crate::i2_comum::com_idempotencia(
            &srv,
            &ator.pessoa,
            "POST",
            "/api/v1/equipe/modelos/sincronizar",
            &chave,
            &resumo,
            || async {
                let _ = crate::modelos_descoberta::sincronizar_modelos_lyber(&srv, true).await;
                let (r, radar, novos_bm) =
                    crate::benchmarks_sync::buscar_e_sincronizar_benchmarks_com_radar(
                        &srv, nucleo, &p, agora, true,
                    )
                    .await?;
                crate::nucleo::ok_json(json!({
                    "ok": true,
                    "boards_consultados": r.boards_consultados,
                    "boards_com_sucesso": r.boards_com_sucesso,
                    "linhas_lidas_kaggle": r.linhas_lidas_kaggle,
                    "modelos_aa_lidos": r.modelos_aa_lidos,
                    "mapeados": r.mapeados,
                    "propostas": r.propostas,
                    "aplicadas": r.aplicadas,
                    "mudancas": r.mudancas,
                    "versoes_disponiveis": radar.disponiveis,
                    "modelos_novos_benchmarks": novos_bm,
                }))
            },
        )
        .await?;
        Ok(out)
    }
    .await;
    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod testes_cache_sonda {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::{mpsc, watch};

    use crate::banco::{self, NOS};
    use crate::canal::No;
    use crate::config::{Papel, TipoAtor};
    use crate::{Conexao, Saida, travar};

    fn srv_teste() -> (tempfile::TempDir, Arc<Srv>) {
        let dir = tempfile::tempdir().unwrap();
        let pasta_srv = dir.path().join("srv");
        std::fs::create_dir_all(&pasta_srv).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let cfg = crate::config::Config {
            pasta_dados: pasta_srv.clone(),
            endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            nome_publico: "localhost".to_owned(),
            endereco_publico: None,
            certificado: pasta_srv.join("dummy.crt"),
            chave_tls: pasta_srv.join("dummy.key"),
            endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            validade_conexao_s: 600,
            validade_codigo_s: 600,
            prazo_comando_s: 5,
            prazo_abrir_s: 10,
            token: Vec::new(),
            origens_permitidas: Vec::new(),
            limites: crate::config::Limites::default(),
            proxy_confiavel: None,
            tls_consumo: None,
            servidor_ferramentas: Vec::new(),
            introspeccao_resumo: None,
            validade_credencial_s: 600,
            retencao: crate::retencao::Retencao::default(),
            pasta_ativos: None,
            raiz_areas: None,
            raizes_proibidas_extras: Vec::new(),
            area_padrao: None,
            area: Vec::new(),
            navegador: Default::default(),
            terminal: Default::default(),
            apps: Default::default(),
            origens_apps_permitidas: Vec::new(),
            instalacao: Default::default(),
            gasto: Default::default(),
            distribuicao: Default::default(),
            permitir_token_pessoa_teste: true,
            cadernos: Default::default(),
        };
        let srv = Srv::novo(cfg).expect("Srv::novo");
        (dir, srv)
    }

    fn gravar_no(srv: &Srv, no: &str, dono: &str, sinal_de_vida: Option<String>) {
        let reg = No {
            no: no.to_owned(),
            chave_publica: "chave-pub-teste".to_owned(),
            impressao_digital: "fp-teste".to_owned(),
            dono: dono.to_owned(),
            autorizados: Vec::new(),
            estado: "ativo".to_owned(),
            maquina: "pc-teste".to_owned(),
            nome: Some("PC Teste".to_owned()),
            usuario: dono.to_owned(),
            motor: Some("0.6.0-teste".to_owned()),
            ultimo_seq: 0,
            epoca: Some("ep-1".to_owned()),
            versao_incompativel: false,
            ultimo_no_estado: None,
            sinal_de_vida,
            criado_em: util::agora(),
        };
        let no_k = no.to_owned();
        srv.banco
            .transacao(move |tx| banco::gravar(tx, NOS, &no_k, &reg))
            .expect("gravar no");
    }

    fn conectar_no(
        srv: &Arc<Srv>,
        no: &str,
        geracao: u64,
        atraso_ms: u64,
        envios_claude: Arc<AtomicUsize>,
        envios_codex: Arc<AtomicUsize>,
    ) -> (watch::Sender<bool>, tokio::task::JoinHandle<()>) {
        let (tx_saida, mut rx_saida) = mpsc::unbounded_channel::<Saida>();
        let (tx_fechada, rx_fechada) = watch::channel(false);
        let con = Arc::new(Conexao {
            no: no.to_owned(),
            geracao,
            saida: tx_saida,
            pendentes: std::sync::Mutex::new(HashMap::new()),
            fechada: rx_fechada,
            compativel: true,
        });
        travar(&srv.conexoes).insert(no.to_owned(), con.clone());
        let con_bg = con.clone();
        let handle = tokio::spawn(async move {
            while let Some(Saida::Texto(txt)) = rx_saida.recv().await {
                let v: Value = serde_json::from_str(&txt).unwrap();
                if v["nome"] == "agente.sondar" {
                    let ag = v["dados"]["agente"].as_str().unwrap_or_default().to_owned();
                    let n = if ag == "claude" {
                        envios_claude.fetch_add(1, Ordering::SeqCst) + 1
                    } else {
                        envios_codex.fetch_add(1, Ordering::SeqCst) + 1
                    };
                    let id = v["id"].as_str().unwrap().to_owned();
                    let con_r = con_bg.clone();
                    tokio::spawn(async move {
                        if atraso_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(atraso_ms)).await;
                        }
                        if let Some(p) = travar(&con_r.pendentes).remove(&id) {
                            let _ = p.resposta.send(json!({
                                "v": 1,
                                "tipo": "resposta",
                                "id": id,
                                "ok": true,
                                "resultado": {"agente": ag, "instalado": true, "rodada": n, "geracao": geracao}
                            }));
                        }
                    });
                }
            }
        });
        (tx_fechada, handle)
    }

    fn ident_pessoa(pessoa: &str) -> Identidade {
        Identidade(Ok(Ator {
            pessoa: pessoa.to_owned(),
            nome: pessoa.to_owned(),
            papel: Papel::Usuario,
            tipo_ator: TipoAtor::Pessoa,
            escopos: Vec::new(),
        }))
    }

    async fn chamar_sondar(
        srv: &Arc<Srv>,
        pessoa: &str,
        no: &str,
        uri_str: &str,
        corpo: Value,
        ttl: Duration,
    ) -> (StatusCode, HeaderMap, Value) {
        let resp = sondar_com_ttl(
            State(srv.clone()),
            HeaderMap::new(),
            uri_str.parse::<Uri>().unwrap(),
            Extension(ident_pessoa(pessoa)),
            Path(no.to_owned()),
            Bytes::from(corpo.to_string()),
            ttl,
        )
        .await;
        let hdrs = resp.headers().clone();
        let (st, val) = json_de(resp).await;
        (st, hdrs, val)
    }

    #[tokio::test]
    async fn sondar_cache_responde_em_sequencia_sem_resondar_e_respeita_forcar() {
        let (_dir, srv) = srv_teste();
        let no = "no-CacheSeqTest0001";
        gravar_no(&srv, no, "ana", Some(util::agora()));
        let envios_claude = Arc::new(AtomicUsize::new(0));
        let envios_codex = Arc::new(AtomicUsize::new(0));
        let (_tx_f, bg) = conectar_no(
            &srv,
            no,
            1,
            40,
            envios_claude.clone(),
            envios_codex.clone(),
        );

        // 1ª chamada: vai ao nó (miss)
        let (st1, h1, v1) = chamar_sondar(
            &srv,
            "ana",
            no,
            &format!("/api/v1/nos/{no}/sondar"),
            json!({"agente": "claude"}),
            TTL_CACHE_SONDA_PADRAO,
        )
        .await;
        assert_eq!(st1, StatusCode::OK, "{v1}");
        assert_eq!(v1["resultado"]["rodada"], 1);
        assert_eq!(
            h1.get("x-sonda-cache").and_then(|v| v.to_str().ok()),
            Some("miss")
        );
        assert_eq!(envios_claude.load(Ordering::SeqCst), 1);

        // 2ª chamada em sequência: responde do cache (< 20 ms) sem re-sondar o nó
        let t0 = Instant::now();
        let (st2, h2, v2) = chamar_sondar(
            &srv,
            "ana",
            no,
            &format!("/api/v1/nos/{no}/sondar"),
            json!({"agente": "claude"}),
            TTL_CACHE_SONDA_PADRAO,
        )
        .await;
        let dt = t0.elapsed();
        assert_eq!(st2, StatusCode::OK, "{v2}");
        assert_eq!(v2, v1);
        assert_eq!(
            h2.get("x-sonda-cache").and_then(|v| v.to_str().ok()),
            Some("hit")
        );
        assert_eq!(
            envios_claude.load(Ordering::SeqCst),
            1,
            "segunda chamada dentro do TTL não deve re-sondar o nó"
        );
        assert!(
            dt < Duration::from_millis(20),
            "hit de cache deve responder em < 20 ms, levou {:?}",
            dt
        );
        eprintln!(
            "[METRICA TAREFA 13] sondar cache hit: {:.3} ms (miss c/ atraso simulado 40 ms, envios ao nó = {})",
            dt.as_secs_f64() * 1000.0,
            envios_claude.load(Ordering::SeqCst)
        );

        // Agente diferente isola a chave do cache
        let (st_cx, h_cx, v_cx) = chamar_sondar(
            &srv,
            "ana",
            no,
            &format!("/api/v1/nos/{no}/sondar"),
            json!({"agente": "codex"}),
            TTL_CACHE_SONDA_PADRAO,
        )
        .await;
        assert_eq!(st_cx, StatusCode::OK);
        assert_eq!(v_cx["resultado"]["agente"], "codex");
        assert_eq!(
            h_cx.get("x-sonda-cache").and_then(|v| v.to_str().ok()),
            Some("miss")
        );
        assert_eq!(envios_codex.load(Ordering::SeqCst), 1);

        // Pessoa não autorizada (S-22) continua recebendo 403 e não derruba o cache da dona
        let (st_403, _, _) = chamar_sondar(
            &srv,
            "bia",
            no,
            &format!("/api/v1/nos/{no}/sondar"),
            json!({"agente": "claude"}),
            TTL_CACHE_SONDA_PADRAO,
        )
        .await;
        assert_eq!(st_403, StatusCode::FORBIDDEN);
        let (st_hit2, h_hit2, _) = chamar_sondar(
            &srv,
            "ana",
            no,
            &format!("/api/v1/nos/{no}/sondar"),
            json!({"agente": "claude"}),
            TTL_CACHE_SONDA_PADRAO,
        )
        .await;
        assert_eq!(st_hit2, StatusCode::OK);
        assert_eq!(
            h_hit2.get("x-sonda-cache").and_then(|v| v.to_str().ok()),
            Some("hit")
        );
        assert_eq!(envios_claude.load(Ordering::SeqCst), 1);

        // ?forcar=1 ignora cache, re-sonda o nó e atualiza o cache
        let (st3, h3, v3) = chamar_sondar(
            &srv,
            "ana",
            no,
            &format!("/api/v1/nos/{no}/sondar?forcar=1"),
            json!({"agente": "claude"}),
            TTL_CACHE_SONDA_PADRAO,
        )
        .await;
        assert_eq!(st3, StatusCode::OK);
        assert_eq!(v3["resultado"]["rodada"], 2);
        assert_eq!(
            h3.get("x-sonda-cache").and_then(|v| v.to_str().ok()),
            Some("bypass")
        );
        assert_eq!(envios_claude.load(Ordering::SeqCst), 2);

        // Próxima chamada normal lê a rodada 2 recém-atualizada do cache
        let (st4, h4, v4) = chamar_sondar(
            &srv,
            "ana",
            no,
            &format!("/api/v1/nos/{no}/sondar"),
            json!({"agente": "claude"}),
            TTL_CACHE_SONDA_PADRAO,
        )
        .await;
        assert_eq!(st4, StatusCode::OK);
        assert_eq!(v4["resultado"]["rodada"], 2);
        assert_eq!(
            h4.get("x-sonda-cache").and_then(|v| v.to_str().ok()),
            Some("hit")
        );
        assert_eq!(envios_claude.load(Ordering::SeqCst), 2);

        bg.abort();
    }

    #[tokio::test]
    async fn sondar_cache_invalida_em_queda_reconexao_heartbeat_e_ttl() {
        let (_dir, srv) = srv_teste();
        let no = "no-CacheQuedaTest02";
        gravar_no(&srv, no, "ana", Some(util::agora()));
        let envios_claude = Arc::new(AtomicUsize::new(0));
        let envios_codex = Arc::new(AtomicUsize::new(0));
        let (tx_f1, bg1) = conectar_no(
            &srv,
            no,
            1,
            5,
            envios_claude.clone(),
            envios_codex.clone(),
        );

        // Aquece cache na geração 1
        let (st1, _, v1) = chamar_sondar(
            &srv,
            "ana",
            no,
            &format!("/api/v1/nos/{no}/sondar"),
            json!({"agente": "claude"}),
            TTL_CACHE_SONDA_PADRAO,
        )
        .await;
        assert_eq!(st1, StatusCode::OK);
        assert_eq!(v1["resultado"]["rodada"], 1);
        assert_eq!(envios_claude.load(Ordering::SeqCst), 1);

        // 1) Simula queda/desconexão do nó: `fechada = true` e remoção de `srv.conexoes`
        let _ = tx_f1.send(true);
        travar(&srv.conexoes).remove(no);
        bg1.abort();

        let (st_queda, _, v_queda) = chamar_sondar(
            &srv,
            "ana",
            no,
            &format!("/api/v1/nos/{no}/sondar"),
            json!({"agente": "claude"}),
            TTL_CACHE_SONDA_PADRAO,
        )
        .await;
        assert_eq!(
            st_queda,
            StatusCode::SERVICE_UNAVAILABLE,
            "queda do nó deve invalidar cache imediatamente e devolver 503: {v_queda}"
        );

        // 2) Simula reconexão com nova geração (geração 2) -> re-sonda ao vivo
        let (_tx_f2, bg2) = conectar_no(
            &srv,
            no,
            2,
            5,
            envios_claude.clone(),
            envios_codex.clone(),
        );
        let (st_rec, h_rec, v_rec) = chamar_sondar(
            &srv,
            "ana",
            no,
            &format!("/api/v1/nos/{no}/sondar"),
            json!({"agente": "claude"}),
            TTL_CACHE_SONDA_PADRAO,
        )
        .await;
        assert_eq!(st_rec, StatusCode::OK);
        assert_eq!(v_rec["resultado"]["rodada"], 2);
        assert_eq!(v_rec["resultado"]["geracao"], 2);
        assert_eq!(
            h_rec.get("x-sonda-cache").and_then(|v| v.to_str().ok()),
            Some("miss")
        );
        assert_eq!(envios_claude.load(Ordering::SeqCst), 2);

        // 3) Simula falha de heartbeat (`sinal_de_vida` > 60 s atrás) -> invalida cache
        let velho = util::hora_de(time::OffsetDateTime::now_utc() - time::Duration::seconds(90));
        gravar_no(&srv, no, "ana", Some(velho));
        let (st_hb, h_hb, v_hb) = chamar_sondar(
            &srv,
            "ana",
            no,
            &format!("/api/v1/nos/{no}/sondar"),
            json!({"agente": "claude"}),
            TTL_CACHE_SONDA_PADRAO,
        )
        .await;
        assert_eq!(st_hb, StatusCode::OK);
        assert_eq!(v_hb["resultado"]["rodada"], 3);
        assert_eq!(
            h_hb.get("x-sonda-cache").and_then(|v| v.to_str().ok()),
            Some("miss")
        );
        assert_eq!(envios_claude.load(Ordering::SeqCst), 3);

        // 4) Expiração do TTL (garante <= 60 s mesmo sem evento de desconexão)
        assert!(TTL_CACHE_SONDA_PADRAO <= Duration::from_secs(60));
        gravar_no(&srv, no, "ana", Some(util::agora()));
        let ttl_curto = Duration::from_millis(50);
        let (st_t1, _, _) = chamar_sondar(
            &srv,
            "ana",
            no,
            &format!("/api/v1/nos/{no}/sondar"),
            json!({"agente": "claude"}),
            ttl_curto,
        )
        .await;
        assert_eq!(st_t1, StatusCode::OK);
        let antes = envios_claude.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(75)).await;
        let (st_t2, h_t2, _) = chamar_sondar(
            &srv,
            "ana",
            no,
            &format!("/api/v1/nos/{no}/sondar"),
            json!({"agente": "claude"}),
            ttl_curto,
        )
        .await;
        assert_eq!(st_t2, StatusCode::OK);
        assert_eq!(
            h_t2.get("x-sonda-cache").and_then(|v| v.to_str().ok()),
            Some("miss")
        );
        assert_eq!(envios_claude.load(Ordering::SeqCst), antes + 1);

        bg2.abort();
    }
}
