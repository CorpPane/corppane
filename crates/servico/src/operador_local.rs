#![forbid(unsafe_code)]
//! Operador local sem tela: `servico operar <grupo> <ação> …` (Leo: "o ideal é você
//! ter liberdade para injetar as coisas na migração e etc fazer tudo sem precisar do usuário").
//!
//! O que muda o estado do núcleo precisa do servidor rodando (o canal dos nós e os serviços do
//! domínio vivem nele), então o subcomando não abre os bancos: lê o `--config` só para achar a
//! pasta de dados e manda um pedido pelo soquete Unix `<pasta_dados>/operador.sock`.
//!
//! - **Quem pode:** o soquete é `0600` numa pasta `0700`; o servidor confere o outro lado por
//!   `SO_PEERCRED` (só o uid do próprio serviço) e o cliente confere o mesmo do lado dele. A
//!   `--pessoa` tem de ser administradora ativa com acesso completo em `auth_contas`.
//! - **Mesma regra da tela:** cada ação monta o chamador de administrador pelo mesmo
//!   [`crate::nucleo::chamador_do_ator`] das rotas e chama o miolo da rota (nada de SQL de regra
//!   aqui). O domínio vê a decisão como da pessoa (`via = "tela"`), como na rota; a origem fica na
//!   auditoria.
//! - **Auditoria:** todo pedido (aceito ou recusado) vai a `registro` (`srv.banco.auditar`) com
//!   `origem = "operador_local"`; as ações de conta gravam também `origem=operador_local` no
//!   detalhe de `agentes_contas_auditoria`.
//! - **`--ensaiar`:** confere tudo e diz o que faria, sem gravar.
//!
//! Ações:
//!
//! | grupo / ação | campos | miolo |
//! |---|---|---|
//! | `rotina pausar`, `rotina ligar` | `--slug` | `autorizar_objeto` + `ServicoRotinasSo::alternar` (religar zera as falhas e grava o marco `religada`) |
//! | `rotina editar` | `--slug [--modelo <m>] [--prompt-arquivo <arq> \| --prompt-stdin]` | `operador_agenda::rotina_editar`: `autorizar_objeto` + `ServicoRotinasSo::editar_com_origem`, restrito a `modelo` e/ou `prompt` em rotinas `agente` |
//! | `conta importar` | `--provedor --no --caminho --apelido --escopo [--risco-aceito]` | `agentes_rotas_extra::{conferir_no_importacao, conferir_risco_e_teto_importacao, efetivar_importacao}` |
//! | `conta adotar` | `--no --perfil --apelido --escopo [--risco-aceito]` | `agentes_rotas_extra::{conferir_no_adocao, conferir_perfil_e_limites_adocao, efetivar_adocao}` |
//! | `conta pausar`, `conta ligar` | `--conta` | `agentes_rotas::efetivar_pausa_conta` (o `PATCH .../contas/{id}` com só `pausada`) |
//! | `conta remover` | `--conta` | `agentes_rotas::efetivar_remocao_conta` (o `DELETE .../contas/{id}`, sem reautenticação) |
//! | `perfil remover` | `--no --perfil c10-ct_<id>` | `agentes_rotas_extra::remover_perfil_no_no`, só perfil órfão da importação |
//! | `hospedagem configurar` | `--portal (--apps --publicados \| --modo caminho --host) [--mesmo-site-aceito]` | `c4_apps::configurar_hospedagem_pelo_operador`: `validar_dominios_hospedagem_com` (ou, no modo caminho, `validar_hospedagem_por_caminho` contra portal, hosts de webhook e domínios próprios) + `salvar_hospedagem_config` (mantém TTL e modo dev gravados; a prévia isolada só no modo subdomínio; `--mesmo-site-aceito` aceita irmãos no mesmo eTLD+1, sem ela grava desligado) |
//! | `publicado criar` | `--area` + (`--slug --titulo --modo foto\|aovivo\|porta --origem-rel [--entrada] [--junto] [--porta]` ou `--de-manifesto <nucleo-play.json>`) `--visibilidade time` | `c4_apps::criar_publicado_pelo_operador` → `efeito_criar_publicado` da rota; só `time`; `aovivo` aponta para a pasta com `arquivos_permitidos` `["*"]` (pasta inteira, padrão e manifesto sem `modo`) ou o `--junto`/`junto`; porta responde `501` como a rota |
//! | `app publicar` | `--app --manifesto <arquivo> [--area] [--pasta]` | `c4_apps::publicar_pelo_operador`: o miolo de `POST /apps/{app}/publicar` (mesmo Nível 3 `apps.publicar`), com o manifesto lido do arquivo pelo cliente |
//! | `rotina webhook` | `--slug` | `operador_agenda::rotina_webhook`: `rotacionar_token_rotina` do C6; o token sai só na resposta e gira a cada chamada |
//! | `conversa arquivar` | `--conversa <id>` | `ServicoRegras::arquivar_conversa_nascendo`: só conversa `nascendo` sem sessão com todo item em `erro`/`cancelado` |
//! | `legado sincronizar` | `--origem <snapshot.db> [--midia <pasta>] [--transcricoes <pasta>] [--incluir-vivos]` | `legado_sincronizar::sincronizar` (histórico do Orquestrador antigo) |
//! | `scripts env` | `--item --env K=V[,K2=V2] [--remover K[,K2]]` | `operador_agenda::scripts_env`: grava `env_nao_secreto` e reaprova pelo caminho do `scripts chaves`; nome ou valor com cara de segredo dá `409 script.env_parece_segredo` |
//! | `cofre gravar` | `--nome --escopo pessoal\|time [--substituir]`, valor **só pela entrada padrão** | `c5_cofres::gravar_pelo_operador`: `salvar_chave_cofre` / `rotacionar_valor_chave` da tela; a saída e a auditoria nunca levam o valor |
//! | `cofre gravar --escopo app:<app>` | `--nome [--manifesto] [--substituir]` | o mesmo, no cofre do app: chave declarada no manifesto ou o segredo de identidade (`c4_apps::NOME_CHAVE_IDENTIDADE_APP`), que a publicação adota |
//! | `no renomear` | `--no (--nome <nome> \| --limpar)` | `api::efetivar_renomear_no`: o miolo de `PATCH /api/v1/nos/{no}` (Leo), sem sessão de tela; `--limpar` volta ao hostname |
//! | `app tarefas ligar\|desligar` | `--app [--tarefa]` | `c4_apps::tarefas_pelo_operador`: os `app_timer` pelo pausar/ligar da tela; `app publicar --tarefas desligadas` os cria desligados |
//! | `app parar` | `--app` | `c4_apps::parar_pelo_operador` → `efetivar_parar_app`, o miolo de `POST /apps/{app}/parar` (Nível 3 `apps.parar` gerado pelo operador, como no `app publicar`); religar é `app publicar` de novo |
//! | `app acessos` | `--app --pessoas p=papel[:custom][,…]` | `c4_apps::acessos_pelo_operador` → `efetivar_acessos_app`, o miolo de `PUT /apps/{app}/acessos` (Nível 3 `apps.acessos` gerado pelo operador, mesmo `alvo`); `--acesso-padrao` e `--palco-liberado` dão `501` como a rota |
//! | `publicado ligar\|desligar` | `--slug` | `c4_apps::ligar_publicado_pelo_operador` → `conferir_ligar` + `efetivar_ligar_publicado` de `POST /publicados/{slug}/ligar`, `etag` lido na hora; religar o que fica exposto (senha, público ou domínio próprio) é `409 operador.exposicao_pela_tela` |
//! | `publicado republicar` | `--slug` | `c4_apps::republicar_pelo_operador` → `conferir_republicar` + `efetivar_republicar_publicado` de `POST /publicados/{slug}/republicar`, `etag` lido na hora |
//! | `publicado remover` | `--slug` | `c4_apps::remover_publicado_pelo_operador` → `efetivar_remocao_publicado` de `DELETE /publicados/{slug}`; só `visibilidade = time` sem domínio próprio (`foto`/`aovivo`), preserva arquivos da área |
//! | `rotina rodar`, `scripts rodar` | `--slug` ou `--item` (rotina), `--item` (script) | `c6_agenda::rodar_pelo_operador` → `efetivar_rodar_item`, o miolo de `POST /agenda/{rotinas,scripts}/{id}/rodar` (disparo manual A6, chave `manual:operador-…`) |
//!
//! `servico agentes importar …` continua valendo como apelido de `servico operar conta importar …`.
//!
//! Protocolo: uma linha JSON de pedido (`{"v":1,"grupo","acao","pessoa","ensaiar","dados":{…}}`)
//! e uma linha JSON de resposta (`{"ok":true,"resultado":…}` ou
//! `{"ok":false,"status":N,"erro":{"codigo","mensagem","detalhes"?}}`).

use std::collections::BTreeMap;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nucleo_agenda::c6::fontes_e_bastidores::{DonoMotor, FonteAgenda, MotivoSuspensaoItem};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use zeroize::{Zeroize, Zeroizing};

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::config::{Papel, TipoAtor};
use crate::nucleo::{ChamadorOrq, EstadoOrq, recusa_para_erro};
use crate::{Srv, util};

/// Nome do soquete do operador dentro da pasta de dados do serviço.
pub const ARQUIVO_SOQUETE: &str = "operador.sock";
/// Origem gravada na auditoria.
pub const ORIGEM: &str = "operador_local";
/// Teto da linha de pedido.
const PEDIDO_MAX: usize = 256 * 1024;
/// Teto do arquivo de `--manifesto` (o mesmo do C4).
const MANIFESTO_MAX: u64 = 64 * 1024;
/// Teto do prompt lido de `--prompt-arquivo` ou `--prompt-stdin` (o domínio limita a 15.000 chars).
const PROMPT_MAX: u64 = 64 * 1024;
/// Prazo para o pedido chegar depois de conectar.
const PRAZO_LEITURA: Duration = Duration::from_secs(10);
/// Prazo total de uma ação: importar (30 s) + conferir (25 s) + até 4 remoções do perfil
/// temporário (15 s cada, com 10 s de espera entre elas) cabem com folga.
const PRAZO_ACAO: Duration = Duration::from_secs(180);
/// Prazo de `legado sincronizar`: lê o snapshot inteiro do antigo e grava numa transação só.
const PRAZO_LEGADO: Duration = Duration::from_secs(900);
/// Prazo de `legado sincronizar` com arquivos (`--midia`, `--transcricoes`): a primeira rodada
/// copia dezenas de GB antes de abrir a transação.
const PRAZO_LEGADO_ARQUIVOS: Duration = Duration::from_secs(4 * 3600);

fn prazo_do_pedido(pedido: &Value) -> Duration {
    if pedido["grupo"] == "consumo" {
        PRAZO_LEGADO
    } else if pedido["grupo"] != "legado" {
        PRAZO_ACAO
    } else if pedido["dados"]["midia"].is_string() || pedido["dados"]["transcricoes"].is_string() {
        PRAZO_LEGADO_ARQUIVOS
    } else {
        PRAZO_LEGADO
    }
}

pub const USO_OPERAR: &str = "uso:
  servico operar <grupo> <ação> (--config <arquivo.toml> | --soquete <caminho>) --pessoa <id> [campos] [--ensaiar] [--json]

  servico operar rotina pausar|ligar --slug <slug>
  servico operar rotina editar --slug <slug> [--modelo <modelo>] [--prompt-arquivo <caminho> | --prompt-stdin]
  servico operar conta importar --provedor <claude|antigravity|codex|grok|gemini|opencode> --no <no_id> --caminho <pasta> --apelido <apelido> --escopo <pessoal|time> [--risco-aceito]
  servico operar conta adotar --no <no_id> --perfil <perfil> --apelido <apelido> --escopo <pessoal|time> [--risco-aceito]
  servico operar scripts aprovar (--item <item_id> | --lote <0-3>)
  servico operar scripts chaves --item <item_id> --chaves NOME[,OUTRO]   (script ou gate_cmd de rotina: grava chaves_refs e reaprova)
  servico operar scripts env --item <item_id> --env NOME=valor[,OUTRO=valor] [--remover NOME[,OUTRO]]
      (env_nao_secreto do script ou gate_cmd, e reaprova; segredo vai por cofre gravar + scripts chaves)
  servico operar cofre gravar --nome <NOME> --escopo pessoal|time [--substituir] < arquivo-com-o-valor
      (o valor vem só pela entrada padrão, nunca como argumento; a saída não o mostra)
  servico operar cofre gravar --nome <NOME> --escopo app:<app> [--manifesto <nucleo-app.json>] [--substituir] < arquivo
      (chave declarada no manifesto do app, ou NUCLEO_IDENTIDADE_APP: o segredo com que o app já
       valida a identidade, que a publicação adota; app não registrado exige --manifesto)
  servico operar lote virar --lote <0-3> [--item <id>[,<id>…]]
  servico operar conta pausar|ligar|remover --conta <conta_id>
  servico operar provedor provar --provedor <id> --no <no_id>
  servico operar perfil remover --no <no_id> --perfil c10-ct_<id>   (perfil órfão da importação)
  servico operar hospedagem configurar --portal <fqdn> --apps <fqdn> --publicados <fqdn> [--mesmo-site-aceito]
  servico operar hospedagem configurar --modo caminho --portal <fqdn> --host <fqdn> [--mesmo-site-aceito]
      (apps e publicados em https://<host>/<nome>/; o portal fica no host dele)
  servico operar publicado criar --area <id> (--slug <s> --titulo <t> --modo foto|aovivo|porta --origem-rel <pasta> [--entrada index.html] [--junto a,b,pasta] [--porta N] | --de-manifesto <playground/x/nucleo-play.json>) --visibilidade time
      (aovivo lê a pasta a cada pedido: sem --junto, a pasta inteira; com ele, o index.html e os
       nomes dados. --de-manifesto: página sem modo vira aovivo da pasta inteira, modo aovivo leva
       o junto, modo foto copia)
  servico operar app publicar --app <slug> --manifesto <nucleo-app.json> [--area <id>] [--pasta <rel>] [--tarefas ligadas|desligadas]
  servico operar app tarefas ligar|desligar --app <slug> [--tarefa <id>]
      (app_timer do app; publicar com --tarefas desligadas e ligar no corte)
  servico operar app parar --app <slug>   (para o app; religar é app publicar de novo)
  servico operar app acessos --app <slug> --pessoas <pessoa>=<papel>[:<papel_custom>][,…]
      (papel: administrador, operador, leitura ou sem_acesso; --acesso-padrao e --palco-liberado
       ainda não ligados, como na tela)
  servico operar publicado ligar|desligar --slug <slug>
      (ligar só publicado de visibilidade time sem domínio próprio; o resto é pela tela)
  servico operar publicado republicar --slug <slug>   (nova cópia da pasta de origem)
  servico operar publicado remover --slug <slug>   (só visibilidade time sem domínio próprio; preserva arquivos da área)
  servico operar rotina rodar (--slug <slug> | --item <item_id>)
  servico operar scripts rodar --item <item_id>
  servico operar mcp-token criar --nome <nome> --escopos <lista> [--area <area_id>] [--expira-em <ms>]
  servico operar mcp-token listar
  servico operar mcp-token revogar --id <token_id>
  servico operar roteador-token criar --nome <nome> [--imagens] [--concorrencia <1..8>] [--limite-hora <1..2000>] [--expira-em <ms>]
  servico operar roteador-token listar
  servico operar roteador-token revogar --id <token_id>
  servico operar servidor listar|criar|atualizar|remover|sondar-host-key|confirmar-chave|sondar|permissoes
      (criar gera Ed25519 no Cofre por padrão; importada usa --chave-privada-stdin, nunca argumento)
  servico operar proxy listar|criar|atualizar|remover|testar|testar-todos|listar-provedores|provedores|conectar-provedor|sincronizar-provedor|remover-provedor
      (senha via --senha-stdin, --senha-cofre ou --senha-env-arquivo + --senha-env-chave; api_key via --api-key-stdin, --chave-cofre-id, --chave-cofre-nome ou --api-key-env-arquivo + --api-key-env-chave)
  servico operar no renomear --no <no_id> (--nome <nome> | --limpar)   (nome de exibição; --limpar volta ao hostname)
  servico operar rotina webhook --slug <slug>   (token só nesta saída; rodar de novo gira e invalida o anterior)
  servico operar conversa arquivar --conversa <id>   (só nascendo, sem sessão, itens em erro/cancelado)
  servico operar fila soltar (--sessao <id> | --conversa <id>)   (solta a fila parada de uma sessão pelo mesmo miolo da tela)
  servico operar duvida descartar --id <id>   (descarta dúvida aberta/obsoleta e marca o aviso duvida/fiscal-acao como lido)
  servico operar legado sincronizar --origem <snapshot .db> [--midia <pasta> [--dados-antigo <pasta>]] [--transcricoes <pasta>] [--incluir-vivos]
  servico operar consumo importar --de <consumo.db> [--ensaiar]
      (histórico do Orquestrador antigo: conversas, itens, entregas, trocas, dúvidas, agendados,
       retomadas, equipe, memórias, wiki, drive, envios, lotes, eventos, registro, rotinas
       executadas, configuração, benchmarks, PC e Chrome; --midia é a cópia da pasta de dados do
       antigo (anexos, ponte-arquivos, drive, wiki, chrome), --dados-antigo a pasta de dados como
       o antigo a via (reescreve o caminho dos anexos de itens e dúvidas) e --transcricoes a cópia
       das transcrições dos agentes, legíveis pelo serviço; idempotente; --ensaiar faz tudo,
       desfaz e não copia)
  servico agentes importar …  (o mesmo que operar conta importar)

Fala com o servidor rodando pelo soquete <pasta_dados>/operador.sock (só o usuário do serviço).
--pessoa tem de ser administradora ativa com acesso completo. --ensaiar confere e não grava.
scripts aprovar e lote virar geram a confirmação Nível 3 da pessoa sem Passkey (decisão #2218):
só script sem mudança desde a importação; o resto é script.mudou_desde_importacao.";

/// Caminho do soquete numa pasta de dados.
pub fn caminho_soquete(pasta_dados: &Path) -> PathBuf {
    pasta_dados.join(ARQUIVO_SOQUETE)
}

fn uid_proprio() -> u32 {
    rustix::process::geteuid().as_raw()
}

// =========================================================================
// Lado do servidor
// =========================================================================

/// Abre o soquete (`0600`), trocando um soquete velho do mesmo caminho; recusa qualquer outro
/// tipo de arquivo no lugar.
pub fn abrir_soquete(caminho: &Path) -> Result<UnixListener, String> {
    match std::fs::symlink_metadata(caminho) {
        Ok(m) if m.file_type().is_socket() => {
            std::fs::remove_file(caminho).map_err(|e| format!("soquete do operador: {e}"))?;
        }
        Ok(_) => {
            return Err(format!(
                "soquete do operador: {} existe e não é soquete",
                caminho.display()
            ));
        }
        Err(_) => {}
    }
    let l = UnixListener::bind(caminho).map_err(|e| format!("soquete do operador: {e}"))?;
    std::fs::set_permissions(caminho, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("soquete do operador: {e}"))?;
    Ok(l)
}

/// Atende o soquete até `parar`. Cada conexão leva um pedido e recebe uma resposta.
pub async fn servir(srv: Arc<Srv>, ouvinte: UnixListener, mut parar: watch::Receiver<bool>) {
    let uid = uid_proprio();
    loop {
        tokio::select! {
            r = ouvinte.accept() => {
                let Ok((s, _)) = r else { continue };
                match s.peer_cred() {
                    Ok(c) if c.uid() == uid => {}
                    Ok(c) => {
                        util::registrar(&format!(
                            "operador local: recusado uid {} (esperado {uid})",
                            c.uid()
                        ));
                        let s2 = srv.clone();
                        let uid_outro = c.uid();
                        tokio::spawn(async move {
                            auditar(&s2, &json!({ "uid": uid_outro }), Err(&ErroApi::novo(
                                403,
                                "operador.uid_recusado",
                                "Só o usuário do serviço usa o operador local.",
                                false,
                            )))
                            .await;
                        });
                        continue;
                    }
                    Err(_) => continue,
                }
                let s2 = srv.clone();
                tokio::spawn(async move { atender(s2, s).await });
            }
            _ = parar.changed() => break,
        }
    }
}

fn resposta_erro(e: &ErroApi) -> Value {
    let mut erro = json!({ "codigo": e.codigo, "mensagem": e.mensagem });
    if let Some(d) = &e.detalhes {
        erro["detalhes"] = (**d).clone();
    }
    json!({ "ok": false, "status": e.status, "erro": erro })
}

fn invalido(msg: &str) -> ErroApi {
    ErroApi::novo(400, "requisicao.invalida", msg, false)
}

async fn atender(srv: Arc<Srv>, s: UnixStream) {
    let (leitura, mut escrita) = s.into_split();
    let mut leitor = BufReader::new(leitura.take(PEDIDO_MAX as u64 + 1));
    let mut linha = String::new();
    let lido = tokio::time::timeout(PRAZO_LEITURA, leitor.read_line(&mut linha)).await;
    let resposta = match lido {
        Ok(Ok(n)) if n > 0 && n <= PEDIDO_MAX => match serde_json::from_str::<Value>(&linha) {
            Ok(mut pedido) => {
                linha.zeroize();
                let r = match tokio::time::timeout(prazo_do_pedido(&pedido), tratar(&srv, &pedido))
                    .await
                {
                    Ok(r) => r,
                    Err(_) => Err(ErroApi::novo(
                        503,
                        "no.tempo_esgotado",
                        "Tempo esgotado na ação do operador.",
                        true,
                    )),
                };
                apagar_valor(&mut pedido);
                auditar(&srv, &pedido, r.as_ref()).await;
                match r {
                    Ok(v) => json!({ "ok": true, "resultado": v }),
                    Err(e) => resposta_erro(&e),
                }
            }
            Err(_) => resposta_erro(&invalido("Pedido não é JSON.")),
        },
        _ => resposta_erro(&invalido("Pedido ausente ou grande demais.")),
    };
    linha.zeroize();
    let mut saida = resposta.to_string();
    saida.push('\n');
    let _ = escrita.write_all(saida.as_bytes()).await;
    let _ = escrita.shutdown().await;
}

/// Campos de segredo em `pedido["dados"]` que nunca podem permanecer em memória nem ir à auditoria.
const CAMPOS_SEGREDOS: &[&str] = &[
    "valor",
    "senha",
    "api_key",
    "chave_privada",
    "passphrase",
    "cf_access_client_secret",
    "cf_access_token",
];

/// Zera e troca por `<omitido>` os segredos do pedido depois da ação: nada adiante
/// (auditoria, resposta) os vê.
fn apagar_valor(pedido: &mut Value) {
    if let Some(obj) = pedido.get_mut("dados").and_then(Value::as_object_mut) {
        for campo in CAMPOS_SEGREDOS {
            if let Some(v) = obj.get_mut(*campo) {
                if let Value::String(s) = v {
                    s.zeroize();
                }
                *v = Value::String("<omitido>".to_owned());
            }
        }
    }
}

/// Só os nomes de `--env K=V,…` (a auditoria não guarda valor: o pedido recusado por parecer
/// segredo também passa por aqui).
fn nomes_do_env(bruto: &str) -> Vec<String> {
    bruto
        .split(',')
        .filter_map(|p| p.split_once('=').map(|(k, _)| k.trim()))
        .filter(|k| {
            !k.is_empty()
                && k.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        })
        .map(str::to_owned)
        .collect()
}

/// Uma linha em `registro` por pedido: quem, o quê, ensaio ou não, e como terminou. Os campos
/// do pedido vão inteiros, menos o `caminho` (fica só a existência: o servidor não grava
/// caminho de pasta de login, `C10-05`).
async fn auditar(srv: &Arc<Srv>, pedido: &Value, r: Result<&Value, &ErroApi>) {
    let mut dados = pedido["dados"].clone();
    if let Some(o) = dados.as_object_mut() {
        if o.contains_key("caminho") {
            o.insert("caminho".to_owned(), json!("<omitido>"));
        }
        for campo in CAMPOS_SEGREDOS {
            if o.contains_key(*campo) {
                o.insert((*campo).to_owned(), json!("<omitido>"));
            }
        }
        if let Some(e) = o.get("env").and_then(Value::as_str) {
            let nomes = nomes_do_env(e);
            o.insert("env".to_owned(), json!(nomes));
        }
        if let Some(m) = o.get("manifesto").and_then(Value::as_str) {
            let resumo = format!("sha256:{}", util::sha256_hex(m.as_bytes()));
            o.insert("manifesto".to_owned(), json!(resumo));
        }
        if let Some(p) = o.get("prompt").and_then(Value::as_str) {
            let resumo = format!("sha256:{}", util::sha256_hex(p.as_bytes()));
            o.insert("prompt".to_owned(), json!(resumo));
        }
    }
    let (resultado, codigo) = match r {
        Ok(_) => ("ok", String::new()),
        Err(e) => ("recusado", e.codigo.clone()),
    };
    let registro = json!({
        "tipo": "operador_local.acao",
        "origem": ORIGEM,
        "grupo": pedido["grupo"],
        "acao": pedido["acao"],
        "pessoa": pedido["pessoa"],
        "ensaio": pedido["ensaiar"].as_bool().unwrap_or(false),
        "dados": dados,
        "resultado": resultado,
        "codigo_erro": codigo,
        "uid": pedido["uid"],
    });
    let s2 = srv.clone();
    let _ = tokio::task::spawn_blocking(move || s2.banco.auditar(registro)).await;
}

/// Pessoa do operador já conferida: administradora ativa com acesso completo.
pub(crate) struct PessoaOperador {
    pub pessoa: String,
    pub nome: String,
}

pub(crate) async fn exigir_admin_local(srv: &Srv, pessoa: &str) -> Result<PessoaOperador, ErroApi> {
    let conta: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT papel, escopo_acesso, estado, nome FROM auth_contas WHERE pessoa = ?1 LIMIT 1",
    )
    .bind(pessoa)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("consultar auth_contas: {e}")))?;
    match conta {
        Some((papel, escopo, estado, nome))
            if papel == "administrador" && escopo == "completo" && estado == "ativa" =>
        {
            Ok(PessoaOperador {
                pessoa: pessoa.to_owned(),
                nome,
            })
        }
        _ => Err(ErroApi::novo(
            403,
            "operador.pessoa_nao_administradora",
            "A pessoa do operador local tem de ser administradora ativa com acesso completo.",
            false,
        )),
    }
}

/// O ator de administrador da pessoa do operador (o mesmo que as rotas montam do login).
fn ator_operador(p: &PessoaOperador) -> Ator {
    Ator {
        pessoa: p.pessoa.clone(),
        nome: p.nome.clone(),
        papel: Papel::Administrador,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    }
}

/// Estado e chamador das rotas `/api/orq/*` para a pessoa do operador: o mesmo
/// `chamador_do_ator` que as rotas usam (identidade do domínio resolvida), com login de tela.
pub(crate) fn chamador_operador(
    srv: &Arc<Srv>,
    p: &PessoaOperador,
) -> Result<(EstadoOrq, ChamadorOrq), ErroApi> {
    let nucleo = srv.nucleo().cloned().ok_or_else(|| {
        ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        )
    })?;
    let st = EstadoOrq {
        srv: srv.clone(),
        nucleo,
    };
    let ch = crate::nucleo::chamador_do_ator(&st, ator_operador(p))?;
    Ok((st, ch))
}

fn campo<'a>(dados: &'a Value, nome: &str) -> Result<&'a str, ErroApi> {
    dados[nome]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| crate::agentes_contas::erro_campo_invalido(&format!("/{nome}")))
}

async fn tratar(srv: &Arc<Srv>, pedido: &Value) -> Result<Value, ErroApi> {
    if pedido["v"] != 1 {
        return Err(invalido("Versão do pedido desconhecida."));
    }
    let grupo = pedido["grupo"].as_str().unwrap_or("");
    let acao = pedido["acao"].as_str().unwrap_or("");
    let ensaiar = pedido["ensaiar"].as_bool().unwrap_or(false);
    let dados = &pedido["dados"];
    if !dados.is_object() {
        return Err(invalido("Campo dados ausente."));
    }
    let pessoa = pedido["pessoa"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or_else(|| crate::agentes_contas::erro_campo_invalido("/pessoa"))?
        .to_ascii_lowercase();
    let conhecida = matches!(
        (grupo, acao),
        (
            "rotina",
            "pausar" | "ligar" | "webhook" | "rodar" | "editar"
        ) | ("app", "publicar" | "tarefas" | "parar" | "acessos")
            | ("hospedagem", "configurar")
            | ("publicado", "criar" | "ligar" | "desligar" | "republicar" | "remover")
            | (
                "conta",
                "importar" | "adotar" | "pausar" | "ligar" | "remover"
            )
            | ("scripts", "aprovar" | "chaves" | "env" | "rodar")
            | ("cofre", "gravar")
            | ("lote", "virar")
            | ("provedor", "provar")
            | ("perfil", "remover")
            | ("conversa", "arquivar")
            | ("fila", "soltar")
            | ("duvida", "descartar")
            | ("legado", "sincronizar")
            | ("consumo", "importar")
            | ("no", "renomear")
            | ("mcp-token", "criar" | "listar" | "revogar")
            | ("roteador-token", "criar" | "listar" | "revogar")
            | (
                "servidor",
                "listar"
                    | "criar"
                    | "atualizar"
                    | "remover"
                    | "sondar-host-key"
                    | "confirmar-chave"
                    | "sondar"
                    | "permissoes"
            )
            | (
                "proxy",
                "listar"
                    | "criar"
                    | "atualizar"
                    | "remover"
                    | "testar"
                    | "testar-todos"
                    | "listar-provedores"
                    | "provedores"
                    | "conectar-provedor"
                    | "sincronizar-provedor"
                    | "remover-provedor"
            )
    );
    if !conhecida {
        return Err(ErroApi::novo(
            400,
            "operador.acao_desconhecida",
            &format!("Ação desconhecida: {grupo} {acao}."),
            false,
        ));
    }
    let p = exigir_admin_local(srv, &pessoa).await?;
    match (grupo, acao) {
        ("rotina", "webhook") => {
            crate::operador_agenda::rotina_webhook(srv, &p.pessoa, dados, ensaiar).await
        }
        ("rotina", "editar") => {
            crate::operador_agenda::rotina_editar(srv, &p, dados, ensaiar).await
        }
        ("app", "tarefas") => app_tarefas(srv, &p, dados, ensaiar).await,
        ("app", "parar") => {
            let (st, _ch) = chamador_operador(srv, &p)?;
            crate::c4_apps::parar_pelo_operador(
                srv,
                &st.nucleo,
                &p.pessoa,
                campo(dados, "app")?,
                ensaiar,
            )
            .await
        }
        ("app", "acessos") => {
            let (st, _ch) = chamador_operador(srv, &p)?;
            crate::c4_apps::acessos_pelo_operador(
                srv,
                &st.nucleo,
                &p.pessoa,
                campo(dados, "app")?,
                dados,
                ensaiar,
            )
            .await
        }
        ("app", _) => app_publicar(srv, &p, dados, ensaiar).await,
        ("hospedagem", _) => {
            let (st, _ch) = chamador_operador(srv, &p)?;
            use crate::c4_apps::ModoHospedagemOperador;
            // : `--modo subdominio` (padrão) leva `--apps --publicados`; `--modo caminho`
            // leva só `--host`. Campo do outro modo recusa, para não gravar meia configuração.
            let presente = |n: &str| dados.get(n).is_some_and(|v| !v.is_null());
            let modo = match dados["modo"].as_str().map(str::trim) {
                None | Some("subdominio") => {
                    if presente("host") {
                        return Err(invalido("--host é do --modo caminho."));
                    }
                    ModoHospedagemOperador::Subdominio {
                        apps: campo(dados, "apps")?,
                        publicados: campo(dados, "publicados")?,
                    }
                }
                Some("caminho") => {
                    if presente("apps") || presente("publicados") {
                        return Err(invalido(
                            "--modo caminho não leva --apps nem --publicados (o --host serve os dois).",
                        ));
                    }
                    ModoHospedagemOperador::Caminho {
                        host: campo(dados, "host")?,
                    }
                }
                Some(_) => return Err(invalido("--modo é subdominio ou caminho.")),
            };
            crate::c4_apps::configurar_hospedagem_pelo_operador(
                &st.nucleo,
                &p.pessoa,
                campo(dados, "portal")?,
                modo,
                dados["mesmo_site_aceito"].as_bool().unwrap_or(false),
                &srv.cfg.cadernos.borda.hosts_webhook_normalizados(),
                ensaiar,
            )
            .await
        }
        ("publicado", a @ ("ligar" | "desligar")) => {
            let (st, _ch) = chamador_operador(srv, &p)?;
            crate::c4_apps::ligar_publicado_pelo_operador(
                srv,
                &st.nucleo,
                &ator_operador(&p),
                campo(dados, "slug")?,
                a == "ligar",
                ensaiar,
            )
            .await
        }
        ("publicado", "republicar") => {
            let (st, _ch) = chamador_operador(srv, &p)?;
            crate::c4_apps::republicar_pelo_operador(
                srv,
                &st.nucleo,
                &ator_operador(&p),
                campo(dados, "slug")?,
                ensaiar,
            )
            .await
        }
        ("publicado", "remover") => {
            let (st, _ch) = chamador_operador(srv, &p)?;
            crate::c4_apps::remover_publicado_pelo_operador(
                srv,
                &st.nucleo,
                &ator_operador(&p),
                campo(dados, "slug")?,
                ensaiar,
            )
            .await
        }
        ("rotina" | "scripts", "rodar") => rodar_item(srv, &p, grupo, dados, ensaiar).await,
        ("publicado", _) => {
            let (st, _ch) = chamador_operador(srv, &p)?;
            crate::c4_apps::criar_publicado_pelo_operador(
                srv,
                &st.nucleo,
                &ator_operador(&p),
                dados,
                ensaiar,
            )
            .await
        }
        ("rotina", a) => {
            rotina_alternar(srv, &p, campo(dados, "slug")?, a == "ligar", ensaiar).await
        }
        ("conta", "importar") => {
            crate::agentes_importar_cli::conta_importar(srv, &p.pessoa, dados, ensaiar).await
        }
        ("conta", "adotar") => {
            crate::agentes_importar_cli::conta_adotar(srv, &p.pessoa, dados, ensaiar).await
        }
        ("conta", "remover") => {
            crate::agentes_importar_cli::conta_remover(srv, &p.pessoa, dados, ensaiar).await
        }
        ("conta", a) => {
            let pausar = a == "pausar";
            crate::agentes_importar_cli::conta_pausar(srv, &p.pessoa, dados, pausar, ensaiar).await
        }
        ("provedor", _) => {
            crate::agentes_importar_cli::provedor_provar(srv, &p.pessoa, dados, ensaiar).await
        }
        ("perfil", _) => {
            crate::agentes_importar_cli::perfil_remover(srv, &p.pessoa, dados, ensaiar).await
        }
        ("conversa", _) => conversa_arquivar(srv, &p, dados, ensaiar).await,
        ("fila", "soltar") => fila_soltar(srv, &p, dados, ensaiar).await,
        ("duvida", "descartar") => duvida_descartar(srv, &p, dados, ensaiar).await,
        ("no", _) => no_renomear(srv, &p, dados, ensaiar),
        ("scripts", "chaves") => {
            crate::operador_agenda::scripts_chaves(srv, &p.pessoa, dados, ensaiar).await
        }
        ("scripts", "env") => {
            crate::operador_agenda::scripts_env(srv, &p.pessoa, dados, ensaiar).await
        }
        ("cofre", _) => {
            let (st, _ch) = chamador_operador(srv, &p)?;
            let valor = Zeroizing::new(dados["valor"].as_str().unwrap_or("").to_owned());
            crate::c5_cofres::gravar_pelo_operador(
                srv, &st.nucleo, &p.pessoa, dados, valor, ensaiar,
            )
            .await
        }
        ("scripts", _) => {
            crate::operador_agenda::scripts_aprovar(srv, &p.pessoa, dados, ensaiar).await
        }
        ("legado", _) => legado_sincronizar(srv, &p, dados, ensaiar).await,
        ("consumo", _) => consumo_importar(srv, &p, dados, ensaiar).await,
        ("mcp-token", "criar") => {
            let (st, _ch) = chamador_operador(srv, &p)?;
            crate::mcp_externo::criar_token_pelo_operador(
                srv, &st.nucleo, &p.pessoa, dados, ensaiar,
            )
            .await
        }
        ("mcp-token", "listar") => {
            let (st, _ch) = chamador_operador(srv, &p)?;
            crate::mcp_externo::listar_tokens_pelo_operador(&st.nucleo, &p.pessoa).await
        }
        ("mcp-token", "revogar") => {
            let (st, _ch) = chamador_operador(srv, &p)?;
            crate::mcp_externo::revogar_token_pelo_operador(
                srv, &st.nucleo, &p.pessoa, dados, ensaiar,
            )
            .await
        }
        ("roteador-token", "criar") => {
            let (st, _ch) = chamador_operador(srv, &p)?;
            crate::roteador_externo::criar_token_pelo_operador(
                srv, &st.nucleo, &p.pessoa, dados, ensaiar,
            )
            .await
        }
        ("roteador-token", "listar") => {
            let (st, _ch) = chamador_operador(srv, &p)?;
            crate::roteador_externo::listar_tokens_pelo_operador(&st.nucleo, &p.pessoa).await
        }
        ("roteador-token", "revogar") => {
            let (st, _ch) = chamador_operador(srv, &p)?;
            crate::roteador_externo::revogar_token_pelo_operador(
                srv, &st.nucleo, &p.pessoa, dados, ensaiar,
            )
            .await
        }
        ("servidor", a) => {
            crate::servidores_rotas::operar_servidor(srv, &p.pessoa, a, dados, ensaiar).await
        }
        ("proxy", a) => {
            let email = sqlx::query_scalar::<_, String>(
                "SELECT email FROM auth_contas WHERE pessoa = ?1 LIMIT 1",
            )
            .bind(&p.pessoa)
            .fetch_optional(srv.banco.pool_nucleo())
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| p.pessoa.clone());
            crate::proxies_rotas::operar_proxy(srv, &p.pessoa, &email, a, dados, ensaiar).await
        }
        _ => crate::operador_agenda::lote_virar(srv, &p.pessoa, dados, ensaiar).await,
    }
}

/// `app publicar --app <slug> --manifesto <arquivo>`: o cliente lê o arquivo e manda o
/// conteúdo; o servidor publica pelo mesmo miolo da rota (`c4_apps::publicar_pelo_operador`).
async fn app_publicar(
    srv: &Arc<Srv>,
    p: &PessoaOperador,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let app = campo(dados, "app")?;
    let manifesto = dados["manifesto"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| crate::agentes_contas::erro_campo_invalido("/manifesto"))?;
    // : `--tarefas desligadas` publica os `app_timer` desligados (fase dupla).
    let tarefas_ligadas = match dados["tarefas"].as_str().map(str::trim) {
        None | Some("ligadas") => true,
        Some("desligadas") => false,
        Some(_) => return Err(invalido("--tarefas é ligadas ou desligadas.")),
    };
    let (st, _ch) = chamador_operador(srv, p)?;
    crate::c4_apps::publicar_pelo_operador(
        srv,
        &st.nucleo,
        &p.pessoa,
        crate::c4_apps::PedidoPublicarOperador {
            app,
            manifesto: manifesto.as_bytes(),
            area: dados["area"].as_str(),
            pasta: dados["pasta"].as_str(),
            tarefas_ligadas,
        },
        ensaiar,
    )
    .await
}

/// `app tarefas ligar|desligar --app <slug> [--tarefa <id>]`: os `app_timer` do app
/// pelo pausar/ligar da tela (`c4_apps::tarefas_pelo_operador`).
pub(crate) async fn app_tarefas(
    srv: &Arc<Srv>,
    p: &PessoaOperador,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let ligar = match dados["operacao"].as_str() {
        Some("ligar") => true,
        Some("desligar") => false,
        _ => return Err(invalido("app tarefas: ligar ou desligar.")),
    };
    let app = campo(dados, "app")?;
    let (st, _ch) = chamador_operador(srv, p)?;
    crate::c4_apps::tarefas_pelo_operador(
        &st.nucleo,
        &p.pessoa,
        app,
        dados["tarefa"].as_str(),
        ligar,
        ensaiar,
    )
    .await
}

/// `no renomear --no <no_id> (--nome <nome> | --limpar)` (Leo): o nome de
/// exibição do nó pelo mesmo miolo do `PATCH /api/v1/nos/{no}`. A pessoa do operador já é
/// administradora, que a rota também aceita sem ser dona; o nome passa pela mesma conferência.
fn no_renomear(
    srv: &Arc<Srv>,
    p: &PessoaOperador,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let no = campo(dados, "no")?;
    let limpar = dados["limpar"].as_bool().unwrap_or(false);
    let nome = match (dados.get("nome"), limpar) {
        (Some(_), true) => return Err(invalido("Use --nome ou --limpar, não os dois.")),
        (None, false) => return Err(invalido("Falta --nome <nome> (ou --limpar).")),
        (None, true) => None,
        (Some(v), false) => {
            if v.as_str().is_some_and(|s| s.trim().is_empty()) {
                return Err(invalido(
                    "--nome vazio: para voltar ao hostname, use --limpar.",
                ));
            }
            crate::api::nome_no_do_corpo(&json!({ "nome": v }))?
        }
    };
    crate::api::efetivar_renomear_no(srv, no, nome, &p.pessoa, Some(ORIGEM), ensaiar)
}

/// `conversa arquivar --conversa <id>`: limpa conversa que não nasceu. Só conversa da
/// pessoa em `nascendo`, sem sessão e com todo item em `erro` (ou já `cancelado`); arquiva como a
/// tela (`estado='arquivada', aberta=0, escopo=''`), cancela os itens em `erro` (o mesmo estado do
/// "parar" da tela, que o "Rotear de novo" não aceita) e para a retomada deles. Anota em
/// `registro` com `via = operador_local`.
async fn conversa_arquivar(
    srv: &Arc<Srv>,
    p: &PessoaOperador,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    use nucleo_regras::regras::RecusaArquivarNascendo as R;
    let id: i64 = campo(dados, "conversa")?
        .parse()
        .ok()
        .filter(|n: &i64| *n > 0)
        .ok_or_else(|| crate::agentes_contas::erro_campo_invalido("/conversa"))?;
    let (st, ch) = chamador_operador(srv, p)?;
    let regras = st.nucleo.regras_vivas().await.map_err(recusa_para_erro)?;
    let r = regras
        .arquivar_conversa_nascendo(&ch.email, ORIGEM, id, !ensaiar, crate::nucleo::agora_ms())
        .await
        .map_err(|e| match e {
            R::NaoEncontrada => ErroApi::novo(
                404,
                "conversa.nao_encontrada",
                "Conversa não encontrada para esta pessoa.",
                false,
            ),
            R::NaoNascendo(estado) => ErroApi::novo(
                409,
                "conversa.nao_nascendo",
                &format!("A conversa está em '{estado}'; só se arquiva aqui conversa em 'nascendo'."),
                false,
            )
            .com_detalhes(json!({ "estado": estado })),
            R::TemSessao => ErroApi::novo(
                409,
                "conversa.com_sessao",
                "A conversa já tem sessão; arquive pela tela.",
                false,
            ),
            R::ItemVivo { item_id, estado } => ErroApi::novo(
                409,
                "conversa.item_vivo",
                &format!("O item {item_id} está em '{estado}'; só se arquiva com todo item em erro ou cancelado."),
                false,
            )
            .com_detalhes(json!({ "item_id": item_id, "estado": estado })),
            R::Corrida => ErroApi::novo(
                409,
                "conversa.mudou",
                "A conversa mudou enquanto arquivava; confira de novo.",
                true,
            ),
            R::Interno(m) => ErroApi::novo(500, "servidor.erro_interno", &m, true),
        })?;
    let mut v = json!({
        "ok": true,
        "conversa_id": r.conversa_id,
        "itens_cancelados": r.itens_cancelados,
        "itens_ja_cancelados": r.itens_ja_cancelados,
    });
    if let Some(m) = r.registro_falhou {
        v["registro_falhou"] = json!(m);
    }
    if ensaiar {
        v["ensaio"] = json!(true);
    }
    Ok(v)
}

/// `fila soltar (--sessao <id> | --conversa <id>)`: solta a fila parada de uma sessão pelo mesmo
/// miolo da rota `POST /api/v1/sessoes/{id}/fila/soltar`, com auditoria `operador_local`.
async fn fila_soltar(
    srv: &Arc<Srv>,
    p: &PessoaOperador,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let sess_arg = dados["sessao"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let conv_arg = dados["conversa"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let sessao_id = match (sess_arg, conv_arg) {
        (Some(sid), None) => sid.to_owned(),
        (None, Some(cid_str)) => {
            let cid: i64 = cid_str
                .parse()
                .ok()
                .filter(|n: &i64| *n > 0)
                .ok_or_else(|| crate::agentes_contas::erro_campo_invalido("/conversa"))?;
            let (_st, ch) = chamador_operador(srv, p)?;
            let sid: Option<String> = sqlx::query_scalar(
                "SELECT sessao FROM conversas WHERE id = ?1 AND lower(email) = lower(?2) LIMIT 1",
            )
            .bind(cid)
            .bind(&ch.email)
            .fetch_optional(srv.banco.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("consultar conversa #{cid}: {e}")))?
            .flatten();
            sid.map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ErroApi::novo(
                        404,
                        "conversa.sem_sessao",
                        "Conversa não encontrada ou sem sessão vinculada para esta pessoa.",
                        false,
                    )
                })?
        }
        (Some(_), Some(_)) => {
            return Err(invalido("fila soltar: informe --sessao OU --conversa, não ambos."));
        }
        (None, None) => {
            return Err(invalido("fila soltar: informe --sessao <id> ou --conversa <id>."));
        }
    };
    let ator = ator_operador(p);
    crate::api::soltar_fila_pelo_operador(srv, &ator, &sessao_id, ensaiar).await
}

/// `duvida descartar --id <id>`: descarta uma dúvida aberta ou respondida antiga pelo mesmo miolo
/// da tela (`regras.descartar_duvida`), marca `duvida-<id>` e `fiscal-acao-<id>` como lidos no sino
/// e avisa os clientes conectados via SSE `por_ti.duvida`.
async fn duvida_descartar(
    srv: &Arc<Srv>,
    p: &PessoaOperador,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let id: i64 = campo(dados, "id")?
        .parse()
        .ok()
        .filter(|n: &i64| *n > 0)
        .ok_or_else(|| crate::agentes_contas::erro_campo_invalido("/id"))?;
    let (st, ch) = chamador_operador(srv, p)?;
    crate::nucleo::rotas_api::autorizar_objeto(
        &st,
        &ch,
        crate::nucleo::rotas_api::ObjetoOrq::Duvida,
        id,
        true,
    )
    .await?;
    if ensaiar {
        let row: Option<(String, i64, String, String)> = sqlx::query_as(
            "SELECT estado, conversa_id, modo, origem FROM duvidas WHERE id = ?1 AND lower(email) = lower(?2) LIMIT 1",
        )
        .bind(id)
        .bind(&ch.email)
        .fetch_optional(srv.banco.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("consultar dúvida #{id}: {e}")))?;
        let Some((estado, conversa_id, modo, origem)) = row else {
            return Err(ErroApi::nao_encontrado("Dúvida não encontrada."));
        };
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "duvida": {
                "id": id,
                "estado": estado,
                "conversa_id": conversa_id,
                "modo": modo,
                "origem": origem,
            },
        }));
    }
    st.nucleo
        .regras_vivas()
        .await
        .map_err(recusa_para_erro)?
        .descartar_duvida(&ch.como_pessoa_agenda(), id, crate::nucleo::agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    let orig = vec![format!("duvida-{id}"), format!("fiscal-acao-{id}")];
    if let Ok(r) = st
        .nucleo
        .c6
        .marcar_avisos_lidos_por_origem(&ch.pessoa_casca, &orig, &[], crate::util::agora_unix())
        .await
        && r.marcados_qtd > 0
    {
        crate::i2_manutencao::cutucar_dreno(srv);
        srv.avisar(
            "por_ti.aviso",
            json!({
                "tipo": "lidos",
                "marcados": r.marcados_qtd,
                "nao_lidos_total": r.contadores.nao_lidos_total,
            }),
            crate::Publico::Pessoa(ch.pessoa_casca.clone()),
        );
    }
    srv.avisar(
        "por_ti.duvida",
        json!({ "tipo": "descartada", "id": id.to_string() }),
        crate::Publico::Pessoa(ch.pessoa_casca.clone()),
    );
    Ok(json!({
        "ok": true,
        "duvida": {
            "id": id,
            "descartada": true,
        },
    }))
}

/// `rotina rodar (--slug | --item)` e `scripts rodar --item`: o disparo manual de
/// `POST /api/v1/agenda/{rotinas,scripts}/{id}/rodar` pelo mesmo miolo
/// (`c6_agenda::rodar_pelo_operador`). A rotina se acha pelo slug da pessoa do operador ou pelo
/// id do item (que a rota aceita de qualquer pessoa quando quem pede administra).
pub(crate) async fn rodar_item(
    srv: &Arc<Srv>,
    p: &PessoaOperador,
    grupo: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    use crate::c6_agenda::AlvoRodarOperador as A;
    let presente = |n: &str| dados.get(n).is_some_and(|v| !v.is_null());
    let (tipo, alvo) = if grupo == "rotina" {
        match (presente("slug"), presente("item")) {
            (true, false) => (
                FonteAgenda::RotinaAgente,
                A::SlugDaPessoa(campo(dados, "slug")?),
            ),
            (false, true) => (FonteAgenda::RotinaAgente, A::Id(campo(dados, "item")?)),
            _ => {
                return Err(invalido(
                    "rotina rodar: --slug <slug> ou --item <id> (um dos dois).",
                ));
            }
        }
    } else {
        (FonteAgenda::Script, A::Id(campo(dados, "item")?))
    };
    let (st, _ch) = chamador_operador(srv, p)?;
    crate::c6_agenda::rodar_pelo_operador(
        srv,
        st.nucleo.clone(),
        &ator_operador(p),
        tipo,
        alvo,
        ensaiar,
    )
    .await
}

/// `rotina pausar|ligar`. Item do motor novo (`agenda_itens.dono_motor = 'novo'`): o mesmo miolo
/// de `POST /api/v1/agenda/rotinas/{id}/pausar|ligar` (`c6_agenda::pausar_ou_ligar_item_c6`), que
/// muda o item do C6 e o espelho `rotinas_so` juntos. Rotina ainda do motor antigo: o mesmo
/// caminho de `POST /api/orq/rotinas-so/{id}/alternar` (`rotinas_so.alternar`, que espelha no A6).
pub(crate) async fn rotina_alternar(
    srv: &Arc<Srv>,
    p: &PessoaOperador,
    slug: &str,
    ligar: bool,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let (st, ch) = chamador_operador(srv, p)?;
    ch.exigir_tela_com_login("Ligar ou pausar rotina")?;
    let mut item_novo = st
        .nucleo
        .c6
        .obter_item_por_slug(&p.pessoa, FonteAgenda::RotinaAgente, slug)
        .await
        .map_err(crate::i2_comum::erro_c6)?
        .filter(|i| i.dono_motor == DonoMotor::Novo);
    if item_novo.is_none() {
        item_novo = st
            .nucleo
            .c6
            .obter_item_por_slug(&p.pessoa, FonteAgenda::Script, slug)
            .await
            .map_err(crate::i2_comum::erro_c6)?
            .filter(|i| i.dono_motor == DonoMotor::Novo);
    }
    if let Some(item) = item_novo {
        let ativo = item.ligada && item.suspensa_por == MotivoSuspensaoItem::Nenhum;
        if ensaiar {
            return Ok(json!({
                "ok": true,
                "ensaio": true,
                "motor": "novo",
                "rotina": {
                    "id": item.id,
                    "slug": item.slug,
                    "ligada": item.ligada,
                    "suspensa_por": item.suspensa_por.as_str_sql(),
                    "falhas_seguidas": item.falhas_seguidas,
                },
                "ficaria_ligada": ligar,
                "muda": if ligar { !ativo } else { item.ligada },
            }));
        }
        let mut r = crate::c6_agenda::pausar_ou_ligar_item_c6(
            &st.nucleo, &item, &item.etag, ligar, &p.pessoa, ORIGEM,
        )
        .await?;
        r["motor"] = json!("novo");
        return Ok(r);
    }
    let rotina = st
        .nucleo
        .rotinas_so
        .buscar_rotina_por_slug(&ch.email, slug)
        .await
        .map_err(recusa_para_erro)?
        .ok_or_else(|| {
            ErroApi::novo(
                404,
                "rotina.nao_encontrada",
                "Rotina não encontrada para esta pessoa.",
                false,
            )
        })?;
    crate::nucleo::rotas_api::autorizar_objeto(
        &st,
        &ch,
        crate::nucleo::rotas_api::ObjetoOrq::Rotina,
        rotina.id,
        true,
    )
    .await?;
    if ensaiar {
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "motor": "antigo",
            "rotina": { "id": rotina.id, "slug": rotina.slug, "ligada": rotina.ligada },
            "ficaria_ligada": ligar,
            "muda": rotina.ligada != ligar,
        }));
    }
    let (ligada, proxima_em) = st
        .nucleo
        .rotinas_so
        .alternar_com_origem(
            &ch.como_pessoa_agenda(),
            rotina.id,
            Some(ligar),
            crate::nucleo::agora_ms(),
            Some(ORIGEM),
        )
        .await
        .map_err(recusa_para_erro)?;
    Ok(json!({
        "ok": true,
        "motor": "antigo",
        "rotina": { "id": rotina.id, "slug": rotina.slug },
        "ligada": ligada,
        "proxima_em": proxima_em,
    }))
}

/// `legado sincronizar`: uma rodada da sincronização do Orquestrador antigo para este núcleo.
/// O snapshot tem de ser legível pelo usuário do serviço; `--ensaiar` desfaz no fim.
async fn legado_sincronizar(
    srv: &Arc<Srv>,
    p: &PessoaOperador,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let origem = campo(dados, "origem")?;
    let mut op =
        crate::legado_sincronizar::OpcoesSincronizar::nova(PathBuf::from(origem), &p.pessoa);
    op.ensaiar = ensaiar;
    op.incluir_vivos = dados["incluir_vivos"].as_bool().unwrap_or(false);
    op.eventos = Some(srv.banco.pool_eventos().clone());
    if let Some(n) = srv.nucleo() {
        op.busca = Some(n.bancos.busca.pool.clone());
        op.pasta_dados = Some(n.pasta_dados.clone());
    }
    op.midia = dados["midia"].as_str().map(PathBuf::from);
    op.transcricoes = dados["transcricoes"].as_str().map(PathBuf::from);
    op.dados_antigo = dados["dados_antigo"].as_str().map(str::to_owned);
    if (op.midia.is_some() || op.transcricoes.is_some()) && op.pasta_dados.is_none() {
        return Err(ErroApi::novo(
            422,
            "legado.sem_pasta_de_dados",
            "--midia e --transcricoes precisam do núcleo ligado (pasta de dados do núcleo)",
            false,
        ));
    }
    crate::legado_sincronizar::sincronizar(srv.banco.pool_nucleo(), &op, crate::nucleo::agora_ms())
        .await
        .map_err(|e| ErroApi::novo(422, "legado.sincronizar_falhou", &e, false))
}

/// `consumo importar --de <consumo.db> [--ensaiar]` (Fatia 4): importa semanas anteriores
/// das contas e tokens por dia, modelo e conversa do app Consumo aposentado (só números, nunca
/// texto; idempotente).
async fn consumo_importar(
    srv: &Arc<Srv>,
    p: &PessoaOperador,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let de = campo(dados, "de")?;
    let op = crate::consumo_importar::OpcoesImportarConsumo {
        origem: PathBuf::from(de),
        pessoa_padrao: p.pessoa.clone(),
        ensaiar,
    };
    let res = crate::consumo_importar::importar(srv.banco.pool_nucleo(), &op)
        .await
        .map_err(|e| ErroApi::novo(422, "consumo.importar_falhou", &e, false))?;
    if !ensaiar {
        srv.agentes.invalidar_cache_consumo();
    }
    Ok(res)
}

// =========================================================================
// Lado do cliente (o subcomando)
// =========================================================================

/// Opções do subcomando.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OpcoesOperar {
    pub config: Option<PathBuf>,
    pub soquete: Option<PathBuf>,
    pub grupo: String,
    pub acao: String,
    pub pessoa: String,
    pub ensaiar: bool,
    pub json: bool,
    /// Os demais `--campo valor` (e as chaves booleanas, como `risco_aceito`), com `-` → `_`.
    pub dados: BTreeMap<String, Value>,
}

/// Chaves booleanas aceitas como campo (sem valor).
const CAMPOS_BOOLEANOS: &[&str] = &[
    "risco-aceito",
    "incluir-vivos",
    "mesmo-site-aceito",
    "substituir",
    "limpar",
    "palco-liberado",
    "prompt-stdin",
    "forcar",
    "padrao",
    "testar-apos",
    "limpar-senha",
    "revogar-chave-cofre",
    "permitir-destino-privado",
    "permitir-loopback",
    "usuario-restrito-ro",
    "senha-stdin",
    "api-key-stdin",
    "chave-privada-stdin",
    "desabilitar",
    "bloquear-agentes",
    "remover-proxies",
    "permitir-agentes-padrao",
    "desligar-ausentes",
    "sincronizar-agora",
    "imagens",
];

/// Teto do valor lido da entrada padrão em `cofre gravar` (o C5 aceita até 8 KiB numa linha).
const VALOR_COFRE_MAX: u64 = 8 * 1024;

/// O valor de `cofre gravar`, da entrada padrão: até 8 KiB, UTF-8, sem a quebra de linha final.
/// Num terminal, o eco fica desligado durante a leitura. Nunca entra em mensagem de erro.
pub fn ler_valor_da_entrada(entrada: &mut dyn std::io::Read) -> Result<Zeroizing<String>, String> {
    use std::io::Read as _;
    let mut bytes = Zeroizing::new(Vec::new());
    entrada
        .take(VALOR_COFRE_MAX + 3)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("ler o valor da entrada padrão: {}", e.kind()))?;
    while bytes.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        if let Some(b) = bytes.last_mut() {
            *b = 0;
        }
        bytes.pop();
    }
    if bytes.is_empty() {
        return Err(
            "cofre gravar: o valor vem pela entrada padrão (ex.: < arquivo) e veio vazio."
                .to_owned(),
        );
    }
    if bytes.len() as u64 > VALOR_COFRE_MAX {
        return Err("cofre gravar: valor maior que 8 KiB.".to_owned());
    }
    let texto =
        std::str::from_utf8(&bytes).map_err(|_| "cofre gravar: o valor não é UTF-8.".to_owned())?;
    Ok(Zeroizing::new(texto.to_owned()))
}

/// Lê o valor do terminal sem eco (a pessoa digita e dá Enter).
fn ler_valor_do_terminal() -> Result<Zeroizing<String>, String> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    let fd = std::io::stdin();
    let antes = tcgetattr(&fd).map_err(|e| format!("terminal: {e}"))?;
    let mut sem_eco = antes.clone();
    sem_eco.local_modes.remove(LocalModes::ECHO);
    tcsetattr(&fd, OptionalActions::Now, &sem_eco).map_err(|e| format!("terminal: {e}"))?;
    eprint!("valor (não aparece na tela): ");
    let mut linha = Zeroizing::new(String::new());
    let r = std::io::stdin().read_line(&mut linha);
    let _ = tcsetattr(&fd, OptionalActions::Now, &antes);
    eprintln!();
    r.map_err(|e| format!("ler o valor do terminal: {}", e.kind()))?;
    ler_valor_da_entrada(&mut linha.as_bytes())
}

/// Lê o arquivo de `--manifesto` (até 64 KiB, UTF-8) para ir no pedido.
fn ler_manifesto(caminho: &str) -> Result<String, String> {
    use std::io::Read as _;
    let f = std::fs::File::open(caminho).map_err(|e| format!("--manifesto {caminho}: {e}"))?;
    let mut bytes = Vec::new();
    f.take(MANIFESTO_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("--manifesto {caminho}: {e}"))?;
    if bytes.len() as u64 > MANIFESTO_MAX {
        return Err(format!("--manifesto {caminho}: maior que 64 KiB"));
    }
    String::from_utf8(bytes).map_err(|_| format!("--manifesto {caminho}: não é UTF-8"))
}

/// Lê o prompt de `--prompt-arquivo` (até 64 KiB, UTF-8, não vazio).
fn ler_prompt_arquivo(caminho: &str) -> Result<String, String> {
    use std::io::Read as _;
    let f = std::fs::File::open(caminho).map_err(|e| format!("--prompt-arquivo {caminho}: {e}"))?;
    let mut bytes = Vec::new();
    f.take(PROMPT_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("--prompt-arquivo {caminho}: {e}"))?;
    if bytes.len() as u64 > PROMPT_MAX {
        return Err(format!("--prompt-arquivo {caminho}: maior que 64 KiB"));
    }
    let texto =
        String::from_utf8(bytes).map_err(|_| format!("--prompt-arquivo {caminho}: não é UTF-8"))?;
    if texto.trim().is_empty() {
        return Err(format!("--prompt-arquivo {caminho}: arquivo vazio"));
    }
    Ok(texto)
}

/// Lê o prompt de `--prompt-stdin` (até 64 KiB, UTF-8, não vazio).
pub fn ler_prompt_da_entrada(entrada: &mut dyn std::io::Read) -> Result<String, String> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    entrada
        .take(PROMPT_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("ler o prompt da entrada padrão: {}", e.kind()))?;
    if bytes.len() as u64 > PROMPT_MAX {
        return Err("rotina editar: prompt maior que 64 KiB.".to_owned());
    }
    let texto = String::from_utf8(bytes)
        .map_err(|_| "rotina editar: o prompt na entrada padrão não é UTF-8.".to_owned())?;
    if texto.trim().is_empty() {
        return Err("rotina editar: --prompt-stdin recebeu entrada vazia.".to_owned());
    }
    Ok(texto)
}

/// Lê os argumentos (depois de `operar`): `<grupo> <ação> --flags…`.
pub fn parsear_args(args: &[String]) -> Result<OpcoesOperar, String> {
    let mut op = OpcoesOperar::default();
    let (Some(grupo), Some(acao)) = (args.first(), args.get(1)) else {
        return Err(USO_OPERAR.to_owned());
    };
    if grupo.starts_with("--") || acao.starts_with("--") {
        return Err(USO_OPERAR.to_owned());
    }
    op.grupo = grupo.clone();
    op.acao = acao.clone();
    let mut i = 2usize;
    // : `app tarefas ligar|desligar` tem uma terceira palavra.
    if grupo == "app" && acao == "tarefas" {
        match args.get(2).map(String::as_str) {
            Some(o @ ("ligar" | "desligar")) => {
                op.dados
                    .insert("operacao".to_owned(), Value::String(o.to_owned()));
                i = 3;
            }
            _ => return Err(format!("app tarefas: ligar ou desligar.\n{USO_OPERAR}")),
        }
    }
    let mut teve_prompt_arquivo = false;
    while i < args.len() {
        let flag = args[i].as_str();
        let Some(nome) = flag.strip_prefix("--") else {
            return Err(format!("argumento solto: {flag}\n{USO_OPERAR}"));
        };
        match nome {
            "ensaiar" => op.ensaiar = true,
            "json" => op.json = true,
            n if CAMPOS_BOOLEANOS.contains(&n) => {
                let val = match args.get(i + 1).map(String::as_str) {
                    Some("true" | "1") => {
                        i += 1;
                        true
                    }
                    Some("false" | "0") => {
                        i += 1;
                        false
                    }
                    _ => true,
                };
                op.dados.insert(n.replace('-', "_"), Value::Bool(val));
            }
            n => {
                if n.is_empty()
                    || !n
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                {
                    return Err(format!("opção inválida: {flag}\n{USO_OPERAR}"));
                }
                if matches!(
                    n,
                    "valor"
                        | "senha"
                        | "api-key"
                        | "chave-privada"
                        | "passphrase"
                        | "cf-access-client-secret"
                        | "cf-access-token"
                ) {
                    return Err(format!(
                        "--{n} não existe: segredo vem só pela entrada padrão (--senha-stdin / --api-key-stdin / --chave-privada-stdin / cofre gravar), --senha-cofre, --chave-cofre-id, --chave-cofre-nome, --api-key-env-arquivo ou --cf-access-token-cofre-id.\n{USO_OPERAR}"
                    ));
                }
                i += 1;
                let Some(valor) = args.get(i) else {
                    return Err(format!("{flag} exige um valor.\n{USO_OPERAR}"));
                };
                match n {
                    "config" => op.config = Some(PathBuf::from(valor)),
                    "soquete" => op.soquete = Some(PathBuf::from(valor)),
                    "pessoa" => op.pessoa = valor.clone(),
                    "manifesto" => {
                        if op.dados.contains_key("manifesto") {
                            return Err(format!("{flag} repetido.\n{USO_OPERAR}"));
                        }
                        op.dados
                            .insert("manifesto".to_owned(), Value::String(ler_manifesto(valor)?));
                    }
                    "prompt-arquivo" => {
                        if teve_prompt_arquivo || op.dados.contains_key("prompt") {
                            return Err(format!("{flag} repetido.\n{USO_OPERAR}"));
                        }
                        teve_prompt_arquivo = true;
                        op.dados.insert(
                            "prompt".to_owned(),
                            Value::String(ler_prompt_arquivo(valor)?),
                        );
                    }
                    "prompt" if op.grupo == "rotina" && op.acao == "editar" => {
                        return Err(format!(
                            "rotina editar: use --prompt-arquivo <caminho> ou --prompt-stdin (não --prompt).\n{USO_OPERAR}"
                        ));
                    }
                    _ => {
                        let chave = n.replace('-', "_");
                        if op.dados.contains_key(&chave) {
                            return Err(format!("{flag} repetido.\n{USO_OPERAR}"));
                        }
                        op.dados.insert(chave, Value::String(valor.clone()));
                    }
                }
            }
        }
        i += 1;
    }
    if op.grupo == "proxy"
        && op.dados.get("senha_stdin") == Some(&Value::Bool(true))
        && op.dados.get("api_key_stdin") == Some(&Value::Bool(true))
    {
        return Err(format!(
            "proxy: use --senha-stdin ou --api-key-stdin, não os dois.\n{USO_OPERAR}"
        ));
    }
    if op.grupo == "rotina" && op.acao == "editar" {
        let prompt_stdin = op.dados.get("prompt_stdin") == Some(&Value::Bool(true));
        if teve_prompt_arquivo && prompt_stdin {
            return Err(format!(
                "rotina editar: use --prompt-arquivo ou --prompt-stdin, não os dois.\n{USO_OPERAR}"
            ));
        }
        for chave in op.dados.keys() {
            if !matches!(
                chave.as_str(),
                "slug" | "modelo" | "prompt" | "prompt_stdin"
            ) {
                return Err(format!(
                    "rotina editar não aceita --{}: use apenas --slug, --modelo e --prompt-arquivo|--prompt-stdin.\n{USO_OPERAR}",
                    chave.replace('_', "-")
                ));
            }
        }
        if !op.dados.contains_key("modelo") && !teve_prompt_arquivo && !prompt_stdin {
            return Err(format!(
                "rotina editar: informe --modelo e/ou --prompt-arquivo|--prompt-stdin.\n{USO_OPERAR}"
            ));
        }
    }
    if op.config.is_some() == op.soquete.is_some() {
        return Err(format!(
            "use --config ou --soquete (um dos dois).\n{USO_OPERAR}"
        ));
    }
    if op.pessoa.trim().is_empty() {
        return Err(format!("--pessoa é obrigatório.\n{USO_OPERAR}"));
    }
    Ok(op)
}

/// O pedido que vai pelo soquete.
pub fn montar_pedido(op: &OpcoesOperar) -> Value {
    let dados: Map<String, Value> = op.dados.clone().into_iter().collect();
    json!({
        "v": 1,
        "grupo": op.grupo,
        "acao": op.acao,
        "pessoa": op.pessoa.trim(),
        "ensaiar": op.ensaiar,
        "dados": dados,
    })
}

/// Manda um pedido ao soquete e devolve a resposta. Confere que do outro lado está o mesmo uid.
pub async fn pedir(soquete: &Path, pedido: &Value) -> Result<Value, String> {
    let s = UnixStream::connect(soquete).await.map_err(|e| {
        format!(
            "não alcancei o servidor em {} ({e}); ele precisa estar rodando, e este comando roda como o usuário do serviço",
            soquete.display()
        )
    })?;
    let cred = s
        .peer_cred()
        .map_err(|e| format!("soquete do operador: {e}"))?;
    if cred.uid() != uid_proprio() {
        return Err(format!(
            "soquete do operador: o outro lado é o uid {}, não o deste usuário",
            cred.uid()
        ));
    }
    let (leitura, mut escrita) = s.into_split();
    let mut linha = Zeroizing::new(pedido.to_string());
    linha.push('\n');
    escrita
        .write_all(linha.as_bytes())
        .await
        .map_err(|e| format!("soquete do operador: {e}"))?;
    drop(linha);
    let mut leitor = BufReader::new(leitura.take(4 * 1024 * 1024));
    let mut resposta = String::new();
    tokio::time::timeout(
        prazo_do_pedido(pedido) + Duration::from_secs(10),
        leitor.read_line(&mut resposta),
    )
    .await
    .map_err(|_| "soquete do operador: sem resposta no prazo".to_owned())?
    .map_err(|e| format!("soquete do operador: {e}"))?;
    serde_json::from_str(&resposta).map_err(|e| format!("resposta ilegível do servidor: {e}"))
}

fn resumo_texto(op: &OpcoesOperar, r: &Value) -> String {
    if r["ok"] != true {
        return format!(
            "recusado ({}): {} {}",
            r["status"],
            r["erro"]["codigo"].as_str().unwrap_or(""),
            r["erro"]["mensagem"].as_str().unwrap_or("")
        );
    }
    let prefixo = if op.ensaiar { "ensaio ok" } else { "feito" };
    format!("{prefixo}: {} {} {}", op.grupo, op.acao, r["resultado"])
}

/// Entrada do `main.rs` para `servico operar …`: devolve o texto a imprimir e se deu certo.
/// `cofre gravar` lê o valor da entrada padrão (num terminal, sem eco).
pub fn cli_operar(args: &[String]) -> Result<(String, bool), String> {
    use std::io::IsTerminal as _;
    let ler_terminal_sem_eco = std::io::stdin().is_terminal()
        && ((args.first().map(String::as_str) == Some("cofre")
            && args.get(1).map(String::as_str) == Some("gravar"))
            || (args.first().map(String::as_str) == Some("proxy")
                && args
                    .iter()
                    .any(|a| a == "--senha-stdin" || a == "--api-key-stdin")));
    if ler_terminal_sem_eco {
        return cli_operar_com_leitores(args, ler_valor_do_terminal, || {
            Err("rotina editar não usa leitura sem eco.".to_owned())
        });
    }
    cli_operar_com_entrada(args, &mut std::io::stdin().lock())
}

/// [`cli_operar`] com a entrada padrão trocável (os testes passam o valor ou o prompt por aqui).
pub fn cli_operar_com_entrada(
    args: &[String],
    entrada: &mut dyn std::io::Read,
) -> Result<(String, bool), String> {
    let op = parsear_args(args)?;
    let prompt_stdin = op.grupo == "rotina"
        && op.acao == "editar"
        && op.dados.get("prompt_stdin") == Some(&Value::Bool(true));
    if prompt_stdin {
        let prompt = ler_prompt_da_entrada(entrada)?;
        return cli_operar_com_leitores(
            args,
            || Err("cofre gravar não usa leitura de prompt.".to_owned()),
            || Ok(prompt),
        );
    }
    cli_operar_com_leitores(
        args,
        || ler_valor_da_entrada(entrada),
        || Err("rotina editar: falta --prompt-stdin.".to_owned()),
    )
}

fn cli_operar_com_leitores(
    args: &[String],
    ler_valor: impl FnOnce() -> Result<Zeroizing<String>, String>,
    ler_prompt: impl FnOnce() -> Result<String, String>,
) -> Result<(String, bool), String> {
    let op = parsear_args(args)?;
    let soquete = match (&op.soquete, &op.config) {
        (Some(s), _) => s.clone(),
        (None, Some(c)) => caminho_soquete(&crate::config::Config::ler(c)?.pasta_dados),
        (None, None) => return Err(USO_OPERAR.to_owned()),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("criar runtime: {e}"))?;
    let mut pedido = montar_pedido(&op);
    if op.grupo == "cofre" && op.acao == "gravar" {
        let valor = ler_valor()?;
        pedido["dados"]["valor"] = Value::String(valor.as_str().to_owned());
    } else if op.grupo == "proxy" && op.dados.get("senha_stdin") == Some(&Value::Bool(true)) {
        let valor = ler_valor()?;
        if let Some(d) = pedido["dados"].as_object_mut() {
            d.remove("senha_stdin");
            d.insert("senha".to_owned(), Value::String(valor.as_str().to_owned()));
        }
    } else if op.grupo == "proxy" && op.dados.get("api_key_stdin") == Some(&Value::Bool(true)) {
        let valor = ler_valor()?;
        if let Some(d) = pedido["dados"].as_object_mut() {
            d.remove("api_key_stdin");
            d.insert(
                "api_key".to_owned(),
                Value::String(valor.as_str().to_owned()),
            );
        }
    }
    if op.grupo == "servidor" && op.dados.get("chave_privada_stdin") == Some(&Value::Bool(true)) {
        let pem = ler_prompt()?;
        if let Some(d) = pedido["dados"].as_object_mut() {
            d.remove("chave_privada_stdin");
            d.insert("chave_privada".to_owned(), Value::String(pem));
        }
    } else if op.grupo == "rotina"
        && op.acao == "editar"
        && op.dados.get("prompt_stdin") == Some(&Value::Bool(true))
    {
        let prompt = ler_prompt()?;
        if let Some(d) = pedido["dados"].as_object_mut() {
            d.remove("prompt_stdin");
            d.insert("prompt".to_owned(), Value::String(prompt));
        }
    }
    let r = rt.block_on(pedir(&soquete, &pedido));
    apagar_valor(&mut pedido);
    let r = r?;
    let ok = r["ok"] == true;
    let texto = if op.json {
        serde_json::to_string_pretty(&r).map_err(|e| e.to_string())?
    } else {
        resumo_texto(&op, &r)
    };
    Ok((texto, ok))
}

/// `servico agentes importar …` = `servico operar conta importar …`.
pub fn cli_agentes_importar(args: &[String]) -> Result<(String, bool), String> {
    let mut a = vec!["conta".to_owned(), "importar".to_owned()];
    a.extend_from_slice(args);
    cli_operar(&a)
}
