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
//! | `conta importar` | `--provedor --no --caminho --apelido --escopo [--risco-aceito]` | `agentes_rotas_extra::{conferir_no_importacao, conferir_risco_e_teto_importacao, efetivar_importacao}` |
//! | `conta adotar` | `--no --perfil --apelido --escopo [--risco-aceito]` | `agentes_rotas_extra::{conferir_no_adocao, conferir_perfil_e_limites_adocao, efetivar_adocao}` |
//! | `conta pausar`, `conta ligar` | `--conta` | `agentes_rotas::efetivar_pausa_conta` (o `PATCH .../contas/{id}` com só `pausada`) |
//! | `conta remover` | `--conta` | `agentes_rotas::efetivar_remocao_conta` (o `DELETE .../contas/{id}`, sem reautenticação) |
//! | `perfil remover` | `--no --perfil c10-ct_<id>` | `agentes_rotas_extra::remover_perfil_no_no`, só perfil órfão da importação |
//! | `hospedagem configurar` | `--portal --apps --publicados [--mesmo-site-aceito]` | `c4_apps::configurar_hospedagem_pelo_operador`: `validar_dominios_hospedagem_com` + `salvar_hospedagem_config` (mantém TTL, prévia e modo dev gravados; `--mesmo-site-aceito` aceita os três irmãos no mesmo eTLD+1, sem ela grava desligado) |
//! | `publicado criar` | `--area` + (`--slug --titulo --modo foto\|porta --origem-rel [--entrada] [--porta]` ou `--de-ratoeira <ratoeira-play.json>`) `--visibilidade time` | `c4_apps::criar_publicado_pelo_operador` → `efeito_criar_publicado` da rota; só `time`; porta responde `501` como a rota |
//! | `app publicar` | `--app --manifesto <arquivo> [--area] [--pasta]` | `c4_apps::publicar_pelo_operador`: o miolo de `POST /apps/{app}/publicar` (mesmo Nível 3 `apps.publicar`), com o manifesto lido do arquivo pelo cliente |
//! | `rotina webhook` | `--slug` | `operador_agenda::rotina_webhook`: `rotacionar_token_rotina` do C6; o token sai só na resposta e gira a cada chamada |
//! | `conversa arquivar` | `--conversa <id>` | `ServicoRegras::arquivar_conversa_nascendo`: só conversa `nascendo` sem sessão com todo item em `erro`/`cancelado` |
//! | `legado sincronizar` | `--origem <snapshot.db> [--incluir-vivos]` | `legado_sincronizar::sincronizar` (histórico do Orquestrador antigo) |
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
/// Prazo para o pedido chegar depois de conectar.
const PRAZO_LEITURA: Duration = Duration::from_secs(10);
/// Prazo total de uma ação: importar (30 s) + conferir (25 s) + até 4 remoções do perfil
/// temporário (15 s cada, com 10 s de espera entre elas) cabem com folga.
const PRAZO_ACAO: Duration = Duration::from_secs(180);
/// Prazo de `legado sincronizar`: lê o snapshot inteiro do antigo e grava numa transação só.
const PRAZO_LEGADO: Duration = Duration::from_secs(900);

fn prazo_do_pedido(pedido: &Value) -> Duration {
    if pedido["grupo"] == "legado" {
        PRAZO_LEGADO
    } else {
        PRAZO_ACAO
    }
}

pub const USO_OPERAR: &str = "uso:
  servico operar <grupo> <ação> (--config <arquivo.toml> | --soquete <caminho>) --pessoa <id> [campos] [--ensaiar] [--json]

  servico operar rotina pausar|ligar --slug <slug>
  servico operar conta importar --provedor <claude|antigravity> --no <no_id> --caminho <pasta> --apelido <apelido> --escopo <pessoal|time> [--risco-aceito]
  servico operar conta adotar --no <no_id> --perfil <perfil> --apelido <apelido> --escopo <pessoal|time> [--risco-aceito]
  servico operar scripts aprovar (--item <item_id> | --lote <0-3>)
  servico operar scripts chaves --item <item_id> --chaves NOME[,OUTRO]   (script ou gate_cmd de rotina: grava chaves_refs e reaprova)
  servico operar lote virar --lote <0-3>
  servico operar conta pausar|ligar|remover --conta <conta_id>
  servico operar provedor provar --provedor <id> --no <no_id>
  servico operar perfil remover --no <no_id> --perfil c10-ct_<id>   (perfil órfão da importação)
  servico operar hospedagem configurar --portal <fqdn> --apps <fqdn> --publicados <fqdn> [--mesmo-site-aceito]
  servico operar publicado criar --area <id> (--slug <s> --titulo <t> --modo foto|porta --origem-rel <pasta> [--entrada index.html] [--porta N] | --de-ratoeira <playground/x/ratoeira-play.json>) --visibilidade time
  servico operar app publicar --app <slug> --manifesto <nucleo-app.json> [--area <id>] [--pasta <rel>]
  servico operar rotina webhook --slug <slug>   (token só nesta saída; rodar de novo gira e invalida o anterior)
  servico operar conversa arquivar --conversa <id>   (só nascendo, sem sessão, itens em erro/cancelado)
  servico operar legado sincronizar --origem <snapshot .db> [--incluir-vivos]
      (histórico do Orquestrador antigo: conversas, itens, entregas, trocas, dúvidas, agendados e
       retomadas; idempotente; --ensaiar faz tudo numa transação e desfaz)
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
            Ok(pedido) => {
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
    let mut saida = resposta.to_string();
    saida.push('\n');
    let _ = escrita.write_all(saida.as_bytes()).await;
    let _ = escrita.shutdown().await;
}

/// Uma linha em `registro` por pedido: quem, o quê, ensaio ou não, e como terminou. Os campos
/// do pedido vão inteiros, menos o `caminho` (fica só a existência: o servidor não grava
/// caminho de pasta de login, `C10-05`).
async fn auditar(srv: &Arc<Srv>, pedido: &Value, r: Result<&Value, &ErroApi>) {
    let mut dados = pedido["dados"].clone();
    if let Some(o) = dados.as_object_mut()
        && o.contains_key("caminho")
    {
        o.insert("caminho".to_owned(), json!("<omitido>"));
    }
    if let Some(o) = dados.as_object_mut()
        && let Some(m) = o.get("manifesto").and_then(Value::as_str)
    {
        let resumo = format!("sha256:{}", util::sha256_hex(m.as_bytes()));
        o.insert("manifesto".to_owned(), json!(resumo));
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

async fn exigir_admin_local(srv: &Srv, pessoa: &str) -> Result<PessoaOperador, ErroApi> {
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
        ("rotina", "pausar" | "ligar" | "webhook")
            | ("app", "publicar")
            | ("hospedagem", "configurar")
            | ("publicado", "criar")
            | (
                "conta",
                "importar" | "adotar" | "pausar" | "ligar" | "remover"
            )
            | ("scripts", "aprovar" | "chaves")
            | ("lote", "virar")
            | ("provedor", "provar")
            | ("perfil", "remover")
            | ("conversa", "arquivar")
            | ("legado", "sincronizar")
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
        ("app", _) => app_publicar(srv, &p, dados, ensaiar).await,
        ("hospedagem", _) => {
            let (st, _ch) = chamador_operador(srv, &p)?;
            crate::c4_apps::configurar_hospedagem_pelo_operador(
                &st.nucleo,
                &p.pessoa,
                campo(dados, "portal")?,
                campo(dados, "apps")?,
                campo(dados, "publicados")?,
                dados["mesmo_site_aceito"].as_bool().unwrap_or(false),
                ensaiar,
            )
            .await
        }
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
        ("scripts", "chaves") => {
            crate::operador_agenda::scripts_chaves(srv, &p.pessoa, dados, ensaiar).await
        }
        ("scripts", _) => {
            crate::operador_agenda::scripts_aprovar(srv, &p.pessoa, dados, ensaiar).await
        }
        ("legado", _) => legado_sincronizar(srv, &p, dados, ensaiar).await,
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
        },
        ensaiar,
    )
    .await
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

/// `rotina pausar|ligar`. Item do motor novo (`agenda_itens.dono_motor = 'novo'`): o mesmo miolo
/// de `POST /api/v1/agenda/rotinas/{id}/pausar|ligar` (`c6_agenda::pausar_ou_ligar_item_c6`), que
/// muda o item do C6 e o espelho `rotinas_so` juntos. Rotina ainda do motor antigo: o mesmo
/// caminho de `POST /api/orq/rotinas-so/{id}/alternar` (`rotinas_so.alternar`, que espelha no A6).
async fn rotina_alternar(
    srv: &Arc<Srv>,
    p: &PessoaOperador,
    slug: &str,
    ligar: bool,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let (st, ch) = chamador_operador(srv, p)?;
    ch.exigir_tela_com_login("Ligar ou pausar rotina")?;
    let item_novo = st
        .nucleo
        .c6
        .obter_item_por_slug(&p.pessoa, FonteAgenda::RotinaAgente, slug)
        .await
        .map_err(crate::i2_comum::erro_c6)?
        .filter(|i| i.dono_motor == DonoMotor::Novo);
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
    let op = crate::legado_sincronizar::OpcoesSincronizar {
        origem: PathBuf::from(origem),
        ensaiar,
        incluir_vivos: dados["incluir_vivos"].as_bool().unwrap_or(false),
        pessoa: p.pessoa.clone(),
    };
    crate::legado_sincronizar::sincronizar(srv.banco.pool_nucleo(), &op, crate::nucleo::agora_ms())
        .await
        .map_err(|e| ErroApi::novo(422, "legado.sincronizar_falhou", &e, false))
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
const CAMPOS_BOOLEANOS: &[&str] = &["risco-aceito", "incluir-vivos", "mesmo-site-aceito"];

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
    while i < args.len() {
        let flag = args[i].as_str();
        let Some(nome) = flag.strip_prefix("--") else {
            return Err(format!("argumento solto: {flag}\n{USO_OPERAR}"));
        };
        match nome {
            "ensaiar" => op.ensaiar = true,
            "json" => op.json = true,
            n if CAMPOS_BOOLEANOS.contains(&n) => {
                op.dados.insert(n.replace('-', "_"), Value::Bool(true));
            }
            n => {
                if n.is_empty() || !n.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
                    return Err(format!("opção inválida: {flag}\n{USO_OPERAR}"));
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
    let mut linha = pedido.to_string();
    linha.push('\n');
    escrita
        .write_all(linha.as_bytes())
        .await
        .map_err(|e| format!("soquete do operador: {e}"))?;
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
pub fn cli_operar(args: &[String]) -> Result<(String, bool), String> {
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
    let r = rt.block_on(pedir(&soquete, &montar_pedido(&op)))?;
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
