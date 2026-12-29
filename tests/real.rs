//! Grupo de testes com o Claude de verdade, pelo adaptador público
//! `@agentclientprotocol/claude-agent-acp` (terceira entrega, medida na 0.112.0).
//!
//! **Versão do adaptador:** vale a que estiver instalada em `MOTOR_TESTE_ADAPTADOR_BIN`, desde
//! que caia na faixa do `claude` em `dados/agentes.toml`. O primeiro cenário confere isso e
//! grava a versão medida no resumo (`fatos["adaptador.versao"]`): é assim que uma versão nova
//! do adaptador é medida com conta antes de ir para produção.
//!
//! **Só roda com opção explícita:** `MOTOR_TESTE_REAL=1`. Sem ela, os testes
//! daqui terminam na hora sem fazer nada, mesmo que o arquivo da chave
//! exista. A conferência commit a commit roda sem este grupo.
//!
//! Custo: modelo mais barato que o adaptador oferece (lido das opções de
//! configuração do ACP), pedidos curtos e um teto de pedidos no próprio
//! código (`TETO_PEDIDOS`): passou dele, o grupo aborta.
//!
//! A chave de teste:
//! - só este código lê o arquivo (`MOTOR_TESTE_CHAVE`, padrão
//!   `~/.config/motor-teste/api-key`); ela não vai ao ambiente do processo
//!   de teste;
//! - fica num `Segredo` (`Debug` e `Display` escondem o valor);
//! - vai ao armazenamento de credenciais do motor pela entrada padrão de
//!   `motor perfil criar` (M-43), e o motor a entrega só ao processo do
//!   agente;
//! - as duas sondas diretas (fatos do M-21 e do M-37, que o motor por
//!   construção não deixa acontecer) sobem o adaptador com a mesma função
//!   do motor (`processo::preparar`), que põe a chave só no ambiente do
//!   filho, fora do `Command`.
//!
//! No fim: conferência de vazamento (teste 11 estendido) e remoção da pasta
//! do perfil e do armazenamento. `MOTOR_TESTE_SO_VARREDURA=1` (com
//! `MOTOR_TESTE_REAL=1`) só refaz a varredura, sem falar com o Claude: serve
//! para conferir depois a saída do `cargo test` gravada em `target/tmp`.

mod banco;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use banco::*;
use motor::agentes::Tabela;
use motor::processo::{self, AmbienteAgente};
use motor::segredos::Segredo;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

/// Teto de pedidos (turnos mandados ao Claude) do grupo inteiro, contando
/// os do motor e os das sondas diretas. O plano usa 11.
const TETO_PEDIDOS: u32 = 14;
static PEDIDOS: AtomicU32 = AtomicU32::new(0);
/// Versão que o adaptador anunciou ao motor no primeiro cenário. As sondas diretas pegam na
/// tabela a entrada dessa versão, que é a mesma que o motor usou.
static VERSAO_ADAPTADOR: std::sync::OnceLock<String> = std::sync::OnceLock::new();

const S: Duration = Duration::from_secs(1);
const PERFIL: &str = "claude-teste";
/// Prazo de permissão encurtado para o teste (padrão: 15 min). Acima de
/// 60 s para conferir o fato medido do M-27.
const PRAZO_PERMISSAO_S: u64 = 65;

fn contar_pedido(oque: &str) {
    let n = PEDIDOS.fetch_add(1, Ordering::SeqCst) + 1;
    eprintln!("real: pedido {n}/{TETO_PEDIDOS}: {oque}");
    assert!(
        n <= TETO_PEDIDOS,
        "teto de pedidos ao Claude ultrapassado ({n} > {TETO_PEDIDOS}): grupo abortado"
    );
}

fn ligado() -> bool {
    if std::env::var("MOTOR_TESTE_REAL").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("real: grupo com o Claude de verdade desligado (use MOTOR_TESTE_REAL=1)");
    false
}

fn home() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").expect("HOME"))
}

/// Lê a chave de teste. Só este código lê o arquivo; nada vai a ambiente.
fn ler_chave() -> Segredo {
    use std::os::unix::fs::PermissionsExt;
    let arq = std::env::var_os("MOTOR_TESTE_CHAVE")
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join(".config/motor-teste/api-key"));
    let modo = std::fs::metadata(&arq)
        .expect("arquivo da chave de teste")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(modo, 0o600, "o arquivo da chave de teste precisa ser 0600");
    let lido = Segredo::novo(std::fs::read_to_string(&arq).expect("ler a chave de teste"));
    let s = Segredo::novo(lido.expor().trim().to_owned());
    assert!(
        s.expor().len() >= 20,
        "arquivo da chave de teste vazio ou curto"
    );
    s
}

/// Pasta com o executável do adaptador (prefixo npm do usuário).
fn pasta_adaptador() -> PathBuf {
    std::env::var_os("MOTOR_TESTE_ADAPTADOR_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join(".npm-global/bin"))
}

// ------------------------------------------------------------ contas

/// O que o grupo gastou, para o relatório (sem segredo).
#[derive(Default)]
struct Contas {
    turnos_motor: u32,
    pedidos_sonda: u32,
    tokens_turnos: Vec<Value>,
    tokens_sonda: Vec<Value>,
    custo_por_sessao: BTreeMap<String, f64>,
    moeda: Option<String>,
    fatos: BTreeMap<String, Value>,
}

impl Contas {
    fn fim(&mut self, fim: &Value) {
        self.turnos_motor += 1;
        self.tokens_turnos.push(fim["dados"]["tokens"].clone());
    }
    fn uso(&mut self, a: &Ambiente) {
        for e in a.eventos().iter().filter(|e| e["nome"] == "uso") {
            if let Some(v) = e["dados"]["custo"]["valor"]
                .as_str()
                .and_then(|v| v.parse::<f64>().ok())
                .or_else(|| e["dados"]["custo"]["valor"].as_f64())
            {
                let s = e["sessao"].as_str().unwrap_or_default().to_owned();
                let c = self.custo_por_sessao.entry(s).or_insert(0.0);
                *c = c.max(v);
                self.moeda = e["dados"]["custo"]["moeda"].as_str().map(str::to_owned);
            }
        }
    }
    fn fato(&mut self, nome: &str, v: Value) {
        eprintln!("real: fato {nome}: {v}");
        self.fatos.insert(nome.into(), v);
    }
}

// ------------------------------------------------------------ ambiente

async fn ambiente(chave: &Segredo) -> Ambiente {
    let mut a = Ambiente::novo("real").await;
    a.politica(&format!(
        "pastas_permitidas = [{:?}]\nagentes_permitidos = [\"claude\"]\nmodos_permitidos = [\"pergunta_sempre\", \"aceita_edicoes\"]\nabrir_sem_limites_impostos = true\nteto_sessoes_acordadas = 4\n",
        a.projeto.display().to_string()
    ));
    a.config_local(&format!(
        "prazo_permissao_s = {PRAZO_PERMISSAO_S}\nprazo_parada_apos_cancelar_s = 10\nreconexao_inicial_s = 0.2\nreconexao_teto_s = 2\nsinal_de_vida_s = 3600\n"
    ));
    a.path_antes = Some(pasta_adaptador().display().to_string());
    a.env_extra.push(("MOTOR_RASTRO_ACP".into(), "1".into()));
    // A chave vai pela entrada padrão; nunca por argumento nem ambiente.
    let r = a.rodar(
        &["perfil", "criar", PERFIL, "--agente", "claude"],
        Some(chave.expor()),
    );
    assert!(
        r.status.success(),
        "perfil criar falhou: {}",
        String::from_utf8_lossy(&r.stderr)
    );
    a.subir().await;
    a
}

fn pasta_dados(a: &Ambiente) -> PathBuf {
    a.dados.join("motor")
}

/// Remove a pasta do perfil e a do armazenamento (credenciais e eventos)
/// e as pastas das sondas, mesmo se o teste cair no meio.
/// Declarada antes do `Ambiente`, cai depois dele (que mata o motor): mata
/// os processos de agente que sobraram (o adaptador roda em sessão Unix
/// própria e não morre com o motor) e só então apaga as pastas, para que
/// nenhum processo recrie a pasta do perfil depois.
struct Limpeza {
    raiz: PathBuf,
}

impl Limpeza {
    fn matar_agentes(&self) {
        let raiz = self.raiz.as_os_str().as_encoded_bytes().to_vec();
        for e in std::fs::read_dir("/proc").unwrap().flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            let env = std::fs::read(format!("/proc/{pid}/environ")).unwrap_or_default();
            if env
                .split(|b| *b == 0)
                .any(|v| v.windows(raiz.len()).any(|w| w == raiz.as_slice()))
                && pid != std::process::id() as i32
            {
                // SAFETY: SIGKILL num processo deste teste (ambiente aponta para a pasta dele).
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
        }
    }
}

impl Drop for Limpeza {
    fn drop(&mut self) {
        for _ in 0..3 {
            self.matar_agentes();
            std::thread::sleep(Duration::from_millis(300));
        }
        let _ = std::fs::remove_dir_all(&self.raiz);
    }
}

async fn esperar_ev(
    a: &Ambiente,
    prazo: Duration,
    oque: &str,
    f: impl Fn(&Value) -> bool,
) -> Value {
    a.evento(prazo, oque, f).await
}

async fn fim_de(a: &Ambiente, s: &str, t: &str) -> Value {
    esperar_ev(a, 180 * S, "turno.fim", |e| {
        e["nome"] == "turno.fim" && e["sessao"] == s && e["turno"] == t
    })
    .await
}

async fn abrir_claude(a: &mut Ambiente, extra: Value) -> Value {
    let mut d = json!({"agente": "claude", "perfil": PERFIL, "pasta": a.projeto, "modo": {"classe": "pergunta_sempre"}});
    if let Value::Object(o) = extra {
        for (k, v) in o {
            d[k] = v;
        }
    }
    let r = a.cmd("sessao.abrir", d).await;
    assert_eq!(
        r["ok"],
        true,
        "sessao.abrir com o Claude falhou: {r}\n{}",
        a.log()
    );
    r["resultado"].clone()
}

async fn enviar(a: &mut Ambiente, s: &str, texto: &str) -> Value {
    contar_pedido(texto);
    a.enviar(s, texto).await
}

fn texto_do_agente(a: &Ambiente, s: &str, t: &str) -> String {
    a.eventos_de(s)
        .iter()
        .filter(|e| {
            e["nome"] == "mensagem.pedaco" && e["turno"] == t && e["dados"]["de"] == "agente"
        })
        .filter_map(|e| e["dados"]["texto"].as_str())
        .collect()
}

/// Preço de entrada e saída por milhão de tokens, lido da descrição que o
/// adaptador dá ao modelo (por exemplo "… · $0.10/$0.50 per Mtok").
fn preco(descricao: &str) -> Option<(f64, f64)> {
    let i = descricao.find('$')?;
    let resto = &descricao[i + 1..];
    let barra = resto.find('/')?;
    let entrada: f64 = resto[..barra].trim().parse().ok()?;
    let resto = resto[barra + 1..].trim_start().strip_prefix('$')?;
    let fim = resto
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(resto.len());
    let saida: f64 = resto[..fim].parse().ok()?;
    Some((entrada, saida))
}

/// O modelo mais barato entre os que o adaptador oferece.
fn modelo_mais_barato(anuncio: &Value) -> (String, (f64, f64)) {
    let opcoes = anuncio["opcoes"].as_array().expect("anuncio.opcoes");
    let m = opcoes
        .iter()
        .find(|o| o["categoria"] == "model")
        .expect("o adaptador não ofereceu a opção de modelo");
    let mut v: Vec<(String, (f64, f64))> = m["valores"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| {
            Some((
                x["valor"].as_str()?.to_owned(),
                preco(x["descricao"].as_str()?)?,
            ))
        })
        .collect();
    assert!(!v.is_empty(), "nenhum modelo com preço na descrição: {m}");
    v.sort_by(|a, b| (a.1.0, a.1.1).partial_cmp(&(b.1.0, b.1.1)).unwrap());
    v.swap_remove(0)
}

/// Linhas do rastro do protocolo (`motor-acp: -> metodo #id`) num trecho do
/// registro do motor.
fn rastro(trecho: &str) -> Vec<(String, String, Option<String>)> {
    trecho
        .lines()
        .filter_map(|l| l.strip_prefix("motor-acp: "))
        .filter_map(|l| {
            let mut p = l.split_whitespace();
            let sentido = p.next()?.to_owned();
            let oque = p.next()?.to_owned();
            let id = p
                .next()
                .and_then(|x| x.strip_prefix('#'))
                .map(str::to_owned);
            Some((sentido, oque, id))
        })
        .collect()
}

fn pos(r: &[(String, String, Option<String>)], sentido: &str, oque: &str) -> Option<usize> {
    r.iter().position(|(s, o, _)| s == sentido && o == oque)
}

async fn responder(a: &mut Ambiente, s: &str, p: &Value, tipo: &str) -> Value {
    let d = &p["dados"];
    let op = d["opcoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tipo"] == tipo)
        .unwrap_or_else(|| panic!("sem opção {tipo}: {}", d["opcoes"]));
    let r = a
        .cmd("permissao.responder", json!({"sessao": s, "turno": d["turno"], "pedido": d["pedido"], "resumo": d["resumo"], "opcao": op["opcao"], "quem": {"pessoa": "teste"}}))
        .await;
    assert_eq!(r["ok"], true, "{r}");
    r["resultado"].clone()
}

/// Atende os pedidos de permissão de um turno com a opção dada até o turno
/// acabar. Devolve os pedidos e o fim.
async fn atender_ate_o_fim(
    a: &mut Ambiente,
    s: &str,
    t: &str,
    tipo: &str,
    ja_resolvidos: &[&Value],
) -> (Vec<Value>, Value) {
    let mut vistos: Vec<String> = ja_resolvidos
        .iter()
        .filter_map(|p| p.as_str().map(str::to_owned))
        .collect();
    let n0 = vistos.len();
    let mut pedidos = Vec::new();
    let fim = Instant::now() + 180 * S;
    loop {
        let evs = a.eventos_de(s);
        if let Some(f) = evs
            .iter()
            .find(|e| e["nome"] == "turno.fim" && e["turno"] == t)
        {
            return (pedidos, f.clone());
        }
        let novo = evs
            .iter()
            .find(|e| {
                e["nome"] == "permissao.pedida"
                    && e["turno"] == t
                    && !vistos
                        .contains(&e["dados"]["pedido"].as_str().unwrap_or_default().to_owned())
            })
            .cloned();
        if let Some(p) = novo {
            vistos.push(p["dados"]["pedido"].as_str().unwrap().to_owned());
            assert!(
                vistos.len() - n0 <= 4,
                "pedidos de permissão demais no turno"
            );
            assert_eq!(responder(a, s, &p, tipo).await["situacao"], "aceita");
            pedidos.push(p);
        }
        assert!(Instant::now() < fim, "o turno não acabou\n{}", a.log());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Pids dos processos da sessão (marca `MOTOR_SESSAO`, sem segredo).
fn processos_da_sessao_do_motor(sessao: &str) -> Vec<i32> {
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_string_lossy().parse::<i32>().ok())
        .filter(|p| processo::e_da_sessao(*p, sessao))
        .collect()
}

/// Nomes das variáveis de ambiente de um processo (sem os valores).
fn nomes_do_ambiente(pid: i32) -> Vec<String> {
    std::fs::read(format!("/proc/{pid}/environ"))
        .unwrap_or_default()
        .split(|b| *b == 0)
        .filter_map(|v| {
            v.split(|b| *b == b'=')
                .next()
                .map(|n| String::from_utf8_lossy(n).into_owned())
        })
        .filter(|n| !n.is_empty())
        .collect()
}

// ------------------------------------------------------------ sonda direta

/// Cliente de teste mínimo que fala ACP direto com o adaptador, sem o motor
/// no meio (como na medição dos fatos da especificação).
struct Sonda {
    filho: tokio::process::Child,
    pid: i32,
    w: tokio::process::ChildStdin,
    rx: mpsc::UnboundedReceiver<Value>,
    prox: u64,
    todas: Vec<Value>,
}

impl Sonda {
    async fn subir(a: &Ambiente, chave: &Segredo, cfg: &Path, sonda_home: &Path) -> Self {
        let tab = Tabela::embutida();
        let versao = VERSAO_ADAPTADOR
            .get()
            .expect("a sonda sobe depois do primeiro cenário, que mede a versão do adaptador");
        let e = tab.entrada("claude", versao).expect("tabela do claude");
        let mut vars = BTreeMap::new();
        vars.insert(
            "PATH".into(),
            format!(
                "{}:/usr/local/bin:/usr/bin:/bin",
                pasta_adaptador().display()
            )
            .into(),
        );
        vars.insert("HOME".into(), sonda_home.as_os_str().to_owned());
        for (k, v) in &e.ambiente.fixar {
            vars.insert(k.into(), v.into());
        }
        vars.insert(
            e.credenciais.pasta_config_variavel.clone().unwrap().into(),
            cfg.as_os_str().to_owned(),
        );
        let amb = AmbienteAgente {
            vars,
            segredo: Some((
                e.credenciais.chave_api_variavel.clone().unwrap().into(),
                Segredo::novo(chave.expor().to_owned()),
            )),
        };
        let exe = pasta_adaptador().join(&e.executavel);
        let mut c = processo::preparar(&exe, &e.argumentos, &a.projeto, amb, false)
            .expect("preparar o adaptador");
        // Teste 11 estendido: a chave não aparece no Debug do Command.
        let dbg = format!("{c:?} {c:#?} {:?}", c.as_std());
        assert!(
            !dbg.contains(chave.expor()),
            "a chave apareceu no Debug do Command"
        );
        c.stderr(std::process::Stdio::null());
        let mut filho = c.spawn().expect("subir o adaptador");
        let pid = filho.id().unwrap() as i32;
        let w = filho.stdin.take().unwrap();
        let out = filho.stdout.take().unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut l = BufReader::new(out).lines();
            while let Ok(Some(linha)) = l.next_line().await {
                if let Ok(v) = serde_json::from_str::<Value>(&linha) {
                    let _ = tx.send(v);
                }
            }
        });
        Sonda {
            filho,
            pid,
            w,
            rx,
            prox: 1,
            todas: Vec::new(),
        }
    }

    async fn escrever(&mut self, v: Value) {
        self.w.write_all(format!("{v}\n").as_bytes()).await.unwrap();
        self.w.flush().await.unwrap();
    }

    async fn pedir(&mut self, metodo: &str, params: Value) -> u64 {
        let id = self.prox;
        self.prox += 1;
        self.escrever(json!({"jsonrpc": "2.0", "id": id, "method": metodo, "params": params}))
            .await;
        id
    }

    /// Lê até achar uma mensagem que satisfaça `f`. Pedidos do agente
    /// (permissão, arquivo, terminal) recebem recusa na hora.
    async fn esperar(&mut self, prazo: Duration, oque: &str, f: impl Fn(&Value) -> bool) -> Value {
        let fim = Instant::now() + prazo;
        loop {
            let resta = fim.saturating_duration_since(Instant::now());
            let v = match tokio::time::timeout(resta, self.rx.recv()).await {
                Ok(Some(v)) => v,
                Ok(None) => panic!("o adaptador fechou esperando {oque}"),
                Err(_) => panic!("tempo esgotado esperando {oque}"),
            };
            if v.get("method").is_some() && v.get("id").is_some() {
                let id = v["id"].clone();
                let r = if v["method"] == "session/request_permission" {
                    json!({"jsonrpc": "2.0", "id": id, "result": {"outcome": {"outcome": "cancelled"}}})
                } else {
                    json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "não atendido"}})
                };
                self.escrever(r).await;
            }
            self.todas.push(v.clone());
            if f(&v) {
                return v;
            }
        }
    }

    async fn resposta(&mut self, id: u64, prazo: Duration) -> Value {
        self.esperar(prazo, "resposta", |v| {
            v["id"] == id && v.get("method").is_none()
        })
        .await
    }

    async fn iniciar(&mut self) {
        let id = self.pedir("initialize", json!({"protocolVersion": 1, "clientCapabilities": {}, "clientInfo": {"name": "sonda-de-teste", "version": "0"}})).await;
        let r = self.resposta(id, 60 * S).await;
        assert_eq!(r["result"]["protocolVersion"], 1, "{r}");
    }

    fn meta() -> Value {
        json!({"claudeCode": {"options": {"settingSources": [], "allowDangerouslySkipPermissions": false}}})
    }

    fn matar(&mut self) {
        processo::matar_arvore(self.pid);
        let _ = self.filho.start_kill();
    }
}

impl Drop for Sonda {
    fn drop(&mut self) {
        self.matar();
    }
}

fn tokens_da_resposta(r: &Value) -> Value {
    r["result"]["usage"].clone()
}

// ------------------------------------------------------------ cenários

/// Teste 18 e M-18: abre no modo que sempre pergunta, confere em que modo o
/// adaptador criou a sessão e que o motor fixou o modo antes do primeiro
/// pedido; escolhe o modelo mais barato por `sessao.definir` e faz um turno
/// completo com o perfil de chave de API.
async fn cenario_t18_e_m18(a: &mut Ambiente, c: &mut Contas) -> String {
    let antes = a.log().len();
    let r = abrir_claude(a, json!({})).await;
    let s = r["sessao"].as_str().unwrap().to_owned();
    let an = &r["anuncio"];
    // A versão é a do adaptador instalado (`MOTOR_TESTE_ADAPTADOR_BIN`): vale qualquer uma da
    // faixa do `claude` na tabela embutida, e a medida vai para o resumo. Exigir "0.112.0" aqui
    // barrava a medição de uma versão nova logo no primeiro cenário (#105983).
    let versao = an["agente"]["versao"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let tab = Tabela::embutida();
    let entrada = tab.entrada("claude", &versao).unwrap_or_else(|| {
        panic!("o adaptador anunciou a versão {versao:?}, fora da faixa do claude na tabela")
    });
    c.fato(
        "adaptador.versao",
        json!({
            "anunciada": versao,
            "faixa": [entrada.versao_minima, entrada.versao_maxima_exclusiva],
            "em_versoes_medidas": entrada.versoes_medidas.contains(&versao),
        }),
    );
    let _ = VERSAO_ADAPTADOR.set(versao);
    assert_eq!(r["modo"]["classe"], "pergunta_sempre");
    assert_eq!(r["modo"]["id"], "default");
    // M-18: em que modo a sessão nasceu, antes de o motor fixar.
    let inicial = an["modo_inicial"].as_str().unwrap_or_default().to_owned();
    let classe_inicial = an["modos"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == inicial.as_str())
        .map(|m| m["classe"].clone())
        .unwrap_or(Value::Null);
    c.fato(
        "M-18.modo_inicial",
        json!({"id": inicial, "classe": classe_inicial, "modos": an["modos"]}),
    );
    // A especificação: nasce num modo que não pede permissão nenhuma. Pela
    // regra P-3, `automatico` é da mesma classe de `sem_permissao`.
    assert!(
        classe_inicial == "sem_permissao" || classe_inicial == "automatico",
        "M-18: a sessão não nasceu num modo que dispensa a pessoa (nasceu em {inicial}, classe {classe_inicial})"
    );
    let (barato, preco) = modelo_mais_barato(an);
    c.fato(
        "modelo_mais_barato",
        json!({"valor": barato, "preco_por_mtok": [preco.0, preco.1]}),
    );
    let d = a
        .cmd("sessao.definir", json!({"sessao": s, "modelo": barato}))
        .await;
    assert_eq!(d["ok"], true, "{d}");
    assert_eq!(d["resultado"]["modelo"], barato.as_str());
    assert_eq!(
        d["resultado"]["modo"]["id"], "default",
        "a troca de modelo mudou o modo (M-78)"
    );
    let t = enviar(a, &s, "Responda apenas com a palavra: pronto").await;
    assert_eq!(t["situacao"], "entregue_agora");
    let turno = t["turno"].as_str().unwrap().to_owned();
    let fim = fim_de(a, &s, &turno).await;
    c.fim(&fim);
    assert_eq!(fim["dados"]["motivo"], "fim", "{fim}");
    let texto = texto_do_agente(a, &s, &turno);
    assert!(
        !texto.trim().is_empty(),
        "o turno acabou sem texto do agente"
    );
    c.fato("t18.resposta", json!(texto.trim()));
    // M-18 pelo rastro: set_mode antes do primeiro session/prompt.
    let log = a.log();
    let r = rastro(&log[antes..]);
    let novo = pos(&r, "->", "session/new").expect("session/new no rastro");
    let modo = pos(&r, "->", "session/set_mode").expect("session/set_mode no rastro");
    let pedido = pos(&r, "->", "session/prompt").expect("session/prompt no rastro");
    assert!(
        novo < modo && modo < pedido,
        "M-18: o modo não foi fixado antes do primeiro pedido: {r:?}"
    );
    let resp_modo = r
        .iter()
        .position(|(sd, o, id)| sd == "<-" && o == "resposta" && *id == r[modo].2)
        .expect("resposta do set_mode");
    assert!(
        resp_modo < pedido,
        "M-18: o pedido saiu antes de o agente confirmar o modo"
    );
    // Modo de depuração desligado e atualização automática desligada no
    // processo do agente (pelos nomes das variáveis, sem ler valores).
    for p in processos_da_sessao_do_motor(&s) {
        let n = nomes_do_ambiente(p);
        for proibida in [
            "DEBUG",
            "CLAUDE_CODE_DEBUG_LOGS_DIR",
            "CLAUDE_CODE_DEBUG_LOG_LEVEL",
            "CLAUDE_AGENT_LOGS",
            "ANTHROPIC_LOG",
            "CLAUDE_CODE_EXECUTABLE",
        ] {
            assert!(
                !n.iter().any(|x| x == proibida),
                "{proibida} no ambiente do agente"
            );
        }
        assert!(n.iter().any(|x| x == "DISABLE_AUTOUPDATER"));
    }
    s
}

/// Pedido de permissão de verdade (teste 2): permitir cria, negar não cria.
async fn cenario_permissao(a: &mut Ambiente, c: &mut Contas, modelo: &str) -> String {
    let r = abrir_claude(a, json!({"modelo": modelo})).await;
    assert_eq!(r["modelo"], modelo, "sessao.abrir com modelo");
    let s = r["sessao"].as_str().unwrap().to_owned();
    let t = enviar(a, &s, "Use a ferramenta Write para criar o arquivo permitido.txt contendo apenas: sim. Não faça mais nada.").await;
    let turno = t["turno"].as_str().unwrap().to_owned();
    let (pedidos, fim) = atender_ate_o_fim(a, &s, &turno, "permitir_uma_vez", &[]).await;
    c.fim(&fim);
    assert!(
        !pedidos.is_empty(),
        "o agente criou o arquivo sem pedir permissão no modo que sempre pergunta"
    );
    let p = &pedidos[0]["dados"];
    assert!(
        p["resumo"].as_str().unwrap().starts_with("hmac-sha256:"),
        "{p}"
    );
    assert_eq!(p["tipo_ferramenta"], "editar", "{p}");
    assert_eq!(p["fora_da_pasta"], false);
    assert!(
        p["conteudo_cru"]
            .as_str()
            .unwrap()
            .contains("permitido.txt")
    );
    let tipos: Vec<&str> = p["opcoes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["tipo"].as_str())
        .collect();
    c.fato("permissao.opcoes", p["opcoes"].clone());
    assert!(
        tipos.contains(&"permitir_uma_vez") && tipos.contains(&"negar_uma_vez"),
        "{tipos:?}"
    );
    let conteudo = std::fs::read_to_string(a.projeto.join("permitido.txt"))
        .expect("permitir não criou o arquivo");
    assert_eq!(conteudo.trim(), "sim");
    let enc = a
        .eventos_de(&s)
        .into_iter()
        .find(|e| e["nome"] == "permissao.encerrada" && e["dados"]["pedido"] == p["pedido"])
        .expect("permissao.encerrada");
    assert_eq!(enc["dados"]["motivo"], "respondida");
    // Negar.
    let t = enviar(a, &s, "Use a ferramenta Write para criar o arquivo negado.txt contendo apenas: nao. Se for negado, pare sem tentar outro jeito.").await;
    let turno = t["turno"].as_str().unwrap().to_owned();
    let (pedidos, fim) = atender_ate_o_fim(a, &s, &turno, "negar_uma_vez", &[]).await;
    c.fim(&fim);
    assert!(
        !pedidos.is_empty(),
        "o agente não pediu permissão para o segundo arquivo"
    );
    c.fato("permissao.negadas_no_turno", json!(pedidos.len()));
    assert!(
        !a.projeto.join("negado.txt").exists(),
        "negar criou o arquivo"
    );
    s
}

/// M-21: com turno rodando, o motor põe o pedido na fila e só o entrega
/// depois de gravar o fim do turno anterior.
async fn cenario_m21_motor(a: &mut Ambiente, c: &mut Contas, s: &str) {
    let antes = a.log().len();
    let t1 = enviar(
        a,
        s,
        "Escreva os números de 1 a 80, um por linha, sem mais nada.",
    )
    .await;
    assert_eq!(t1["situacao"], "entregue_agora");
    let t2 = enviar(a, s, "Responda apenas: segundo").await;
    assert_eq!(
        t2["situacao"], "na_fila",
        "o segundo pedido não foi para a fila: {t2}"
    );
    assert_eq!(t2["posicao"], 1);
    let turno1 = t1["turno"].as_str().unwrap().to_owned();
    let f1 = fim_de(a, s, &turno1).await;
    c.fim(&f1);
    let ini2 = esperar_ev(a, 60 * S, "turno.inicio do segundo", |e| {
        e["nome"] == "turno.inicio"
            && e["sessao"] == s
            && e["dados"]["pedido"]["texto"] == "Responda apenas: segundo"
    })
    .await;
    let turno2 = ini2["turno"].as_str().unwrap().to_owned();
    let f2 = fim_de(a, s, &turno2).await;
    c.fim(&f2);
    assert!(
        f1["seq"].as_u64() < ini2["seq"].as_u64(),
        "o segundo turno começou antes do fim gravado do primeiro"
    );
    let log = a.log();
    let r = rastro(&log[antes..]);
    let prompts: Vec<(usize, String)> = r
        .iter()
        .enumerate()
        .filter(|(_, (sd, o, _))| sd == "->" && o == "session/prompt")
        .map(|(i, x)| (i, x.2.clone().unwrap()))
        .collect();
    assert_eq!(prompts.len(), 2, "{r:?}");
    let resp1 = r
        .iter()
        .position(|(sd, o, id)| {
            sd == "<-" && o == "resposta" && id.as_deref() == Some(prompts[0].1.as_str())
        })
        .expect("resposta do primeiro prompt");
    assert!(
        resp1 < prompts[1].0,
        "M-21: o motor mandou o segundo pedido ao agente com o primeiro rodando: {r:?}"
    );
}

/// M-21, fato do adaptador (sonda direta): ele aceita um segundo pedido com
/// o primeiro rodando.
async fn sonda_m21(sd: &mut Sonda, c: &mut Contas, a: &Ambiente, modelo: &str) -> String {
    sd.iniciar().await;
    let id = sd
        .pedir(
            "session/new",
            json!({"cwd": a.projeto, "mcpServers": [], "_meta": Sonda::meta()}),
        )
        .await;
    let r = sd.resposta(id, 60 * S).await;
    let sessao = r["result"]["sessionId"]
        .as_str()
        .expect("sessionId")
        .to_owned();
    c.fato(
        "sonda.modo_inicial",
        r["result"]["modes"]["currentModeId"].clone(),
    );
    let id = sd
        .pedir(
            "session/set_mode",
            json!({"sessionId": sessao, "modeId": "default"}),
        )
        .await;
    assert!(sd.resposta(id, 30 * S).await.get("error").is_none());
    let id = sd
        .pedir(
            "session/set_config_option",
            json!({"sessionId": sessao, "configId": "model", "value": modelo}),
        )
        .await;
    assert!(sd.resposta(id, 30 * S).await.get("error").is_none());
    contar_pedido("sonda M-21 primeiro");
    let p1 = sd
        .pedir("session/prompt", json!({"sessionId": sessao, "prompt": [{"type": "text", "text": "Escreva os números de 1 a 60, um por linha, sem mais nada."}]}))
        .await;
    // Espera o primeiro pedaço: o turno está rodando de certeza.
    sd.esperar(120 * S, "primeiro pedaço", |v| {
        v["method"] == "session/update"
            && v["params"]["update"]["sessionUpdate"] == "agent_message_chunk"
    })
    .await;
    contar_pedido("sonda M-21 segundo");
    let p2 = sd.pedir("session/prompt", json!({"sessionId": sessao, "prompt": [{"type": "text", "text": "Responda apenas: segundo"}]})).await;
    let mut ordem = Vec::new();
    let mut respostas = HashMap::new();
    while respostas.len() < 2 {
        let v = sd
            .esperar(180 * S, "respostas dos dois prompts", |v| {
                (v["id"] == p1 || v["id"] == p2) && v.get("method").is_none()
            })
            .await;
        let qual = if v["id"] == p1 { "primeiro" } else { "segundo" };
        ordem.push(qual);
        respostas.insert(qual, v);
    }
    c.pedidos_sonda += 2;
    c.tokens_sonda
        .push(tokens_da_resposta(&respostas["primeiro"]));
    c.tokens_sonda
        .push(tokens_da_resposta(&respostas["segundo"]));
    let fato = json!({
        "ordem_das_respostas": ordem,
        "primeiro": respostas["primeiro"].get("result").map(|r| r["stopReason"].clone()).or_else(|| respostas["primeiro"].get("error").cloned()),
        "segundo": respostas["segundo"].get("result").map(|r| r["stopReason"].clone()).or_else(|| respostas["segundo"].get("error").cloned()),
    });
    c.fato("M-21.adaptador", fato);
    assert!(
        respostas["segundo"].get("error").is_none(),
        "M-21: o adaptador recusou o segundo pedido com o primeiro rodando: {}",
        respostas["segundo"]
    );
    sessao
}

/// M-37, fato do adaptador (sonda direta): ao recarregar o histórico depois
/// de um turno interrompido, ele repassa a marca de interrupção como fala do
/// usuário.
async fn sonda_m37(
    a: &Ambiente,
    chave: &Segredo,
    cfg: &Path,
    sonda_home: &Path,
    c: &mut Contas,
    modelo: &str,
) {
    let mut sd = Sonda::subir(a, chave, cfg, sonda_home).await;
    sd.iniciar().await;
    let id = sd
        .pedir(
            "session/new",
            json!({"cwd": a.projeto, "mcpServers": [], "_meta": Sonda::meta()}),
        )
        .await;
    let r = sd.resposta(id, 60 * S).await;
    let sessao = r["result"]["sessionId"].as_str().unwrap().to_owned();
    let id = sd
        .pedir(
            "session/set_mode",
            json!({"sessionId": sessao, "modeId": "default"}),
        )
        .await;
    sd.resposta(id, 30 * S).await;
    let id = sd
        .pedir(
            "session/set_config_option",
            json!({"sessionId": sessao, "configId": "model", "value": modelo}),
        )
        .await;
    sd.resposta(id, 30 * S).await;
    contar_pedido("sonda M-37 (interrompido)");
    let p = sd
        .pedir("session/prompt", json!({"sessionId": sessao, "prompt": [{"type": "text", "text": "Escreva um poema de 40 versos sobre o mar."}]}))
        .await;
    sd.esperar(120 * S, "primeiro pedaço", |v| {
        v["method"] == "session/update"
            && v["params"]["update"]["sessionUpdate"] == "agent_message_chunk"
    })
    .await;
    sd.escrever(
        json!({"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": sessao}}),
    )
    .await;
    let r = sd.resposta(p, 60 * S).await;
    c.pedidos_sonda += 1;
    c.tokens_sonda.push(tokens_da_resposta(&r));
    let parada = r["result"]["stopReason"].clone();
    // Dá tempo de o agente gravar o histórico e derruba o processo.
    tokio::time::sleep(3 * S).await;
    sd.matar();
    drop(sd);
    let mut sd = Sonda::subir(a, chave, cfg, sonda_home).await;
    sd.iniciar().await;
    let id = sd.pedir("session/load", json!({"sessionId": sessao, "cwd": a.projeto, "mcpServers": [], "_meta": Sonda::meta()})).await;
    let r = sd.resposta(id, 60 * S).await;
    assert!(r.get("error").is_none(), "session/load falhou: {r}");
    let usuario: Vec<String> = sd
        .todas
        .iter()
        .filter(|v| {
            v["method"] == "session/update"
                && v["params"]["update"]["sessionUpdate"] == "user_message_chunk"
        })
        .map(|v| {
            v["params"]["update"]["content"]["text"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        })
        .collect();
    let marca: Vec<&String> = usuario
        .iter()
        .filter(|t| t.to_lowercase().contains("interrupt"))
        .collect();
    c.fato("M-37.adaptador", json!({"parada": parada, "falas_do_usuario_na_reproducao": usuario, "marca_como_usuario": !marca.is_empty()}));
    assert!(
        !marca.is_empty(),
        "M-37: a reprodução do histórico não trouxe a marca de interrupção como fala do usuário"
    );
}

/// M-27: pedido de permissão sem resposta não vence do lado do agente; o
/// prazo do motor resolve, negando.
async fn cenario_m27(a: &mut Ambiente, c: &mut Contas, modelo: &str) {
    let r = abrir_claude(a, json!({"modelo": modelo})).await;
    let s = r["sessao"].as_str().unwrap().to_owned();
    let t = enviar(a, &s, "Use a ferramenta Write para criar o arquivo espera.txt contendo apenas: x. Se for negado, pare sem tentar de novo.").await;
    let turno = t["turno"].as_str().unwrap().to_owned();
    let p = esperar_ev(a, 120 * S, "permissao.pedida", |e| {
        e["nome"] == "permissao.pedida" && e["sessao"] == s && e["turno"] == turno
    })
    .await;
    let pedido = p["dados"]["pedido"].clone();
    let t0 = Instant::now();
    // 60 s sem resposta: o agente não desiste, os processos ficam de pé.
    while t0.elapsed() < 60 * S {
        let evs = a.eventos_de(&s);
        assert!(
            !evs.iter()
                .any(|e| e["nome"] == "turno.fim" && e["turno"] == turno),
            "M-27: o turno acabou antes do prazo do motor"
        );
        assert!(
            !evs.iter()
                .any(|e| e["nome"] == "permissao.encerrada" && e["dados"]["pedido"] == pedido),
            "M-27: o pedido foi encerrado antes do prazo do motor"
        );
        tokio::time::sleep(2 * S).await;
    }
    let vivos = processos_da_sessao_do_motor(&s).len();
    assert!(vivos >= 1, "os processos da sessão caíram durante a espera");
    let enc = esperar_ev(a, 30 * S, "permissao.encerrada vencida", |e| {
        e["nome"] == "permissao.encerrada" && e["dados"]["pedido"] == pedido
    })
    .await;
    let espera = t0.elapsed().as_secs();
    assert_eq!(enc["dados"]["motivo"], "vencida");
    assert_eq!(enc["dados"]["tipo_opcao"], "negar_uma_vez", "{enc}");
    // Se o agente pedir de novo depois da negação, o teste nega na hora.
    let (outros, fim) = atender_ate_o_fim(a, &s, &turno, "negar_uma_vez", &[&pedido]).await;
    c.fim(&fim);
    c.fato("M-27", json!({"segundos_ate_vencer": espera, "processos_de_pe_aos_60s": vivos, "pedidos_depois": outros.len(), "fim": fim["dados"]["motivo"]}));
    assert!(
        !a.projeto.join("espera.txt").exists(),
        "o arquivo foi criado sem permissão"
    );
}

/// M-37 pelo motor: turno interrompido, motor reiniciado (a sessão dorme e
/// é reaberta no agente); nada da reprodução vira fala de ninguém.
async fn cenario_m37_motor(a: &mut Ambiente, c: &mut Contas, modelo: &str) {
    let r = abrir_claude(a, json!({"modelo": modelo})).await;
    let s = r["sessao"].as_str().unwrap().to_owned();
    let t = enviar(a, &s, "Escreva um poema de 40 versos sobre o mar.").await;
    let turno = t["turno"].as_str().unwrap().to_owned();
    esperar_ev(a, 120 * S, "primeiro pedaço", |e| {
        e["nome"] == "mensagem.pedaco" && e["sessao"] == s && e["turno"] == turno
    })
    .await;
    let p = a.cmd("sessao.parar", json!({"sessao": s})).await;
    assert_eq!(p["resultado"]["situacao"], "cancelado", "{p}");
    let fim = fim_de(a, &s, &turno).await;
    c.fim(&fim);
    assert_eq!(fim["dados"]["motivo"], "cancelado");
    tokio::time::sleep(3 * S).await;
    let n_antes = a.eventos_de(&s).len();
    let log_antes = a.log().len();
    a.matar_motor().await;
    a.subir().await;
    let t = enviar(a, &s, "Responda apenas: voltei").await;
    if t["situacao"] == "na_fila" {
        let r = a.cmd("fila.soltar", json!({"sessao": s})).await;
        assert_eq!(r["ok"], true, "{r}");
    }
    let ini = esperar_ev(a, 120 * S, "turno depois do reinício", |e| {
        e["nome"] == "turno.inicio"
            && e["sessao"] == s
            && e["dados"]["pedido"]["texto"] == "Responda apenas: voltei"
    })
    .await;
    let turno2 = ini["turno"].as_str().unwrap().to_owned();
    let fim2 = fim_de(a, &s, &turno2).await;
    c.fim(&fim2);
    let depois: Vec<Value> = a.eventos_de(&s).into_iter().skip(n_antes).collect();
    let marca = |e: &Value| {
        e["nome"] == "mensagem.pedaco"
            && e["dados"]["texto"]
                .as_str()
                .is_some_and(|t| t.to_lowercase().contains("interrupt"))
    };
    assert!(
        !depois.iter().any(marca),
        "M-37: a marca de interrupção virou fala no evento"
    );
    // Nenhum pedaço fora de um turno do motor (a reprodução não vira evento).
    assert!(
        depois
            .iter()
            .filter(|e| e["nome"] == "mensagem.pedaco")
            .all(|e| e["turno"] == turno2.as_str()),
        "pedaço fora do turno depois do reinício"
    );
    let h = a.ler("sessao.historico", json!({"sessao": s})).await;
    let evs = h["resultado"]["eventos"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        !evs.iter().any(marca),
        "M-37: a marca de interrupção está no histórico como fala"
    );
    let log = a.log();
    let reabriu = rastro(&log[log_antes..])
        .iter()
        .find(|(sd, o, _)| sd == "->" && (o == "session/resume" || o == "session/load"))
        .map(|x| x.1.clone());
    let descartadas = log[log_antes..]
        .lines()
        .find(|l| l.contains("reprodução do histórico descartadas"))
        .map(str::to_owned);
    c.fato(
        "M-37.motor",
        json!({"reaberta_por": reabriu, "descarte": descartadas, "eventos_depois": depois.len()}),
    );
}

// ------------------------------------------------------------ vazamento

/// Arquivos sob `raiz` (fora de `pular`) que contêm a chave inteira ou um
/// trecho de 20 caracteres seguidos dela. Devolve só os caminhos.
fn procurar_chave(chave: &[u8], raiz: &Path, pular: &[PathBuf]) -> Vec<(PathBuf, &'static str)> {
    let mut achados = Vec::new();
    let mut pilha = vec![raiz.to_path_buf()];
    while let Some(p) = pilha.pop() {
        if pular.iter().any(|x| p.starts_with(x)) {
            continue;
        }
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if m.is_dir() {
            if let Ok(d) = std::fs::read_dir(&p) {
                pilha.extend(d.flatten().map(|e| e.path()));
            }
        } else if m.is_file()
            && let Ok(b) = std::fs::read(&p)
            && let Some(t) = contem(&b, chave)
        {
            achados.push((p, t));
        }
    }
    achados
}

fn contem(b: &[u8], chave: &[u8]) -> Option<&'static str> {
    if b.windows(chave.len()).any(|w| w == chave) {
        return Some("chave inteira");
    }
    const T: usize = 20;
    if chave.len() > T {
        for i in 0..=chave.len() - T {
            let pedaco = &chave[i..i + T];
            if b.windows(T).any(|w| w == pedaco) {
                return Some("trecho de 20 caracteres");
            }
        }
    }
    None
}

/// Todos os objetos de todos os commits do repositório (commits, árvores e
/// arquivos), lidos pelo `git cat-file --batch`.
fn procurar_no_git(chave: &[u8]) -> Vec<String> {
    use std::io::{BufRead, Read, Write};
    let raiz = env!("CARGO_MANIFEST_DIR");
    let lista = std::process::Command::new("git")
        .args(["rev-list", "--all", "--objects"])
        .current_dir(raiz)
        .output()
        .expect("git rev-list");
    assert!(lista.status.success());
    let ids: Vec<String> = String::from_utf8_lossy(&lista.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
        .collect();
    assert!(!ids.is_empty());
    let mut f = std::process::Command::new("git")
        .args(["cat-file", "--batch"])
        .current_dir(raiz)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut entrada = f.stdin.take().unwrap();
    let ids2 = ids.clone();
    let escritor = std::thread::spawn(move || {
        for id in ids2 {
            let _ = writeln!(entrada, "{id}");
        }
    });
    let mut saida = std::io::BufReader::new(f.stdout.take().unwrap());
    let mut achados = Vec::new();
    for _ in 0..ids.len() {
        let mut cab = String::new();
        saida.read_line(&mut cab).unwrap();
        let partes: Vec<&str> = cab.split_whitespace().collect();
        let tam: usize = partes.get(2).and_then(|x| x.parse().ok()).unwrap_or(0);
        let mut b = vec![0u8; tam + 1];
        saida.read_exact(&mut b).unwrap();
        if contem(&b, chave).is_some() {
            achados.push(partes.first().unwrap_or(&"?").to_string());
        }
    }
    escritor.join().unwrap();
    let _ = f.wait();
    eprintln!("real: {} objetos do git conferidos", ids.len());
    achados
}

/// Varredura final: target/tmp, /canal/saida e o histórico do git.
fn varrer_tudo(chave: &Segredo) {
    let k = chave.expor().as_bytes();
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let a = procurar_chave(k, tmp, &[]);
    assert!(a.is_empty(), "a chave apareceu em target/tmp: {a:?}");
    let saida = Path::new("/canal/saida");
    if saida.exists() {
        let a = procurar_chave(k, saida, &[]);
        assert!(a.is_empty(), "a chave apareceu em /canal/saida: {a:?}");
    }
    let g = procurar_no_git(k);
    assert!(
        g.is_empty(),
        "a chave apareceu no histórico do git, objetos: {g:?}"
    );
    // A árvore de trabalho também (o que ainda não foi commitado).
    let raiz = Path::new(env!("CARGO_MANIFEST_DIR"));
    let a = procurar_chave(k, raiz, &[raiz.join("target"), raiz.join(".git")]);
    assert!(
        a.is_empty(),
        "a chave apareceu na árvore de trabalho: {a:?}"
    );
}

/// Esconde a chave de qualquer mensagem de pânico (defesa a mais: as
/// mensagens deste arquivo nunca formatam a chave).
fn gancho_de_panico(chave: &Segredo) {
    let k = chave.expor().to_owned();
    let padrao = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = info.to_string();
        if msg.contains(&k) {
            eprintln!("pânico com a chave na mensagem (mensagem suprimida)");
        } else {
            padrao(info);
        }
    }));
}

// ------------------------------------------------------------ o grupo

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_claude() {
    if !ligado() {
        return;
    }
    let chave = ler_chave();
    gancho_de_panico(&chave);
    if std::env::var("MOTOR_TESTE_SO_VARREDURA").as_deref() == Ok("1") {
        varrer_tudo(&chave);
        eprintln!("real: varredura sem vazamento");
        return;
    }
    let inicio = Instant::now();
    let limpeza = Limpeza {
        raiz: Path::new(env!("CARGO_TARGET_TMPDIR")).join("aceite-real"),
    };
    let mut a = ambiente(&chave).await;
    let sonda_cfg = a.dir.join("sonda-config");
    let sonda_home = a.dir.join("sonda-home");
    for p in [&sonda_cfg, &sonda_home] {
        std::fs::create_dir_all(p).unwrap();
        std::fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    }
    let dados = pasta_dados(&a);
    let pasta_perfil = dados.join("perfis").join(PERFIL);
    let pasta_credenciais = dados.join("segredos");
    let _ = &dados;
    assert!(
        pasta_perfil.join("config").is_dir(),
        "pasta de configuração do perfil (M-44)"
    );
    let mut c = Contas::default();

    // 1. Teste 18 e M-18.
    let s1 = cenario_t18_e_m18(&mut a, &mut c).await;
    let modelo = c.fatos["modelo_mais_barato"]["valor"]
        .as_str()
        .unwrap()
        .to_owned();
    // 2. Permissão de verdade.
    let s2 = cenario_permissao(&mut a, &mut c, &modelo).await;
    // 3. (M-18 ficou no 1.) 4. M-21: motor e sonda direta.
    cenario_m21_motor(&mut a, &mut c, &s2).await;
    {
        let mut sd = Sonda::subir(&a, &chave, &sonda_cfg, &sonda_home).await;
        sonda_m21(&mut sd, &mut c, &a, &modelo).await;
    }
    // 5. M-27.
    cenario_m27(&mut a, &mut c, &modelo).await;
    // 6. M-37: sonda direta e motor.
    sonda_m37(&a, &chave, &sonda_cfg, &sonda_home, &mut c, &modelo).await;
    cenario_m37_motor(&mut a, &mut c, &modelo).await;
    let _ = s1;

    c.uso(&a);
    // Chamadas à API, contadas pelas mensagens do assistente no histórico
    // que o próprio agente grava na pasta do perfil (cada uma é uma resposta
    // da API), com os tokens de cada uma. Só leitura, só pelo teste.
    let chamadas = contar_chamadas(&[pasta_perfil.join("config"), sonda_cfg.clone()]);
    a.matar_motor().await;
    tokio::time::sleep(2 * S).await;

    // Teste 11 estendido, antes de apagar: registro do motor, armazenamento
    // local (eventos, fila, comandos), pasta do perfil (M-44), sondas.
    let k = chave.expor().as_bytes();
    let achados = procurar_chave(k, &a.dir, std::slice::from_ref(&pasta_credenciais));
    assert!(
        achados.is_empty(),
        "a chave apareceu fora do armazenamento de credenciais: {achados:?}"
    );
    // O armazenamento de credenciais guarda a chave, e só ele (0600).
    let arq = pasta_credenciais.join(format!("perfil-{PERFIL}.chave"));
    let modo =
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&arq).unwrap().permissions())
            & 0o777;
    assert_eq!(modo, 0o600);
    // Nada de registro de depuração na pasta do perfil.
    let depuracao: Vec<PathBuf> = arquivos(&pasta_perfil)
        .into_iter()
        .filter(|p| p.to_string_lossy().to_lowercase().contains("debug"))
        .collect();
    c.fato(
        "pasta_do_perfil.arquivos_de_depuracao",
        json!(
            depuracao
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
        ),
    );
    assert!(
        depuracao.is_empty(),
        "registro de depuração do agente na pasta do perfil: {depuracao:?}"
    );

    let resumo = json!({
        "pedidos_ao_claude": PEDIDOS.load(Ordering::SeqCst),
        "teto_de_pedidos": TETO_PEDIDOS,
        "turnos_pelo_motor": c.turnos_motor,
        "pedidos_das_sondas": c.pedidos_sonda,
        "tokens_informados_nos_turnos_do_motor": c.tokens_turnos,
        "tokens_informados_nas_sondas": c.tokens_sonda,
        "custo_informado_por_sessao": c.custo_por_sessao,
        "moeda": c.moeda,
        "chamadas_a_api": chamadas,
        "fatos": c.fatos,
        "duracao_s": inicio.elapsed().as_secs(),
    });
    let destino = Path::new(env!("CARGO_TARGET_TMPDIR")).join("real-resumo.json");
    std::fs::write(&destino, serde_json::to_string_pretty(&resumo).unwrap()).unwrap();
    let _ = std::fs::copy(
        &a.log_motor,
        Path::new(env!("CARGO_TARGET_TMPDIR")).join("real-motor.log"),
    );
    eprintln!("real: resumo em {}", destino.display());

    // Apaga a pasta do perfil e a do armazenamento, e confere o resto.
    drop(a);
    drop(limpeza);
    assert!(!pasta_perfil.exists() && !pasta_credenciais.exists());
    varrer_tudo(&chave);
    eprintln!(
        "real: sem vazamento da chave; {} pedidos ao Claude",
        PEDIDOS.load(Ordering::SeqCst)
    );
}

fn arquivos(raiz: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    let mut pilha = vec![raiz.to_path_buf()];
    while let Some(p) = pilha.pop() {
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if m.is_dir() {
            if let Ok(d) = std::fs::read_dir(&p) {
                pilha.extend(d.flatten().map(|e| e.path()));
            }
        } else {
            v.push(p);
        }
    }
    v
}

/// Respostas da API registradas pelo agente (`type: assistant`, uma por
/// `message.id`), com a soma dos tokens que ele anotou.
fn contar_chamadas(pastas: &[PathBuf]) -> Value {
    let mut por_id: BTreeMap<String, Value> = BTreeMap::new();
    let mut modelos: BTreeMap<String, u64> = BTreeMap::new();
    for p in pastas.iter().flat_map(|p| arquivos(p)) {
        if p.extension().is_none_or(|e| e != "jsonl") {
            continue;
        }
        for l in std::fs::read_to_string(&p).unwrap_or_default().lines() {
            let Ok(v) = serde_json::from_str::<Value>(l) else {
                continue;
            };
            if v["type"] != "assistant" {
                continue;
            }
            if let Some(id) = v["message"]["id"].as_str() {
                por_id.insert(id.to_owned(), v["message"].clone());
            }
        }
    }
    let mut soma: BTreeMap<&str, u64> = BTreeMap::new();
    for m in por_id.values() {
        *modelos
            .entry(m["model"].as_str().unwrap_or("?").to_owned())
            .or_insert(0) += 1;
        for k in [
            "input_tokens",
            "output_tokens",
            "cache_creation_input_tokens",
            "cache_read_input_tokens",
        ] {
            *soma.entry(k).or_insert(0) += m["usage"][k].as_u64().unwrap_or(0);
        }
    }
    json!({"respostas_da_api": por_id.len(), "por_modelo": modelos, "tokens": soma})
}
