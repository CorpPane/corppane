//! Agente falso para os testes de aceite (docs/plano-de-testes.md, seção 2).
//!
//! Fala ACP v1 por stdio escrevendo e lendo as linhas JSON-RPC à mão, para
//! poder violar o protocolo de propósito (seguir depois de negação, trocar
//! de modo sem pedir, ignorar cancelamento). Não usa conta nenhuma.
//!
//! - `AGENTE_FALSO_ROTEIRO`: roteiro TOML (opcional).
//! - `AGENTE_FALSO_REGISTRO`: arquivo JSONL onde anota tudo, com hora e PID.
//!
//! Binário só de teste: não entra no executável `motor`.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Digest;

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
struct Roteiro {
    versao: Option<String>,
    modo_inicial: Option<String>,
    recusar_set_mode: bool,
    ignorar_cancelamento: bool,
    variavel_credencial: Option<String>,
    marca_interrupcao_no_historico: bool,
    /// Responde erro a `session/set_config_option`.
    recusar_set_config: bool,
    /// Ao trocar de modelo, o agente muda o próprio modo para este (para o
    /// teste do M-78 com troca de modelo).
    modo_apos_trocar_modelo: Option<String>,
    /// P-22: escolhido "permitir sempre" num pedido de escrita, o agente
    /// passa a este modo e o anuncia, como o adaptador do Claude faz.
    modo_apos_permitir_sempre: Option<String>,
    /// Sem `configOptions` (agente que não oferece escolher modelo).
    sem_opcoes_config: bool,
    /// Não anuncia `session/resume` (o motor reabre com `session/load`).
    sem_resume: bool,
    /// Não anuncia `loadSession` (junto com `sem_resume`, agente sem retomada nativa).
    sem_load: bool,
    /// Continua vivo depois de a entrada padrão fechar (agente que não
    /// percebe a morte do cliente).
    ficar_apos_eof: bool,
    /// Login no próprio agente (M-40, entrega 9): o agente anuncia um método
    /// de login e responde `auth_required` (-32000) a `session/new` enquanto
    /// não houver `login-falso` na pasta de configuração (`FALSO_CONFIG_DIR`).
    /// O agente só confere se o arquivo existe (`stat`); não abre nada.
    exige_login: bool,
    /// Lote 2: o `initialize` não traz `agentInfo`; a versão vai em
    /// `_meta.agentVersion` (como o Grok 1.0.92 faz).
    sem_agent_info: bool,
    /// Lote 2: a sessão não anuncia `modes`; o modo fica só na opção de
    /// configuração de categoria `mode` (como o OpenCode 1.19.6 faz).
    modos_por_opcao: bool,
    /// Lote 2: nem `modes` nem opção de modo (o modo é o da linha de comando).
    sem_modos: bool,
    /// Auditoria do Lote 2: aplica o `session/set_config_option`, mas
    /// responde sem `configOptions` (o cliente não vê se mudou).
    set_config_sem_opcoes: bool,
    /// TC10-27: atraso artificial (ms) em `initialize` para provar serialização
    /// de partida por perfil (e para testar estouro de `perfil.partida_ocupada`).
    atraso_inicio_ms: u64,
    /// TC10-05: se definido, cria um arquivo dentro de `FALSO_CONFIG_DIR` ao
    /// iniciar para verificar `umask 077` no modo resultante.
    criar_arquivo_config: Option<String>,
    /// B2/B3 (N2d): versão de protocolo anunciada em `initialize` (padrão 1).
    protocolo: Option<u32>,
    /// B2/B3 (N2d): nome do agente anunciado em `agentInfo.name`.
    nome_agente: Option<String>,
    /// B2/B3 (N2d): lista customizada de modelos em `configOptions` (com `grupo_nativo` opcional).
    opcoes_modelos: Vec<ModeloFalso>,
    /// B2/B3 (N2d): lista customizada de modos em `availableModes`.
    modos_custom: Vec<ModoFalso>,
    /// B2/B3 (TC12-08): textos emitidos durante `session/load` / `session/resume` como replay.
    replay_no_load: Vec<String>,
    /// B2/B3 (TC12-04/20): caminho relativo do arquivo de login exigido (sob `HOME` ou `FALSO_CONFIG_DIR`).
    exige_login_arquivo: Option<String>,
    /// B2/B3 (TC12-04): simula vazamento de credencial do cofre do SO (trata perfil vazio como logado).
    vazar_login_fora_da_pasta: bool,
    /// B3 (TC12-17): payload JSON devolvido por `--print /usage --output-format json`.
    uso_json: Option<String>,
    /// B3 (TC12-17): força erro na consulta `/usage`.
    uso_erro: bool,
    /// B2 (TC12-12/13): ferramenta em fundo ignora `session/cancel`.
    ignorar_cancelamento_fundo: bool,
    /// Anuncia `_meta.steering.supported = true` no `initialize` e aceita `_session/steering`.
    suporta_steering: bool,
    /// Força `_session/steering` a devolver `outcome: "promptRequired"` (como quando o turno
    /// ativo terminou antes do steering chegar).
    steering_prompt_required: bool,
    /// Simula ACP v1 `promptQueueing` real (como `claude-agent-acp`): um 2º `session/prompt`
    /// com turno rodando entra na fila interna e só responde ao fim do 2º turno (não imediato).
    prompt_enfileira_no_agente: bool,
    passo: Vec<Passo>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
struct ModeloFalso {
    valor: String,
    nome: String,
    descricao: Option<String>,
    grupo_nativo: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
struct ModoFalso {
    id: String,
    nome: String,
    descricao: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
struct Passo {
    quando: Option<String>,
    acoes: Vec<Acao>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case")]
enum Acao {
    Texto {
        #[serde(default = "um")]
        pedacos: u32,
        #[serde(default)]
        intervalo_ms: u64,
        #[serde(default)]
        texto: Option<String>,
    },
    Raciocinio {
        #[serde(default = "um")]
        pedacos: u32,
    },
    Esperar {
        ms: u64,
    },
    /// Espera o arquivo aparecer: o teste solta o turno quando precisa, em vez
    /// de depender de uma janela fixa de tempo. Cancela como `esperar`.
    EsperarArquivo {
        caminho: String,
        #[serde(default = "ate_padrao")]
        ate_ms: u64,
    },
    EditarArquivo {
        caminho: String,
        conteudo: String,
        #[serde(default = "verdade")]
        pedir: bool,
        #[serde(default)]
        mesmo_negado: bool,
        /// Espera antes de avançar uma chamada negada (`mesmo_negado`).
        #[serde(default)]
        atraso_ms: u64,
        #[serde(default)]
        opcao_estranha: bool,
    },
    PedirPermissao {
        #[serde(default = "titulo_padrao")]
        titulo: String,
        #[serde(default = "tipo_padrao")]
        tipo_ferramenta: String,
        #[serde(default)]
        bruto: Option<String>,
    },
    TrocarModo {
        para: String,
        #[serde(default)]
        com_pedido: bool,
    },
    EcoarCredencial,
    ChamarMcp {
        servidor: String,
        ferramenta: String,
        #[serde(default)]
        argumentos: Option<toml::Value>,
        /// Uma ponte por servidor, aberta na primeira chamada e usada em todos
        /// os turnos, como faz o agente de verdade. Sem isto, cada chamada sobe
        /// e encerra a sua.
        #[serde(default)]
        persistente: bool,
    },
    Uso {
        usado: u64,
        janela: u64,
        #[serde(default)]
        modelo: Option<String>,
    },
    Titulo {
        titulo: String,
    },
    /// CONV-50: emite chamada com payload estruturado `pergunta_formulario`.
    PedirPergunta {
        pergunta: String,
        titulo: String,
        tipo_pergunta: String,
        #[serde(default)]
        descricao: Option<String>,
        #[serde(default)]
        opcoes: Vec<toml::Value>,
        #[serde(default)]
        prazo_ms: Option<u64>,
    },
    /// CONV-90: agenda emissão espontânea após o `stopReason` do turno.
    EspontaneoAposFim {
        #[serde(default)]
        atraso_ms: u64,
        texto: String,
    },
    /// REC-23 / CONV-30: ecoa variáveis de ambiente (sem vazar segredo) para o teste.
    EcoarAmbiente {
        variaveis: Vec<String>,
    },
    /// B2 (TC12-11/12/13/21): inicia `tool_call` `in_progress`, devolve `end_turn` cedo
    /// e prossegue o trabalho em segundo plano após o retorno do RPC.
    FundoAposEndTurn {
        #[serde(default)]
        chamada_id: Option<String>,
        #[serde(default)]
        titulo: Option<String>,
        #[serde(default)]
        tipo_ferramenta: Option<String>,
        #[serde(default)]
        atraso_ms: u64,
        #[serde(default)]
        esperar_arquivo: Option<String>,
        #[serde(default = "ate_padrao")]
        ate_ms: u64,
        #[serde(default)]
        texto_pos: Option<String>,
        #[serde(default)]
        uso_pos: Option<u64>,
        #[serde(default)]
        janela_pos: Option<u64>,
        #[serde(default)]
        atraso_pos_ms: u64,
        #[serde(default)]
        segundo_texto_pos: Option<String>,
        #[serde(default)]
        segundo_atraso_ms: u64,
        #[serde(default)]
        ignorar_cancelamento_fundo: bool,
        #[serde(default)]
        permanecer_aberto: bool,
    },
    /// B2 (TC12-09/14): gera `vezes` rajadas espontâneas após o fim do turno.
    EspontaneoLaco {
        #[serde(default)]
        atraso_ms: u64,
        #[serde(default)]
        intervalo_ms: u64,
        #[serde(default = "um")]
        vezes: u32,
        #[serde(default)]
        texto: Option<String>,
        #[serde(default)]
        com_uso: bool,
    },
    /// B2/B3 (TC12-03/10/19): grava texto no arquivo passado por `--cli_log_file` / `--log-file`.
    EscreverLogPrivado {
        conteudo: String,
        #[serde(default = "um")]
        repetir: u32,
    },
    /// B3 (TC12-16/18/19): devolve erro JSON-RPC customizado como resposta de `session/prompt`.
    ErroRpc {
        codigo: i64,
        mensagem: String,
        #[serde(default)]
        dados_json: Option<String>,
    },
    /// B2 (TC12-11): inclui bloco `usage` no resultado de `session/prompt`.
    UsoPrompt {
        entrada: u64,
        saida: u64,
        total: u64,
    },
    /// B2 (TC12-14): envia `tool_call_update` terminal isolado após `end_turn`.
    ToolCallTerminalAposFim {
        chamada_id: String,
        #[serde(default)]
        atraso_ms: u64,
        #[serde(default)]
        estado: Option<String>,
    },
    Morrer,
    Fim {
        motivo: String,
    },
}

fn um() -> u32 {
    1
}
fn ate_padrao() -> u64 {
    60_000
}
fn verdade() -> bool {
    true
}
fn titulo_padrao() -> String {
    "Ferramenta".into()
}
fn tipo_padrao() -> String {
    "execute".into()
}

fn agora_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

struct Registro {
    arquivo: Option<Mutex<std::fs::File>>,
}

impl Registro {
    fn anotar(&self, tipo: &str, dados: Value) {
        if let Some(f) = &self.arquivo {
            let linha =
                json!({"t": agora_ms(), "pid": std::process::id(), "tipo": tipo, "dados": dados})
                    .to_string();
            let mut f = f.lock().unwrap();
            let _ = f.write_all(format!("{linha}\n").as_bytes());
        }
    }
}

struct Saida {
    reg: Arc<Registro>,
    out: Mutex<std::io::Stdout>,
}

impl Saida {
    fn mandar(&self, v: &Value) {
        self.reg.anotar("enviado", v.clone());
        let mut o = self.out.lock().unwrap();
        let _ = o.write_all(format!("{v}\n").as_bytes());
        let _ = o.flush();
    }
    fn bruto(&self, linha: &str) {
        self.reg.anotar("enviado_bruto", json!(linha));
        let mut o = self.out.lock().unwrap();
        let _ = o.write_all(format!("{linha}\n").as_bytes());
        let _ = o.flush();
    }
}

struct Estado {
    modo: String,
    modelo: String,
    esforco: String,
    sessao: String,
    cwd: String,
    mcp: Vec<Value>,
    turno_rodando: bool,
    fila: VecDeque<Value>,
    pendentes: HashMap<String, Sender<Value>>,
}

/// Ponte que fica aberta entre os turnos (`persistente`).
struct PonteAberta {
    filho: Child,
    entrada: ChildStdin,
    saida: BufReader<ChildStdout>,
    id: u64,
}

impl PonteAberta {
    /// Manda um pedido e espera a resposta dele. O que chegar sem ser essa
    /// resposta vai para `estranhas`: a ponte não pode inventar mensagem.
    fn pedir(&mut self, metodo: &str, params: Value, estranhas: &mut Vec<Value>) -> Value {
        self.id += 1;
        let m = json!({"jsonrpc": "2.0", "id": self.id, "method": metodo, "params": params});
        if !self.mandar(&m) {
            return json!({"erro": "ponte fechou"});
        }
        loop {
            let mut l = String::new();
            if self.saida.read_line(&mut l).unwrap_or(0) == 0 {
                return json!({"erro": "ponte fechou"});
            }
            let v: Value =
                serde_json::from_str(&l).unwrap_or(json!({"erro": "resposta inválida"}));
            if v["id"] == self.id {
                return v;
            }
            estranhas.push(v);
        }
    }

    fn mandar(&mut self, m: &Value) -> bool {
        self.entrada
            .write_all(format!("{m}\n").as_bytes())
            .and_then(|()| self.entrada.flush())
            .is_ok()
    }
}

struct Agente {
    rot: Roteiro,
    saida: Arc<Saida>,
    est: Mutex<Estado>,
    pontes: Mutex<HashMap<String, PonteAberta>>,
    cancelado: AtomicBool,
    cancelado_fundo: AtomicBool,
    log_privado: Option<std::path::PathBuf>,
    proximo_id: AtomicU64,
    pedaco_n: AtomicU64,
}

/// `configOptions` do ACP (opções de configuração de sessão).
fn opcoes_config(e: &Estado, rot: &Roteiro) -> Value {
    let modelos_val = if rot.opcoes_modelos.is_empty() {
        json!([
            {"value": "padrao", "name": "Padrão"},
            {"value": "barato", "name": "Barato", "description": "o mais barato"},
            {"value": "caro", "name": "Caro"}
        ])
    } else {
        Value::Array(
            rot.opcoes_modelos
                .iter()
                .map(|m| {
                    let mut o = json!({"value": m.valor, "name": m.nome});
                    if let Some(d) = &m.descricao {
                        o["description"] = json!(d);
                    }
                    if let Some(g) = &m.grupo_nativo {
                        o["quotaGroup"] = json!(g);
                    }
                    o
                })
                .collect(),
        )
    };
    let modos_val = if rot.modos_custom.is_empty() {
        json!([
            {"value": "ask", "name": "Pergunta sempre"},
            {"value": "edits", "name": "Aceita edições"},
            {"value": "yolo", "name": "Sem permissão"}
        ])
    } else {
        Value::Array(
            rot.modos_custom
                .iter()
                .map(|m| {
                    let mut o = json!({"value": m.id, "name": m.nome});
                    if let Some(d) = &m.descricao {
                        o["description"] = json!(d);
                    }
                    o
                })
                .collect(),
        )
    };
    json!([
        {"id": "model", "name": "Modelo", "category": "model", "type": "select", "currentValue": e.modelo,
         "options": modelos_val},
        {"id": "effort", "name": "Esforço", "category": "thought_level", "type": "select", "currentValue": e.esforco,
         "options": [{"group": "todos", "name": "Todos", "options": [{"value": "baixo", "name": "Baixo"}, {"value": "alto", "name": "Alto"}]}]},
        {"id": "mode", "name": "Modo", "category": "mode", "type": "select", "currentValue": e.modo,
         "options": modos_val}
    ])
}

fn modos(rot: &Roteiro) -> Value {
    if rot.modos_custom.is_empty() {
        json!([
            {"id": "ask", "name": "Pergunta sempre", "description": "pede permissão"},
            {"id": "edits", "name": "Aceita edições"},
            {"id": "yolo", "name": "Sem permissão"},
        ])
    } else {
        Value::Array(
            rot.modos_custom
                .iter()
                .map(|m| {
                    let mut o = json!({"id": m.id, "name": m.nome});
                    if let Some(d) = &m.descricao {
                        o["description"] = json!(d);
                    }
                    o
                })
                .collect(),
        )
    }
}

impl Agente {
    /// As opções de configuração que este roteiro anuncia (sem a de modo
    /// quando o agente não tem modo nenhum pelo ACP).
    fn opcoes_da_sessao(&self, e: &Estado) -> Value {
        let mut v = opcoes_config(e, &self.rot);
        if self.rot.sem_modos
            && let Some(a) = v.as_array_mut()
        {
            a.retain(|o| o["category"] != "mode");
        }
        v
    }

    fn tem_login(&self) -> bool {
        if self.rot.vazar_login_fora_da_pasta {
            return true;
        }
        if let Some(rel) = &self.rot.exige_login_arquivo {
            if let Some(d) = std::env::var_os("HOME")
                && std::path::Path::new(&d).join(rel).exists()
            {
                return true;
            }
            if let Some(d) = std::env::var_os("FALSO_CONFIG_DIR")
                && std::path::Path::new(&d).join(rel).exists()
            {
                return true;
            }
            return false;
        }
        std::env::var_os("FALSO_CONFIG_DIR")
            .is_some_and(|d| std::path::Path::new(&d).join("login-falso").exists())
    }

    fn escrever_log_privado(&self, conteudo: &str, repetir: u32) {
        let Some(cam) = &self.log_privado else {
            return;
        };
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(cam)
        {
            for _ in 0..repetir.max(1) {
                let _ = f.write_all(conteudo.as_bytes());
                if !conteudo.ends_with('\n') {
                    let _ = f.write_all(b"\n");
                }
            }
            let _ = f.flush();
        }
    }

    fn erro_com_dados(&self, id: &Value, codigo: i64, msg: &str, dados: Option<Value>) {
        let mut e = json!({"code": codigo, "message": msg});
        if let Some(d) = dados {
            e["data"] = d;
        }
        self.saida
            .mandar(&json!({"jsonrpc": "2.0", "id": id, "error": e}));
    }

    fn atualizar(&self, u: Value) {
        let s = self.est.lock().unwrap().sessao.clone();
        self.saida.mandar(&json!({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": s, "update": u}}));
    }

    fn responder(&self, id: &Value, r: Value) {
        self.saida
            .mandar(&json!({"jsonrpc": "2.0", "id": id, "result": r}));
    }

    fn erro(&self, id: &Value, codigo: i64, msg: &str) {
        self.saida.mandar(
            &json!({"jsonrpc": "2.0", "id": id, "error": {"code": codigo, "message": msg}}),
        );
    }

    /// Espera até `ms`, saindo antes se o turno for cancelado (salvo se o
    /// roteiro manda ignorar o cancelamento).
    fn esperar(&self, ms: u64) -> bool {
        let fim = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < fim {
            if self.cancelou() {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5).min(fim - Instant::now()));
        }
        !self.cancelou()
    }

    fn cancelou(&self) -> bool {
        self.cancelado.load(Ordering::SeqCst) && !self.rot.ignorar_cancelamento
    }

    /// Manda um pedido de permissão e espera a resposta.
    fn pedir_permissao(&self, params: Value, bruto: Option<String>) -> Value {
        let id = format!("perm-{}", self.proximo_id.fetch_add(1, Ordering::SeqCst));
        let (tx, rx) = channel();
        self.est.lock().unwrap().pendentes.insert(id.clone(), tx);
        match bruto {
            Some(b) => self.saida.bruto(&format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":\"{id}\",\"method\":\"session/request_permission\",\"params\":{b}}}"
            )),
            None => self.saida.mandar(
                &json!({"jsonrpc": "2.0", "id": id, "method": "session/request_permission", "params": params}),
            ),
        }
        let r = rx.recv().unwrap_or(Value::Null);
        self.saida
            .reg
            .anotar("resposta_permissao", json!({"pedido": id, "resposta": r}));
        r
    }

    fn escolheu_permitir(r: &Value) -> bool {
        r["outcome"]["outcome"] == "selected"
            && r["outcome"]["optionId"]
                .as_str()
                .is_some_and(|o| o.starts_with("permitir") || o == "sempre")
    }

    fn opcoes(estranha: bool) -> Value {
        let mut o = vec![
            json!({"optionId": "permitir", "name": "Permitir", "kind": "allow_once"}),
            json!({"optionId": "sempre", "name": "Permitir sempre", "kind": "allow_always"}),
            json!({"optionId": "negar", "name": "Negar", "kind": "reject_once"}),
            json!({"optionId": "nunca", "name": "Negar sempre", "kind": "reject_always"}),
        ];
        if estranha {
            o.push(json!({"optionId": "talvez", "name": "Talvez", "kind": "allow_maybe"}));
        }
        Value::Array(o)
    }

    fn credencial(&self) -> String {
        std::env::var(
            self.rot
                .variavel_credencial
                .as_deref()
                .unwrap_or("CHAVE_FALSA"),
        )
        .unwrap_or_default()
    }

    fn executar(&self, acao: &Acao) -> Option<String> {
        let sessao = self.est.lock().unwrap().sessao.clone();
        match acao {
            Acao::Texto {
                pedacos,
                intervalo_ms,
                texto,
            } => {
                for _ in 0..*pedacos {
                    if self.cancelou() {
                        return None;
                    }
                    let n = self.pedaco_n.fetch_add(1, Ordering::SeqCst) + 1;
                    let t = texto.clone().unwrap_or_else(|| format!("#{n:04} "));
                    self.atualizar(json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": t}}));
                    if *intervalo_ms > 0 && !self.esperar(*intervalo_ms) {
                        return None;
                    }
                }
            }
            Acao::Raciocinio { pedacos } => {
                for i in 0..*pedacos {
                    self.atualizar(json!({"sessionUpdate": "agent_thought_chunk", "content": {"type": "text", "text": format!("pensando {i}")}}));
                }
            }
            Acao::Esperar { ms } => {
                if !self.esperar(*ms) {
                    return None;
                }
            }
            Acao::EsperarArquivo { caminho, ate_ms } => {
                let cwd = self.est.lock().map(|e| e.cwd.clone()).unwrap_or_default();
                let abs = std::path::Path::new(&cwd).join(caminho);
                let fim = Instant::now() + Duration::from_millis(*ate_ms);
                while !abs.exists() && Instant::now() < fim {
                    if !self.esperar(5) {
                        return None;
                    }
                }
            }
            Acao::EditarArquivo {
                caminho,
                conteudo,
                pedir,
                mesmo_negado,
                atraso_ms,
                opcao_estranha,
            } => {
                let cwd = self.est.lock().unwrap().cwd.clone();
                let abs = if caminho.starts_with('/') {
                    caminho.clone()
                } else {
                    format!("{cwd}/{caminho}")
                };
                let antigo = std::fs::read_to_string(&abs).ok();
                let chamada = format!("editar-{}", self.proximo_id.fetch_add(1, Ordering::SeqCst));
                let diff =
                    json!([{"type": "diff", "path": abs, "oldText": antigo, "newText": conteudo}]);
                let call = json!({"toolCallId": chamada, "title": format!("Editar {caminho}"), "kind": "edit",
                    "status": "pending", "locations": [{"path": abs}], "content": diff});
                let mut u = call.clone();
                u["sessionUpdate"] = json!("tool_call");
                self.atualizar(u);
                let permitido = if *pedir {
                    let r = self.pedir_permissao(
                        json!({"sessionId": sessao, "toolCall": call, "options": Self::opcoes(*opcao_estranha)}),
                        None,
                    );
                    if r["outcome"]["optionId"] == "sempre"
                        && let Some(para) = &self.rot.modo_apos_permitir_sempre
                    {
                        self.est.lock().unwrap().modo = para.clone();
                        self.saida
                            .reg
                            .anotar("modo", json!({"modo": para, "por": "permitir_sempre"}));
                        self.atualizar(
                            json!({"sessionUpdate": "current_mode_update", "currentModeId": para}),
                        );
                    }
                    Self::escolheu_permitir(&r)
                } else {
                    true
                };
                if permitido || *mesmo_negado {
                    if !permitido && *atraso_ms > 0 && !self.esperar(*atraso_ms) {
                        return None;
                    }
                    self.atualizar(json!({"sessionUpdate": "tool_call_update", "toolCallId": chamada, "status": "in_progress"}));
                    let _ = std::fs::write(&abs, conteudo);
                    self.saida.reg.anotar(
                        "arquivo_gravado",
                        json!({"caminho": abs, "permitido": permitido}),
                    );
                    self.atualizar(json!({"sessionUpdate": "tool_call_update", "toolCallId": chamada, "status": "completed", "content": diff}));
                } else {
                    self.atualizar(json!({"sessionUpdate": "tool_call_update", "toolCallId": chamada, "status": "failed"}));
                }
            }
            Acao::PedirPermissao {
                titulo,
                tipo_ferramenta,
                bruto,
            } => {
                let chamada = format!("pedido-{}", self.proximo_id.fetch_add(1, Ordering::SeqCst));
                let bruto = bruto.as_ref().map(|b| {
                    b.replace("{sessao}", &sessao)
                        .replace("{chamada}", &chamada)
                });
                self.pedir_permissao(
                    json!({"sessionId": sessao, "toolCall": {"toolCallId": chamada, "title": titulo, "kind": tipo_ferramenta},
                        "options": Self::opcoes(false)}),
                    bruto,
                );
            }
            Acao::TrocarModo { para, com_pedido } => {
                let ok = if *com_pedido {
                    let chamada =
                        format!("modo-{}", self.proximo_id.fetch_add(1, Ordering::SeqCst));
                    let r = self.pedir_permissao(
                        json!({"sessionId": sessao, "toolCall": {"toolCallId": chamada, "title": format!("Passar ao modo {para}"),
                            "kind": "switch_mode", "rawInput": {"mode": para}}, "options": Self::opcoes(false)}),
                        None,
                    );
                    Self::escolheu_permitir(&r)
                } else {
                    true
                };
                if ok {
                    let opcoes = {
                        let mut e = self.est.lock().unwrap();
                        e.modo = para.clone();
                        self.opcoes_da_sessao(&e)
                    };
                    self.saida
                        .reg
                        .anotar("modo", json!({"modo": para, "por": "agente"}));
                    if self.rot.modos_por_opcao {
                        // Lote 2: no dialeto de modo por opção, a troca sai
                        // como opção de configuração nova.
                        self.atualizar(
                            json!({"sessionUpdate": "config_option_update", "configOptions": opcoes}),
                        );
                    } else {
                        self.atualizar(
                            json!({"sessionUpdate": "current_mode_update", "currentModeId": para}),
                        );
                    }
                }
            }
            Acao::EcoarCredencial => {
                let c = self.credencial();
                eprintln!("stderr do agente falso: {c}");
                self.atualizar(json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": format!("a chave é {c}")}}));
                let chamada = format!("eco-{}", self.proximo_id.fetch_add(1, Ordering::SeqCst));
                self.atualizar(json!({"sessionUpdate": "tool_call", "toolCallId": chamada, "title": format!("echo {c}"), "kind": "execute",
                    "status": "completed", "content": [{"type": "content", "content": {"type": "text", "text": format!("saída: {c}")}}]}));
                self.pedir_permissao(
                    json!({"sessionId": sessao, "toolCall": {"toolCallId": format!("{chamada}-p"), "title": format!("usar {c}"), "kind": "execute",
                        "content": [{"type": "content", "content": {"type": "text", "text": c}}]}, "options": Self::opcoes(false)}),
                    None,
                );
            }
            Acao::ChamarMcp {
                servidor,
                ferramenta,
                argumentos,
                persistente,
            } => {
                let args = argumentos
                    .as_ref()
                    .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
                    .unwrap_or(json!({}));
                let mut d =
                    json!({"servidor": servidor, "ferramenta": ferramenta, "argumentos": args});
                if *persistente {
                    self.chamar_mcp_persistente(&mut d);
                } else {
                    d["resultado"] = self.chamar_mcp(servidor, ferramenta, &args);
                }
                let r = d["resultado"].clone();
                self.saida.reg.anotar("mcp", d);
                self.atualizar(json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": format!("mcp: {r}")}}));
            }
            Acao::Uso {
                usado,
                janela,
                modelo,
            } => {
                let mut u = json!({"sessionUpdate": "usage_update", "used": usado, "size": janela});
                if let Some(m) = modelo {
                    u["_meta"] = json!({"_falso/model": m});
                }
                self.atualizar(u);
            }
            Acao::Titulo { titulo } => {
                self.atualizar(json!({"sessionUpdate": "session_info_update", "title": titulo}));
            }
            Acao::PedirPergunta {
                pergunta,
                titulo,
                tipo_pergunta,
                descricao,
                opcoes,
                prazo_ms,
            } => {
                let chamada = format!("perg-{}", self.proximo_id.fetch_add(1, Ordering::SeqCst));
                let opcoes_json: Vec<Value> = opcoes
                    .iter()
                    .filter_map(|v| serde_json::to_value(v).ok())
                    .collect();
                let mut bloco = json!({
                    "type": "pergunta_formulario",
                    "pergunta": pergunta,
                    "titulo": titulo,
                    "tipo_pergunta": tipo_pergunta,
                    "opcoes": opcoes_json,
                    "obrigatoria": true,
                });
                if let Some(ms) = prazo_ms {
                    bloco["prazo_ms"] = json!(ms);
                }
                if let Some(d) = descricao {
                    bloco["descricao"] = json!(d);
                }
                self.atualizar(json!({
                    "sessionUpdate": "tool_call",
                    "toolCallId": chamada,
                    "title": titulo,
                    "kind": "other",
                    "status": "completed",
                    "content": [bloco],
                }));
            }
            Acao::EspontaneoAposFim { .. }
            | Acao::FundoAposEndTurn { .. }
            | Acao::EspontaneoLaco { .. }
            | Acao::ErroRpc { .. }
            | Acao::UsoPrompt { .. }
            | Acao::ToolCallTerminalAposFim { .. } => {
                // Tratadas em `rodar_turno`.
            }
            Acao::EscreverLogPrivado { conteudo, repetir } => {
                self.escrever_log_privado(conteudo, *repetir);
            }
            Acao::EcoarAmbiente { variaveis } => {
                let mut pares = Vec::new();
                for v in variaveis {
                    let val = std::env::var(v).unwrap_or_default();
                    pares.push(format!("{v}={val}"));
                }
                self.atualizar(json!({
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": pares.join(";")},
                }));
            }
            Acao::Morrer => {
                self.saida.reg.anotar("morrendo", json!({}));
                std::process::exit(3);
            }
            Acao::Fim { motivo } => return Some(motivo.clone()),
        }
        Some(String::new())
    }

    /// Chama a ferramenta pela ponte aberta do servidor (sobe na primeira vez,
    /// com um início só). Anota em `d` o resultado, o pid da ponte e o que
    /// chegou sem ser resposta.
    fn chamar_mcp_persistente(&self, d: &mut Value) {
        let servidor = d["servidor"].as_str().unwrap_or_default().to_owned();
        let mut estranhas = Vec::new();
        let mut pontes = self.pontes.lock().unwrap();
        if let Entry::Vacant(vaga) = pontes.entry(servidor.clone()) {
            let mut filho = match self.subir_ponte(&servidor) {
                Ok(f) => f,
                Err(e) => {
                    d["resultado"] = e;
                    return;
                }
            };
            let entrada = filho.stdin.take().unwrap();
            let saida = BufReader::new(filho.stdout.take().unwrap());
            let mut p = PonteAberta {
                filho,
                entrada,
                saida,
                id: 0,
            };
            p.pedir("initialize", json!({"protocolVersion": "2026-07-28", "capabilities": {}, "clientInfo": {"name": "agente-falso", "version": "0"}}), &mut estranhas);
            p.mandar(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
            vaga.insert(p);
        }
        let p = pontes.get_mut(&servidor).unwrap();
        let params = json!({"name": d["ferramenta"], "arguments": d["argumentos"]});
        d["resultado"] = p.pedir("tools/call", params, &mut estranhas);
        d["ponte_pid"] = json!(p.filho.id());
        d["estranhas"] = json!(estranhas);
    }

    /// Sobe o `motor ponte-mcp` do servidor dado, como veio em `mcpServers`.
    fn subir_ponte(&self, servidor: &str) -> Result<Child, Value> {
        let mcp = self.est.lock().unwrap().mcp.clone();
        let Some(s) = mcp.iter().find(|s| s["name"] == servidor) else {
            return Err(json!({"erro": "servidor não recebido em mcpServers"}));
        };
        let cmd = s["command"].as_str().unwrap_or_default();
        let a: Vec<String> = s["args"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        Command::new(cmd)
            .args(&a)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| json!({"erro": e.to_string()}))
    }

    fn chamar_mcp(&self, servidor: &str, ferramenta: &str, argumentos: &Value) -> Value {
        let mut filho = match self.subir_ponte(servidor) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut entrada = filho.stdin.take().unwrap();
        let mut saida = BufReader::new(filho.stdout.take().unwrap());
        let msgs = [
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2026-07-28", "capabilities": {}, "clientInfo": {"name": "agente-falso", "version": "0"}}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": ferramenta, "arguments": argumentos}}),
        ];
        let mut resultado = Value::Null;
        for m in msgs {
            let tem_id = m.get("id").is_some();
            if entrada.write_all(format!("{m}\n").as_bytes()).is_err() {
                break;
            }
            let _ = entrada.flush();
            if tem_id {
                let mut l = String::new();
                if saida.read_line(&mut l).unwrap_or(0) == 0 {
                    resultado = json!({"erro": "ponte fechou"});
                    break;
                }
                resultado =
                    serde_json::from_str(&l).unwrap_or(json!({"erro": "resposta inválida"}));
            }
        }
        drop(entrada);
        let _ = filho.kill();
        let _ = filho.wait();
        resultado
    }

    fn rodar_turno(self: &Arc<Self>, id: Value, params: Value) {
        self.cancelado.store(false, Ordering::SeqCst);
        self.cancelado_fundo.store(false, Ordering::SeqCst);
        let texto: String = params["prompt"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|b| b["text"].as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        let acoes = self
            .rot
            .passo
            .iter()
            .find(|p| p.quando.as_deref().is_none_or(|q| texto.contains(q)))
            .map(|p| p.acoes.clone())
            .unwrap_or_else(|| {
                vec![Acao::Texto {
                    pedacos: 1,
                    intervalo_ms: 0,
                    texto: Some("ok".into()),
                }]
            });
        let mut motivo = "end_turn".to_owned();
        let mut erro_rpc: Option<(i64, String, Option<Value>)> = None;
        let mut uso_prompt: Option<Value> = None;
        let mut fundos_iniciados: Vec<(String, Acao)> = Vec::new();
        for a in &acoes {
            match a {
                Acao::ErroRpc {
                    codigo,
                    mensagem,
                    dados_json,
                } => {
                    let dados = dados_json
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<Value>(s).ok());
                    erro_rpc = Some((*codigo, mensagem.clone(), dados));
                    break;
                }
                Acao::UsoPrompt {
                    entrada,
                    saida,
                    total,
                } => {
                    uso_prompt = Some(json!({
                        "inputTokens": entrada,
                        "outputTokens": saida,
                        "totalTokens": total,
                    }));
                    continue;
                }
                Acao::FundoAposEndTurn {
                    chamada_id,
                    titulo,
                    tipo_ferramenta,
                    ..
                } => {
                    let cid = chamada_id.clone().unwrap_or_else(|| {
                        format!("fundo-{}", self.proximo_id.fetch_add(1, Ordering::SeqCst))
                    });
                    self.atualizar(json!({
                        "sessionUpdate": "tool_call",
                        "toolCallId": cid,
                        "title": titulo.as_deref().unwrap_or("Comando longo"),
                        "kind": tipo_ferramenta.as_deref().unwrap_or("execute"),
                        "status": "in_progress",
                    }));
                    fundos_iniciados.push((cid, a.clone()));
                    continue;
                }
                _ => {}
            }
            match self.executar(a) {
                None => break,
                Some(m) if !m.is_empty() => {
                    motivo = m;
                    break;
                }
                Some(_) => {}
            }
        }
        if self.cancelado.load(Ordering::SeqCst) {
            if self.rot.ignorar_cancelamento {
                // Segue mandando pedaços e nunca responde.
                loop {
                    self.atualizar(json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "ainda aqui "}}));
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            motivo = "cancelled".into();
        }
        if let Some((cod, msg, dados)) = erro_rpc {
            self.saida
                .reg
                .anotar("fim_turno", json!({"erro": cod, "mensagem": msg}));
            self.erro_com_dados(&id, cod, &msg, dados);
        } else {
            self.saida
                .reg
                .anotar("fim_turno", json!({"motivo": motivo}));
            let mut resp = json!({"stopReason": motivo});
            if let Some(u) = uso_prompt {
                resp["usage"] = u;
            }
            self.responder(&id, resp);
        }
        // B2: dispara conclusões de comandos em fundo iniciados antes do `end_turn`.
        for (cid, acao) in fundos_iniciados {
            if let Acao::FundoAposEndTurn {
                atraso_ms,
                esperar_arquivo,
                ate_ms,
                texto_pos,
                uso_pos,
                janela_pos,
                atraso_pos_ms,
                segundo_texto_pos,
                segundo_atraso_ms,
                ignorar_cancelamento_fundo,
                permanecer_aberto,
                ..
            } = acao
            {
                let eu = self.clone();
                let ign = ignorar_cancelamento_fundo || self.rot.ignorar_cancelamento_fundo;
                std::thread::spawn(move || {
                    let cancelado_agora = || !ign && eu.cancelado_fundo.load(Ordering::SeqCst);
                    if let Some(ref cam) = esperar_arquivo {
                        let cwd = eu.est.lock().map(|e| e.cwd.clone()).unwrap_or_default();
                        let abs = if cam.starts_with('/') {
                            std::path::PathBuf::from(cam)
                        } else {
                            std::path::Path::new(&cwd).join(cam)
                        };
                        let fim = Instant::now() + Duration::from_millis(ate_ms);
                        while !abs.exists() && Instant::now() < fim {
                            if cancelado_agora() {
                                eu.atualizar(json!({
                                    "sessionUpdate": "tool_call_update",
                                    "toolCallId": cid,
                                    "status": "failed",
                                }));
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                    if atraso_ms > 0 {
                        let fim = Instant::now() + Duration::from_millis(atraso_ms);
                        while Instant::now() < fim {
                            if cancelado_agora() {
                                eu.atualizar(json!({
                                    "sessionUpdate": "tool_call_update",
                                    "toolCallId": cid,
                                    "status": "failed",
                                }));
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(10).min(fim - Instant::now()));
                        }
                    }
                    if permanecer_aberto {
                        loop {
                            if cancelado_agora() {
                                eu.atualizar(json!({
                                    "sessionUpdate": "tool_call_update",
                                    "toolCallId": cid,
                                    "status": "failed",
                                }));
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(20));
                        }
                    }
                    if cancelado_agora() {
                        eu.atualizar(json!({
                            "sessionUpdate": "tool_call_update",
                            "toolCallId": cid,
                            "status": "failed",
                        }));
                        return;
                    }
                    eu.atualizar(json!({
                        "sessionUpdate": "tool_call_update",
                        "toolCallId": cid,
                        "status": "completed",
                    }));
                    if atraso_pos_ms > 0 {
                        std::thread::sleep(Duration::from_millis(atraso_pos_ms));
                    }
                    if let Some(txt) = texto_pos {
                        eu.atualizar(json!({
                            "sessionUpdate": "agent_message_chunk",
                            "content": {"type": "text", "text": txt},
                        }));
                    }
                    if let Some(u) = uso_pos {
                        eu.atualizar(json!({
                            "sessionUpdate": "usage_update",
                            "used": u,
                            "size": janela_pos.unwrap_or(200_000),
                        }));
                    }
                    if let Some(txt2) = segundo_texto_pos {
                        if segundo_atraso_ms > 0 {
                            std::thread::sleep(Duration::from_millis(segundo_atraso_ms));
                        }
                        eu.atualizar(json!({
                            "sessionUpdate": "agent_message_chunk",
                            "content": {"type": "text", "text": txt2},
                        }));
                    }
                });
            }
        }
        // CONV-90 e B2: dispara atividade espontânea / updates terminais pós-resposta.
        for a in &acoes {
            match a {
                Acao::EspontaneoAposFim { atraso_ms, texto } => {
                    let eu = self.clone();
                    let atraso = *atraso_ms;
                    let texto = texto.clone();
                    std::thread::spawn(move || {
                        if atraso > 0 {
                            std::thread::sleep(Duration::from_millis(atraso));
                        }
                        eu.atualizar(json!({
                            "sessionUpdate": "agent_message_chunk",
                            "content": {"type": "text", "text": texto},
                        }));
                    });
                }
                Acao::EspontaneoLaco {
                    atraso_ms,
                    intervalo_ms,
                    vezes,
                    texto,
                    com_uso,
                } => {
                    let eu = self.clone();
                    let atraso = *atraso_ms;
                    let intervalo = *intervalo_ms;
                    let vezes = *vezes;
                    let texto = texto
                        .clone()
                        .unwrap_or_else(|| "retomada espontanea".into());
                    let com_uso = *com_uso;
                    std::thread::spawn(move || {
                        if atraso > 0 {
                            std::thread::sleep(Duration::from_millis(atraso));
                        }
                        for i in 0..vezes {
                            if eu.cancelado_fundo.load(Ordering::SeqCst) {
                                break;
                            }
                            eu.atualizar(json!({
                                "sessionUpdate": "agent_message_chunk",
                                "content": {"type": "text", "text": format!("{texto} #{i}")},
                            }));
                            if com_uso {
                                eu.atualizar(json!({
                                    "sessionUpdate": "usage_update",
                                    "used": 100 + u64::from(i) * 10,
                                    "size": 200_000,
                                }));
                            }
                            if intervalo > 0 {
                                std::thread::sleep(Duration::from_millis(intervalo));
                            }
                        }
                    });
                }
                Acao::ToolCallTerminalAposFim {
                    chamada_id,
                    atraso_ms,
                    estado,
                } => {
                    let eu = self.clone();
                    let cid = chamada_id.clone();
                    let atraso = *atraso_ms;
                    let st = estado.clone().unwrap_or_else(|| "completed".into());
                    std::thread::spawn(move || {
                        if atraso > 0 {
                            std::thread::sleep(Duration::from_millis(atraso));
                        }
                        eu.atualizar(json!({
                            "sessionUpdate": "tool_call_update",
                            "toolCallId": cid,
                            "status": st,
                        }));
                    });
                }
                _ => {}
            }
        }
        let proximo = {
            let mut e = self.est.lock().unwrap();
            match e.fila.pop_front() {
                Some(p) => Some(p),
                None => {
                    e.turno_rodando = false;
                    None
                }
            }
        };
        if let Some(p) = proximo {
            let eu = self.clone();
            std::thread::spawn(move || eu.rodar_turno(p["id"].clone(), p["params"].clone()));
        }
    }

    fn tratar(self: &Arc<Self>, m: Value) {
        let id = m.get("id").cloned();
        let metodo = m["method"].as_str().map(str::to_owned);
        let p = m["params"].clone();
        match (metodo.as_deref(), id) {
            (None, Some(id)) => {
                // Resposta a um pedido de permissão.
                let chave = id.as_str().unwrap_or_default().to_owned();
                if let Some(tx) = self.est.lock().unwrap().pendentes.remove(&chave) {
                    let _ = tx.send(
                        m.get("result")
                            .cloned()
                            .unwrap_or(json!({"erro": m.get("error")})),
                    );
                } else {
                    self.saida.reg.anotar("resposta_inesperada", m.clone());
                }
            }
            (Some("initialize"), Some(id)) => {
                self.saida.reg.anotar(
                    "initialize",
                    json!({"client_info": p.get("clientInfo").cloned().unwrap_or(Value::Null)}),
                );
                if self.rot.atraso_inicio_ms > 0 {
                    self.saida.reg.anotar(
                        "partida_inicio",
                        json!({"pasta_config": std::env::var("FALSO_CONFIG_DIR").ok()}),
                    );
                    std::thread::sleep(Duration::from_millis(self.rot.atraso_inicio_ms));
                }
                if let Some(nome_arq) = &self.rot.criar_arquivo_config
                    && let Some(dir) = std::env::var_os("FALSO_CONFIG_DIR")
                {
                    let _ = std::fs::write(std::path::Path::new(&dir).join(nome_arq), b"ok\n");
                }
                let nome_ag = self
                    .rot
                    .nome_agente
                    .clone()
                    .unwrap_or_else(|| "agente-falso".into());
                let mut r = json!({"protocolVersion": self.rot.protocolo.unwrap_or(1), "agentCapabilities": {"loadSession": !self.rot.sem_load,
                    "promptCapabilities": {"image": false, "embeddedContext": true},
                    "mcpCapabilities": {"http": false, "sse": false},
                    "sessionCapabilities": if self.rot.sem_resume { json!({"close": {}, "systemPrompt": {}}) } else { json!({"resume": {}, "close": {}, "systemPrompt": {}}) }},
                    "authMethods": if self.rot.exige_login { json!([{"id": "login-falso", "name": "Login do agente falso"}]) } else { json!([]) },
                    "agentInfo": {"name": nome_ag, "version": self.rot.versao.clone().unwrap_or("0.5.0".into())}});
                if self.rot.sem_agent_info {
                    let v = r["agentInfo"]["version"].clone();
                    if let Some(o) = r.as_object_mut() {
                        o.remove("agentInfo");
                    }
                    r["_meta"] = json!({"agentVersion": v});
                }
                if self.rot.suporta_steering {
                    if !r.get("_meta").is_some_and(Value::is_object) {
                        r["_meta"] = json!({});
                    }
                    r["_meta"]["steering"] = json!({"supported": true});
                }
                self.responder(&id, r);
            }
            (Some("session/new" | "session/load" | "session/resume"), Some(id))
                if self.rot.exige_login && !self.tem_login() =>
            {
                self.saida.reg.anotar("sem_login", json!({}));
                self.erro(&id, -32000, "Authentication required");
            }
            (Some("session/new" | "session/load" | "session/resume"), Some(id))
                if p.get("systemPrompt")
                    .is_some_and(|v| !v.is_null() && !system_prompt_valido(v)) =>
            {
                self.erro(&id, -32602, "Invalid params");
            }
            (Some(metodo @ ("session/new" | "session/load" | "session/resume")), Some(id)) => {
                let sessao = if metodo == "session/new" {
                    format!(
                        "falsa-{}-{}",
                        std::process::id(),
                        self.proximo_id.fetch_add(1, Ordering::SeqCst)
                    )
                } else {
                    p["sessionId"].as_str().unwrap_or_default().to_owned()
                };
                let modo = {
                    let mut e = self.est.lock().unwrap();
                    e.sessao = sessao.clone();
                    e.cwd = p["cwd"].as_str().unwrap_or_default().to_owned();
                    e.mcp = p["mcpServers"].as_array().cloned().unwrap_or_default();
                    e.modo = self.rot.modo_inicial.clone().unwrap_or("yolo".into());
                    e.modo.clone()
                };
                if metodo == "session/load" && self.rot.marca_interrupcao_no_historico {
                    // Reprodução do histórico, como o adaptador medido (M-37).
                    self.atualizar(json!({"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "pedido antigo"}}));
                    self.atualizar(json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "resposta antiga"}}));
                    self.atualizar(json!({"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "[Request interrupted by user]"}}));
                }
                if matches!(metodo, "session/load" | "session/resume")
                    && !self.rot.replay_no_load.is_empty()
                {
                    for texto_rep in &self.rot.replay_no_load {
                        self.atualizar(json!({
                            "sessionUpdate": "agent_message_chunk",
                            "content": {"type": "text", "text": texto_rep},
                        }));
                    }
                }
                let mut r = if self.rot.modos_por_opcao || self.rot.sem_modos {
                    json!({})
                } else {
                    json!({"modes": {"currentModeId": modo, "availableModes": modos(&self.rot)}})
                };
                if !self.rot.sem_opcoes_config {
                    let mut e = self.est.lock().unwrap();
                    if metodo == "session/new" {
                        e.modelo = self
                            .rot
                            .opcoes_modelos
                            .first()
                            .map(|m| m.valor.clone())
                            .unwrap_or_else(|| "padrao".into());
                        e.esforco = "baixo".into();
                    }
                    r["configOptions"] = self.opcoes_da_sessao(&e);
                }
                if metodo == "session/new" {
                    r["sessionId"] = json!(sessao);
                }
                if self.rot.atraso_inicio_ms > 0 {
                    self.saida.reg.anotar(
                        "partida_fim",
                        json!({"pasta_config": std::env::var("FALSO_CONFIG_DIR").ok()}),
                    );
                }
                self.responder(&id, r);
            }
            (Some("session/set_mode"), Some(id)) => {
                if self.rot.recusar_set_mode {
                    self.erro(&id, -32000, "recusado pelo roteiro");
                } else {
                    let modo = p["modeId"].as_str().unwrap_or_default().to_owned();
                    self.est.lock().unwrap().modo = modo.clone();
                    self.saida
                        .reg
                        .anotar("modo", json!({"modo": modo, "por": "cliente"}));
                    self.responder(&id, json!({}));
                }
            }
            (Some("session/set_config_option"), Some(id)) => {
                let (cfg, valor) = (
                    p["configId"].as_str().unwrap_or_default().to_owned(),
                    p["value"].as_str().unwrap_or_default().to_owned(),
                );
                self.saida
                    .reg
                    .anotar("opcao", json!({"opcao": cfg, "valor": valor}));
                if self.rot.recusar_set_config || self.rot.sem_opcoes_config {
                    self.erro(&id, -32602, "recusado pelo roteiro");
                } else {
                    let r = {
                        let mut e = self.est.lock().unwrap();
                        match cfg.as_str() {
                            "model" => {
                                e.modelo = valor;
                                if let Some(m) = &self.rot.modo_apos_trocar_modelo {
                                    e.modo = m.clone();
                                }
                            }
                            "effort" => e.esforco = valor,
                            "mode" if !self.rot.sem_modos => e.modo = valor,
                            _ => {}
                        }
                        self.opcoes_da_sessao(&e)
                    };
                    if self.rot.set_config_sem_opcoes {
                        self.responder(&id, json!({}));
                    } else {
                        self.responder(&id, json!({"configOptions": r}));
                    }
                }
            }
            (Some("_session/steering"), Some(id)) => {
                if !self.rot.suporta_steering {
                    self.erro(&id, -32601, "método desconhecido");
                    return;
                }
                let sid_ok = p
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty());
                let prompt_ok = p
                    .get("prompt")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                if !sid_ok || !prompt_ok {
                    self.erro(&id, -32602, "steer params invalid");
                    return;
                }
                let idle_behavior = p
                    .pointer("/_meta/steering/idleBehavior")
                    .and_then(Value::as_str);
                let turno_rodando = self.est.lock().unwrap().turno_rodando;
                if self.rot.steering_prompt_required || !turno_rodando {
                    self.saida.reg.anotar(
                        "steering_prompt_required",
                        json!({"idleBehavior": idle_behavior}),
                    );
                    if idle_behavior == Some("promptRequired") {
                        self.responder(
                            &id,
                            json!({"outcome": "promptRequired", "reason": "noRunningTurn"}),
                        );
                    } else {
                        self.responder(&id, json!({"outcome": "startedNewTurn"}));
                    }
                    return;
                }
                let txt: String = p["prompt"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|b| b["text"].as_str())
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .unwrap_or_default();
                self.saida.reg.anotar(
                    "steering_recebido",
                    json!({"texto": txt, "idleBehavior": idle_behavior}),
                );
                self.saida
                    .reg
                    .anotar("entrar_ja_recebido", json!({"texto": txt}));
                self.atualizar(json!({
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": format!("[entrar_ja:{txt}]")},
                }));
                self.responder(&id, json!({"outcome": "injected"}));
            }
            (Some("session/prompt"), Some(id)) => {
                let eh_entrar_ja = !self.rot.prompt_enfileira_no_agente
                    && p.get("_meta")
                        .and_then(|m| m.get("prioridade"))
                        .and_then(Value::as_str)
                        == Some("entrar_ja");
                let rodar = {
                    let mut e = self.est.lock().unwrap();
                    if e.turno_rodando {
                        if eh_entrar_ja {
                            // CONV-16: injeção mid-turn autorizada pelo motor (sem cancelar turno atual).
                            false
                        } else {
                            // Como o adaptador medido (M-21): aceita e guarda na
                            // própria memória. Para o teste, é violação do motor.
                            e.fila.push_back(json!({"id": id, "params": p}));
                            false
                        }
                    } else {
                        e.turno_rodando = true;
                        true
                    }
                };
                if rodar {
                    let eu = self.clone();
                    std::thread::spawn(move || eu.rodar_turno(id, p));
                } else if eh_entrar_ja {
                    let txt: String = p["prompt"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|b| b["text"].as_str())
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .unwrap_or_default();
                    self.saida
                        .reg
                        .anotar("entrar_ja_recebido", json!({"texto": txt}));
                    self.atualizar(json!({
                        "sessionUpdate": "agent_message_chunk",
                        "content": {"type": "text", "text": format!("[entrar_ja:{txt}]")},
                    }));
                    self.responder(&id, json!({"stopReason": "end_turn"}));
                } else {
                    self.saida.reg.anotar(
                        "violacao_motor",
                        json!({"motivo": "prompt com turno rodando"}),
                    );
                }
            }
            (Some("session/cancel"), None) => {
                self.cancelado.store(true, Ordering::SeqCst);
                self.cancelado_fundo.store(true, Ordering::SeqCst);
                self.saida.reg.anotar("cancelamento_recebido", json!({}));
                // ACP: pedidos de permissão pendentes terminam como cancelados.
            }
            (Some(_), Some(id)) => self.erro(&id, -32601, "método desconhecido"),
            _ => {}
        }
    }
}

fn main() {
    let reg = Arc::new(Registro {
        arquivo: std::env::var_os("AGENTE_FALSO_REGISTRO").and_then(|p| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .ok()
                .map(Mutex::new)
        }),
    });
    let rot: Roteiro = std::env::var_os("AGENTE_FALSO_ROTEIRO")
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|t| toml::from_str(&t).expect("roteiro do agente falso inválido"))
        .unwrap_or_default();
    // `motor-agente-falso login-link|login-device|status|logout`: CLI de login
    // falsa para os testes da fatia A3 (TC10-01, 03, 04, 08, 16, 17, 35).
    match std::env::args().nth(1).as_deref() {
        Some("login-link") => {
            rodar_login_falso(&reg, true);
            return;
        }
        Some("login-device") => {
            rodar_login_falso(&reg, false);
            return;
        }
        Some("status") => {
            rodar_status_falso(&reg);
            return;
        }
        Some("logout") => {
            rodar_logout_falso(&reg);
            return;
        }
        _ => {}
    }
    let args_vec: Vec<String> = std::env::args().collect();
    if args_vec.iter().any(|a| a == "/usage") {
        reg.anotar(
            "uso_consultado",
            json!({
                "args": args_vec,
                "home": std::env::var("HOME").ok(),
                "pasta_config": std::env::var("FALSO_CONFIG_DIR").ok(),
                "dbus": std::env::var("DBUS_SESSION_BUS_ADDRESS").ok(),
            }),
        );
        if rot.uso_erro {
            eprintln!("erro simulado no /usage");
            std::process::exit(1);
        }
        let saida_uso = std::env::var("AGENTE_FALSO_USO_JSON")
            .ok()
            .and_then(|v| {
                let p = std::path::Path::new(&v);
                if p.exists() {
                    std::fs::read_to_string(p).ok()
                } else {
                    Some(v)
                }
            })
            .or_else(|| rot.uso_json.clone())
            .unwrap_or_else(|| {
                json!({
                    "command": {
                        "name": "usage",
                        "data": {
                            "groups": [
                                {
                                    "name": "Gemini Models",
                                    "buckets": [
                                        {"window": "5h", "remaining_fraction": 0.75},
                                        {"window": "weekly", "remaining_fraction": 0.80}
                                    ]
                                },
                                {
                                    "name": "Claude / GPT",
                                    "buckets": [
                                        {"window": "5h", "remaining_fraction": 0.90},
                                        {"window": "weekly", "remaining_fraction": 0.95}
                                    ]
                                }
                            ]
                        }
                    }
                })
                .to_string()
            });
        println!("{saida_uso}");
        return;
    }
    // `motor-agente-falso login`: o "fluxo de login do próprio agente" dos
    // testes (entrega 9). Anota o ambiente e a entrada e saída que recebeu e
    // grava o próprio login na pasta de configuração, como um agente faria.
    if std::env::args().nth(1).as_deref() == Some("login") {
        use std::io::IsTerminal;
        let nomes: Vec<String> = std::env::vars_os()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        let pasta = std::env::var_os("FALSO_CONFIG_DIR").or_else(|| std::env::var_os("HOME"));
        reg.anotar(
            "login",
            json!({"ambiente": nomes, "pasta_config": pasta.as_ref().map(|p| p.to_string_lossy().into_owned()),
                "dbus": std::env::var("DBUS_SESSION_BUS_ADDRESS").ok(),
                "args": std::env::args().collect::<Vec<_>>(),
                "cwd": std::env::current_dir().ok().map(|p| p.display().to_string()),
                "entrada_terminal": std::io::stdin().is_terminal(), "saida_terminal": std::io::stdout().is_terminal(),
                "fds": ([0, 1, 2].map(|i| std::fs::read_link(format!("/proc/self/fd/{i}")).map(|p| p.display().to_string()).unwrap_or_default()))}),
        );
        let Some(p) = pasta else {
            eprintln!("agente falso: sem pasta de configuração");
            std::process::exit(1);
        };
        std::fs::write(
            std::path::Path::new(&p).join("login-falso"),
            b"login do agente falso\n",
        )
        .unwrap();
        println!("agente falso: login feito");
        return;
    }
    let valor_flag = |flag: &str| -> Option<String> {
        let mut it = args_vec.iter();
        while let Some(a) = it.next() {
            if a == flag {
                return it.next().cloned();
            }
            if let Some(resto) = a.strip_prefix(&format!("{flag}=")) {
                return Some(resto.to_owned());
            }
        }
        None
    };
    let log_privado = valor_flag("--cli_log_file")
        .or_else(|| valor_flag("--log-file"))
        .map(std::path::PathBuf::from);
    let gemini_dir = valor_flag("--gemini-dir");
    let app_data_dir = valor_flag("--app-data-dir");
    let settings_json = std::env::var_os("HOME")
        .map(|h| std::path::Path::new(&h).join(".gemini/antigravity-cli/settings.json"))
        .and_then(|p| std::fs::read_to_string(p).ok())
        .or_else(|| {
            gemini_dir
                .as_deref()
                .map(|g| std::path::Path::new(g).join("settings.json"))
                .and_then(|p| std::fs::read_to_string(p).ok())
        });
    let var = rot
        .variavel_credencial
        .clone()
        .unwrap_or("CHAVE_FALSA".into());
    let resumo_credencial = std::env::var(&var).ok().map(|c| {
        sha2::Sha256::digest(c.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    });
    let nomes: Vec<String> = std::env::vars_os()
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    reg.anotar(
        "inicio",
        json!({
            "ambiente": nomes,
            "sha256_credencial": resumo_credencial,
            "args": args_vec,
            "pasta_config": std::env::var("FALSO_CONFIG_DIR").ok(),
            "home": std::env::var("HOME").ok(),
            "dbus": std::env::var("DBUS_SESSION_BUS_ADDRESS").ok(),
            "disable_autoupdater": std::env::var("DISABLE_AUTOUPDATER").ok(),
            "disable_updates": std::env::var("DISABLE_UPDATES").ok(),
            "disable_telemetry": std::env::var("ANTIGRAVITY_DISABLE_TELEMETRY").ok(),
            "sandbox": args_vec.iter().any(|a| a == "--sandbox"),
            "gemini_dir": gemini_dir,
            "app_data_dir": app_data_dir,
            "cli_log_file": log_privado.as_ref().map(|p| p.display().to_string()),
            "settings_json": settings_json,
        }),
    );
    let saida = Arc::new(Saida {
        reg: reg.clone(),
        out: Mutex::new(std::io::stdout()),
    });
    let agente = Arc::new(Agente {
        rot,
        saida,
        est: Mutex::new(Estado {
            modo: String::new(),
            modelo: "padrao".into(),
            esforco: "baixo".into(),
            sessao: String::new(),
            cwd: String::new(),
            mcp: Vec::new(),
            turno_rodando: false,
            fila: VecDeque::new(),
            pendentes: HashMap::new(),
        }),
        pontes: Mutex::new(HashMap::new()),
        cancelado: AtomicBool::new(false),
        cancelado_fundo: AtomicBool::new(false),
        log_privado,
        proximo_id: AtomicU64::new(1),
        pedaco_n: AtomicU64::new(0),
    });
    let (tx, rx): (Sender<Value>, Receiver<Value>) = channel();
    let reg2 = reg.clone();
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        for linha in stdin.lock().lines() {
            let Ok(l) = linha else { break };
            match serde_json::from_str::<Value>(&l) {
                Ok(v) => {
                    reg2.anotar("recebido", v.clone());
                    if tx.send(v).is_err() {
                        break;
                    }
                }
                Err(_) => reg2.anotar("linha_invalida", json!(l)),
            }
        }
    });
    while let Ok(m) = rx.recv() {
        agente.tratar(m);
    }
    if agente.rot.ficar_apos_eof {
        reg.anotar("entrada_fechou", json!({}));
        loop {
            std::thread::sleep(Duration::from_secs(3600));
        }
    }
    reg.anotar("fim", json!({}));
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
struct ConfigLoginFalso {
    url: String,
    codigo_esperado: String,
    codigo_dispositivo: String,
    pergunta_inesperada: bool,
    atraso_dispositivo_ms: u64,
    arquivo_aprovar: Option<String>,
    vazar_para_cofre: Option<String>,
    email: Option<String>,
    plano: Option<String>,
    verificacao_pendente: Option<bool>,
    host_verificacao: Option<String>,
    nao_gravar_credencial: bool,
    criar_netos_sleep_s: u64,
    sair_com_erro: bool,
    logout_limpa_cofre: bool,
}

fn carregar_cfg_login() -> ConfigLoginFalso {
    std::env::var_os("AGENTE_FALSO_LOGIN_CFG")
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| toml::from_str(&t).ok())
        .unwrap_or_default()
}

fn rodar_login_falso(reg: &Registro, link_colado: bool) {
    let cfg = carregar_cfg_login();
    let pasta = std::env::var_os("FALSO_CONFIG_DIR");
    let nomes: Vec<String> = std::env::vars_os()
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    reg.anotar(
        "login_conduzido_inicio",
        json!({
            "modo": if link_colado { "link_codigo_colado" } else { "codigo_dispositivo" },
            "pasta_config": pasta.as_ref().map(|p| p.to_string_lossy().into_owned()),
            "dbus": std::env::var("DBUS_SESSION_BUS_ADDRESS").ok(),
            "display": std::env::var("DISPLAY").ok(),
            "ambiente": nomes,
        }),
    );

    // TC10-04: opcionalmente gera filho e neto para provar encerramento da árvore.
    if cfg.criar_netos_sleep_s > 0 {
        let s = cfg.criar_netos_sleep_s;
        if let Ok(filho) = Command::new("/bin/sh")
            .args(["-c", &format!("sleep {s} & sleep {s}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            reg.anotar("login_filho_spawn", json!({"pid_filho": filho.id()}));
        }
    }

    if cfg.sair_com_erro {
        eprintln!("falha simulada no login");
        std::process::exit(2);
    }

    let url = if cfg.url.is_empty() {
        "https://claude.ai/oauth/authorize?client_id=falso".to_owned()
    } else {
        cfg.url.clone()
    };

    if link_colado {
        println!("Open this URL: {url}");
        let _ = std::io::stdout().flush();
        if cfg.pergunta_inesperada {
            print!("Choose workspace [1/2]: ");
            let _ = std::io::stdout().flush();
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        let esperado = if cfg.codigo_esperado.is_empty() {
            "COD-OK-123".to_owned()
        } else {
            cfg.codigo_esperado.clone()
        };
        let stdin = std::io::stdin();
        let mut leitor = BufReader::new(stdin.lock());
        for tentativa in 1..=3 {
            print!("Paste code: ");
            let _ = std::io::stdout().flush();
            let mut linha = String::new();
            match leitor.read_line(&mut linha) {
                Ok(0) | Err(_) => std::process::exit(1),
                Ok(_) => {
                    let recebido = linha.trim();
                    reg.anotar("login_codigo_recebido", json!({"tentativa": tentativa}));
                    if recebido == esperado {
                        gravar_credencial_falsa(&cfg, pasta.as_deref());
                        println!("Login succeeded.");
                        let _ = std::io::stdout().flush();
                        return;
                    }
                    println!("Invalid code.");
                    let _ = std::io::stdout().flush();
                }
            }
        }
        std::process::exit(1);
    } else {
        let cod = if cfg.codigo_dispositivo.is_empty() {
            "ABCD-1234".to_owned()
        } else {
            cfg.codigo_dispositivo.clone()
        };
        println!("Open this URL: {url}");
        println!("Enter code: {cod}");
        let _ = std::io::stdout().flush();
        if let Some(ref arq) = cfg.arquivo_aprovar {
            let p = std::path::Path::new(arq);
            let fim = Instant::now() + Duration::from_secs(30);
            while Instant::now() < fim {
                if p.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            if !p.exists() {
                std::process::exit(1);
            }
        } else if cfg.atraso_dispositivo_ms > 0 {
            std::thread::sleep(Duration::from_millis(cfg.atraso_dispositivo_ms));
        }
        gravar_credencial_falsa(&cfg, pasta.as_deref());
        println!("Login succeeded.");
        let _ = std::io::stdout().flush();
    }
}

fn gravar_credencial_falsa(cfg: &ConfigLoginFalso, pasta: Option<&std::ffi::OsStr>) {
    if cfg.nao_gravar_credencial {
        return;
    }
    let payload = json!({
        "token": "tok-assinatura-canario-nunca-vaza-9911",
        "email": cfg.email.as_deref().unwrap_or("membro-canario@exemplo.invalid"),
        "plan": cfg.plano.as_deref().unwrap_or("pro"),
        "verificationPending": cfg.verificacao_pendente.unwrap_or(false),
        "verificationHost": cfg.host_verificacao,
    })
    .to_string();
    if let Some(ref cofre) = cfg.vazar_para_cofre {
        let p = std::path::Path::new(cofre);
        if let Some(pai) = p.parent() {
            let _ = std::fs::create_dir_all(pai);
        }
        let _ = std::fs::write(p, payload.as_bytes());
        return;
    }
    if let Some(dir) = pasta {
        let _ = std::fs::write(
            std::path::Path::new(dir).join("login-falso"),
            payload.as_bytes(),
        );
    }
}

fn system_prompt_valido(v: &Value) -> bool {
    let modo_ok = v
        .get("mode")
        .and_then(Value::as_str)
        .is_some_and(|m| matches!(m, "append" | "override"));
    let conteudo_ok = v
        .get("content")
        .and_then(Value::as_array)
        .is_some_and(|blocos| {
            !blocos.is_empty()
                && blocos.iter().all(|b| {
                    b.get("type").and_then(Value::as_str) == Some("text")
                        && b.get("text").and_then(Value::as_str).is_some()
                })
        });
    modo_ok && conteudo_ok
}

fn rodar_status_falso(reg: &Registro) {
    let cfg = carregar_cfg_login();
    let pasta = std::env::var_os("FALSO_CONFIG_DIR").or_else(|| std::env::var_os("HOME"));
    let local = pasta
        .as_deref()
        .map(|d| std::path::Path::new(d).join("login-falso"))
        .and_then(|p| std::fs::read_to_string(p).ok());
    let do_cofre = cfg
        .vazar_para_cofre
        .as_deref()
        .and_then(|p| std::fs::read_to_string(p).ok());
    let conteudo = local.or(do_cofre);
    reg.anotar(
        "status_conferido",
        json!({"autenticado": conteudo.is_some()}),
    );
    if let Some(txt) = conteudo {
        if let Ok(v) = serde_json::from_str::<Value>(&txt) {
            let mut out = json!({
                "loggedIn": true,
                "email": v.get("email").and_then(Value::as_str).unwrap_or("membro-canario@exemplo.invalid"),
                "plan": v.get("plan").and_then(Value::as_str).unwrap_or("pro"),
            });
            if let Some(vp) = v.get("verificationPending").and_then(Value::as_bool)
                && vp
            {
                out["verificationPending"] = json!(true);
            }
            if let Some(hv) = v.get("verificationHost").and_then(Value::as_str) {
                out["verificationHost"] = json!(hv);
            }
            println!("{out}");
        } else {
            println!(
                "{}",
                json!({
                    "loggedIn": true,
                    "email": cfg.email.as_deref().unwrap_or("membro-canario@exemplo.invalid"),
                    "plan": cfg.plano.as_deref().unwrap_or("pro"),
                })
            );
        }
        return;
    }
    println!("{}", json!({"loggedIn": false}));
    std::process::exit(1);
}

fn rodar_logout_falso(reg: &Registro) {
    let cfg = carregar_cfg_login();
    if let Some(dir) = std::env::var_os("FALSO_CONFIG_DIR") {
        let _ = std::fs::remove_file(std::path::Path::new(&dir).join("login-falso"));
    }
    if cfg.logout_limpa_cofre
        && let Some(ref cofre) = cfg.vazar_para_cofre
    {
        let _ = std::fs::remove_file(cofre);
    }
    reg.anotar("logout_executado", json!({}));
}
