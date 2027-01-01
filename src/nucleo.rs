//! Núcleo do motor: recebe os comandos do servidor e os distribui
//! (seção 5 da especificação; contrato, seção 4).
//!
//! - M-15: chave de idempotência lembrada com o resumo do conteúdo e o
//!   resultado; mesma chave e mesmo conteúdo devolvem o resultado guardado;
//!   conteúdo diferente dá conflito.
//! - M-16: todo comando tem resposta.
//! - M-17: o comando é gravado em disco antes do `recebido`.
//! - M-13: erro de política diz a regra e não tenta outro caminho.
//!
//! Cada sessão é um ator (`sessao.rs`) que recebe as mensagens daqui.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use sha2::Digest;
use tokio::sync::{Notify, mpsc, oneshot, watch};

use crate::agentes::{ClasseModo, Entrada, Tabela, TipoCredencial};
use crate::armazenamento::{
    Armazenamento, EventoNovo, RegistroComando, RespostaGuardada, agora_ms,
};
use crate::caminhos::Pastas;
use crate::contrato::{self, Erro};
use crate::mascara::Mascara;
use crate::politica::{Config, Politica};
use crate::processo::{self, Isolamento};
use crate::segredos::{self, Segredos};
use crate::sessao::{self, ErroManutencaoSessao, Msg};

pub type Resultado = Result<Value, Erro>;

type PedidoPendente = (contrato::CodigoErro, oneshot::Sender<Result<Value, Erro>>);

/// Credencial de servidor de ferramentas, só na memória (M-49, M-50).
#[derive(Clone)]
pub struct CredFerramentas {
    pub valor: String,
    pub id: String,
    pub url: String,
    pub ferramentas: Vec<String>,
    pub expira_ms: u64,
}

/// Chave de API obtida para um perfil, acompanhada da variante declarada na conta
/// (ex.: `"gemini"` -> `GEMINI_API_KEY` no OpenCode V2).
pub struct ChaveApiObtida {
    pub segredo: segredos::Segredo,
    pub variante: Option<String>,
}

impl std::fmt::Debug for ChaveApiObtida {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChaveApiObtida")
            .field("segredo", &"[omitido]")
            .field("variante", &self.variante)
            .finish()
    }
}

type ComandoEmVoo = (String, watch::Sender<Option<RespostaGuardada>>);

pub struct Motor {
    pub pastas: Pastas,
    pub arm: Armazenamento,
    pub mascara: Arc<Mascara>,
    pub cfg: Config,
    pub tabela: Tabela,
    pub segredos: Segredos,
    pub chave_resumo: [u8; 32],
    pub isolamento: Box<dyn Isolamento>,
    pub exe_motor: PathBuf,
    sessoes: Mutex<HashMap<String, mpsc::UnboundedSender<Msg>>>,
    /// Sessões com o processo do agente de pé e reservas em voo (M-54, BF-04).
    vivas: Mutex<EstadoVivas>,
    /// Mapa sessão acordada -> nome do perfil (EP10-01: `no.estado.perfis[].sessoes_acordadas`).
    vivas_por_perfil: Mutex<HashMap<String, String>>,
    /// C10-08.2: fila serializada de partida por perfil (1 permissão por perfil).
    partidas_perfil: Mutex<HashMap<String, Arc<tokio::sync::Semaphore>>>,
    /// C10-08.2 + BF-29: perfis em manutenção exclusiva e aberturas em voo antes do registro em `sessoes`.
    perfis_em_manutencao: Mutex<EstadoManutencaoPerfis>,
    /// Acorda `entrar_manutencao_perfil` quando uma abertura em voo conclui/desiste (BF-29).
    manutencao_notify: Notify,
    /// Sessões com trabalho em 2º plano ativo (CONV-88): bloqueiam reinício gracioso.
    segundo_plano_ativas: Mutex<HashSet<String>>,
    /// Sessões esperando vaga para acordar (M-25).
    esperando_vaga: Mutex<Vec<String>>,
    /// Revisão 9: leitor do bloco `carga` de `no.estado` (guarda a última leitura de CPU).
    carga: crate::carga::LeitorCarga,
    saida: Mutex<Option<mpsc::UnboundedSender<String>>>,
    pedidos: Mutex<HashMap<String, PedidoPendente>>,
    pub credenciais: Mutex<HashMap<(String, String), CredFerramentas>>,
    /// EP10-02: gestor do fluxo de login conduzido ativo neste nó (máx. 1 por nó).
    pub logins: crate::login_conduzido::GestorLogin,
    /// EP12-04: cache volátil em RAM de `verificacao_pendente`, `url_verificacao` (`Zeroizing`) e taxa `1/60 s`.
    pub cache_verificacao: motor_provedor_interno::verificacao::CacheVerificacao,
    /// C12-14: controlador de taxa `1/30 s` por perfil para leitura programática `/usage`.
    pub controlador_uso: motor_provedor_interno::uso::ControladorUso,
    pub desparelhado: AtomicBool,
    /// O motor está saindo (ver `sair`).
    saindo: AtomicBool,
    /// Sessões que tinham servidor de ferramentas antes do reinício: a
    /// primeira conexão manda `credencial.revogar` (contrato, seção 7.5).
    pub revogar_na_conexao: Mutex<Vec<String>>,
    /// Chaves de idempotência com a primeira execução em andamento neste processo (M-15):
    /// guarda `(resumo_conteudo, canal_resposta)` para detectar conflito e acordar duplicatas.
    /// Registro sem resposta e fora daqui parou no meio: o reenvio recebe
    /// `comando.interrompido` (Lyber 1214 #28).
    comandos_em_voo: Mutex<HashMap<String, ComandoEmVoo>>,
}

/// Tira a chave de `comandos_em_voo` ao sair de `receber_comando`, em qualquer caminho.
/// Sai depois da gravação da resposta, então quem vê a chave fora do conjunto já vê a resposta.
struct GuardaComandoEmVoo {
    motor: Arc<Motor>,
    chave: String,
}

impl Drop for GuardaComandoEmVoo {
    fn drop(&mut self) {
        self.motor
            .comandos_em_voo
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.chave);
    }
}

fn campo_invalido(campo: &str) -> Erro {
    let mut e = Erro::novo(
        contrato::CAMPO_INVALIDO,
        format!("Campo ausente ou inválido: {campo}."),
    );
    e.detalhes = Some(json!({"campo": campo}));
    e
}

pub fn texto<'a>(d: &'a Value, campo: &str) -> Result<&'a str, Erro> {
    d.get(campo)
        .and_then(Value::as_str)
        .ok_or_else(|| campo_invalido(&format!("/{campo}")))
}

pub fn id_valido(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

/// Forma canônica de um valor JSON: objetos com as chaves em ordem, sem
/// espaços. Não depende de como o `serde_json` guarda os objetos.
pub fn canonico(v: &Value, saida: &mut String) {
    match v {
        Value::Object(o) => {
            let mut chaves: Vec<&String> = o.keys().collect();
            chaves.sort();
            saida.push('{');
            for (i, k) in chaves.into_iter().enumerate() {
                if i > 0 {
                    saida.push(',');
                }
                saida.push_str(&Value::String(k.clone()).to_string());
                saida.push(':');
                canonico(&o[k], saida);
            }
            saida.push('}');
        }
        Value::Array(a) => {
            saida.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    saida.push(',');
                }
                canonico(x, saida);
            }
            saida.push(']');
        }
        outro => saida.push_str(&outro.to_string()),
    }
}

/// Conteúdo canônico de um comando (M-15): `nome` e `dados` como valor
/// JSON; a ordem das chaves e os espaços não contam.
fn resumo_conteudo(nome: &str, dados: &Value) -> String {
    let mut canonico_txt = String::new();
    canonico(&json!({"nome": nome, "dados": dados}), &mut canonico_txt);
    let canonico = canonico_txt;
    sha2::Sha256::digest(canonico.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Default)]
struct EstadoVivas {
    vivas: HashSet<String>,
    reservas: HashMap<String, usize>,
}

impl EstadoVivas {
    #[cfg(test)]
    fn ocupadas(&self) -> usize {
        self.vivas.len()
            + self
                .reservas
                .keys()
                .filter(|id| !self.vivas.contains(*id))
                .count()
    }
}

#[derive(Default)]
struct EstadoManutencaoPerfis {
    em_manutencao: HashSet<String>,
    aberturas_em_voo: HashMap<String, usize>,
}

/// Guarda RAII que reserva uma vaga no teto de sessões acordadas enquanto uma
/// sessão abre ou acorda (BF-04). Ao cair sem confirmação, devolve a vaga e
/// acorda sessões que esperavam vaga.
pub struct GuardaVagaSessao {
    motor: Arc<Motor>,
    id: String,
    ativa: bool,
}

impl Drop for GuardaVagaSessao {
    fn drop(&mut self) {
        if !self.ativa {
            return;
        }
        let abriu = {
            let mut st = self.motor.vivas.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(n) = st.reservas.get_mut(&self.id) {
                if *n <= 1 {
                    st.reservas.remove(&self.id);
                } else {
                    *n -= 1;
                }
            }
            !st.vivas.contains(&self.id) && !st.reservas.contains_key(&self.id)
        };
        if abriu {
            self.motor.notificar_vaga_aberta();
        }
    }
}

/// Guarda RAII que mantém a abertura/troca de perfil visível para `entrar_manutencao_perfil`
/// até o registro da sessão em `self.sessoes` (BF-29).
pub struct GuardaAberturaPerfil {
    motor: Arc<Motor>,
    perfil: String,
}

impl Drop for GuardaAberturaPerfil {
    fn drop(&mut self) {
        let zerou = {
            let mut st = self
                .motor
                .perfis_em_manutencao
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(n) = st.aberturas_em_voo.get_mut(&self.perfil) {
                if *n <= 1 {
                    st.aberturas_em_voo.remove(&self.perfil);
                    true
                } else {
                    *n -= 1;
                    false
                }
            } else {
                false
            }
        };
        if zerou {
            self.motor.manutencao_notify.notify_waiters();
        }
    }
}

/// Guarda RAII de manutenção exclusiva de um perfil (C10-08.2). Ao sair de
/// escopo, retira o perfil de `perfis_em_manutencao` mesmo em erro ou cancelamento.
pub struct GuardaManutencaoPerfil {
    motor: Arc<Motor>,
    perfil: String,
}

impl Drop for GuardaManutencaoPerfil {
    fn drop(&mut self) {
        self.motor
            .perfis_em_manutencao
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .em_manutencao
            .remove(&self.perfil);
    }
}

impl Motor {
    #[allow(clippy::too_many_arguments)]
    pub fn novo(
        pastas: Pastas,
        arm: Armazenamento,
        mascara: Arc<Mascara>,
        cfg: Config,
        tabela: Tabela,
        segredos: Segredos,
        chave_resumo: [u8; 32],
        isolamento: Box<dyn Isolamento>,
    ) -> Arc<Self> {
        let desparelhado = segredos.desparelhado().is_some();
        crate::login_cli::configurar(&pastas, &mascara);
        crate::voz_no::configurar(&cfg);
        // Subida do nó: apaga resto de anexo (parcial, sessão fechada, vencido) antes de
        // aceitar qualquer comando, para não concorrer com transferência nenhuma.
        crate::anexos::varrer(&arm.sessoes().unwrap_or_default());
        Arc::new(Motor {
            pastas,
            arm,
            mascara,
            cfg,
            tabela,
            segredos,
            chave_resumo,
            isolamento,
            exe_motor: std::env::current_exe().unwrap_or_else(|_| PathBuf::from("motor")),
            sessoes: Mutex::new(HashMap::new()),
            vivas: Mutex::new(EstadoVivas::default()),
            vivas_por_perfil: Mutex::new(HashMap::new()),
            partidas_perfil: Mutex::new(HashMap::new()),
            perfis_em_manutencao: Mutex::new(EstadoManutencaoPerfis::default()),
            manutencao_notify: Notify::new(),
            segundo_plano_ativas: Mutex::new(HashSet::new()),
            esperando_vaga: Mutex::new(Vec::new()),
            carga: crate::carga::LeitorCarga::default(),
            saida: Mutex::new(None),
            pedidos: Mutex::new(HashMap::new()),
            credenciais: Mutex::new(HashMap::new()),
            logins: crate::login_conduzido::GestorLogin::novo(),
            cache_verificacao: motor_provedor_interno::verificacao::CacheVerificacao::novo(),
            controlador_uso: motor_provedor_interno::uso::ControladorUso::novo(),
            desparelhado: AtomicBool::new(desparelhado),
            saindo: AtomicBool::new(false),
            revogar_na_conexao: Mutex::new(Vec::new()),
            comandos_em_voo: Mutex::new(HashMap::new()),
        })
    }

    /// A política em vigor, relida do arquivo a cada uso: o dono pode
    /// editá-la com o motor rodando, e o servidor não toca nela.
    pub fn politica(&self) -> Politica {
        Politica::carregar(&self.pastas.politica())
    }

    // ---- saída para o servidor ----

    pub fn ligar_saida(&self, tx: Option<mpsc::UnboundedSender<String>>) {
        *self.saida.lock().expect("saida") = tx;
        if self.saida.lock().expect("saida").is_none() {
            // Pedidos ao servidor em andamento falham: não há quem responda.
            for (_, (cod_indisp, tx)) in self.pedidos.lock().expect("pedidos").drain() {
                let _ = tx.send(Err(Erro::novo(cod_indisp, "Sem conexão com o servidor.")));
            }
        }
    }

    pub fn conectado(&self) -> bool {
        self.saida.lock().expect("saida").is_some()
    }

    fn mandar(&self, v: Value) {
        if let Some(tx) = self.saida.lock().expect("saida").as_ref() {
            let _ = tx.send(v.to_string());
        }
    }

    /// `recebido`: só depois de durável o registro do comando (M-17).
    async fn recebido(&self, id: &str) -> bool {
        if let Err(e) = self.arm.esperar_duravel().await {
            let r = RespostaGuardada {
                ok: false,
                resultado: None,
                erro: Some(e.para_contrato()),
            };
            self.mandar_resposta(id, &r, false);
            return false;
        }
        self.mandar(json!({"v": 1, "tipo": "recebido", "id": id}));
        true
    }

    /// Toda resposta de comando passa por aqui: só sai depois de durável
    /// tudo o que foi gravado até agora, inclusive o que ela leu (M-15,
    /// M-17, entrega 8).
    async fn responder(&self, id: &str, r: &RespostaGuardada, repetida: bool) {
        match self.arm.esperar_duravel().await {
            Ok(()) => self.mandar_resposta(id, r, repetida),
            Err(e) => {
                let r = RespostaGuardada {
                    ok: false,
                    resultado: None,
                    erro: Some(e.para_contrato()),
                };
                self.mandar_resposta(id, &r, false);
            }
        }
    }

    /// Fecha o lote de gravação aberto (inclusive o lote em memória de
    /// `gravar_volume`) quando vence o prazo (`PRAZO_LOTE`) ou quando
    /// alguém pede (entrega 8; teto do lote em memória). O `fsync` roda fora dos fios do tokio.
    pub async fn fechar_lotes(self: Arc<Self>) {
        loop {
            if self.saindo() || self.arm.esta_fechado() {
                return;
            }
            // Com o disco cheio quem reabre é `vigiar_disco`; a reabertura
            // também fecha o lote.
            if self.arm.esta_cheio() {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            match self.arm.lote_desde() {
                None => {
                    tokio::select! {
                        _ = self.arm.lote_aberto.notified() => {}
                        _ = self.arm.fechar_ja.notified() => {}
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                    continue;
                }
                Some(t0) => {
                    let prazo = tokio::time::Instant::from_std(t0 + self.arm.prazo_lote());
                    tokio::select! {
                        _ = tokio::time::sleep_until(prazo) => {}
                        _ = self.arm.fechar_ja.notified() => {}
                    }
                }
            }
            if self.saindo() || self.arm.esta_fechado() {
                return;
            }
            let m = self.clone();
            match tokio::task::spawn_blocking(move || m.arm.fechar_lote()).await {
                Ok(Err(e)) => {
                    if self.saindo() || self.arm.esta_fechado() {
                        return;
                    }
                    eprintln!("motor: falha ao fechar o lote de eventos: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e) => eprintln!("motor: tarefa do lote caiu: {e}"),
                Ok(Ok(())) => {}
            }
        }
    }

    fn mandar_resposta(&self, id: &str, r: &RespostaGuardada, repetida: bool) {
        let mut v = json!({"v": 1, "tipo": "resposta", "id": id, "ok": r.ok});
        if let Some(x) = &r.resultado {
            v["resultado"] = x.clone();
        }
        if let Some(e) = &r.erro {
            v["erro"] = serde_json::to_value(e).unwrap_or(Value::Null);
        }
        if repetida {
            v["repetida"] = json!(true);
        }
        self.mandar(v);
    }

    /// Faz um pedido ao servidor (contrato, seção 7) e espera o retorno.
    pub async fn pedir_ao_servidor(
        &self,
        nome: &str,
        dados: Value,
        prazo: Duration,
    ) -> Result<Value, Erro> {
        self.pedir_ao_servidor_com_erro(
            nome,
            dados,
            prazo,
            contrato::FERRAMENTAS_CREDENCIAL_INDISPONIVEL,
        )
        .await
    }

    /// Faz um pedido ao servidor usando `erro_indisp` em caso de desconexão ou prazo.
    pub async fn pedir_ao_servidor_com_erro(
        &self,
        nome: &str,
        dados: Value,
        prazo: Duration,
        erro_indisp: contrato::CodigoErro,
    ) -> Result<Value, Erro> {
        if !self.conectado() {
            return Err(Erro::novo(erro_indisp, "Sem conexão com o servidor."));
        }
        let id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        self.pedidos
            .lock()
            .expect("pedidos")
            .insert(id.clone(), (erro_indisp, tx));
        self.mandar(json!({"v": 1, "tipo": "pedido", "id": id, "nome": nome, "dados": dados}));
        match tokio::time::timeout(prazo, rx).await {
            Ok(Ok(r)) => r,
            _ => {
                self.pedidos.lock().expect("pedidos").remove(&id);
                Err(Erro::novo(
                    erro_indisp,
                    "O servidor não respondeu ao pedido.",
                ))
            }
        }
    }

    /// `retorno` de um pedido.
    pub fn receber_retorno(&self, msg: &Value) {
        let Some(id) = msg["id"].as_str() else { return };
        if let Some((erro_indisp, tx)) = self.pedidos.lock().expect("pedidos").remove(id) {
            let r = if msg["ok"].as_bool() == Some(true) {
                Ok(msg.get("resultado").cloned().unwrap_or(Value::Null))
            } else {
                Err(serde_json::from_value(msg["erro"].clone())
                    .unwrap_or_else(|_| Erro::novo(erro_indisp, "Pedido recusado.")))
            };
            let _ = tx.send(r);
        }
    }

    /// EP10-05 / C10-28: obtém a chave de API de um perfil (`chave_api`).
    /// Perfis locais usam o arquivo em `segredos/`; perfis geridos sem chave
    /// em disco pedem ao servidor via `pedido` `credencial_agente.obter`,
    /// mantêm o segredo só em memória e registram na `Mascara`.
    pub async fn obter_chave_api_perfil(
        &self,
        perfil: &str,
        meta: &segredos::Perfil,
        sessao: Option<&str>,
        finalidade: contrato::FinalidadeCredencialAgente,
    ) -> Result<Option<ChaveApiObtida>, Erro> {
        if let Some(local) = self.segredos.chave_do_perfil(perfil) {
            self.mascara.registrar(local.expor());
            return Ok(Some(ChaveApiObtida {
                segredo: local,
                variante: None,
            }));
        }
        if !meta.gerido {
            return Err(Erro::novo(
                contrato::PERFIL_SEM_LOGIN,
                "O perfil não tem chave de API gravada localmente.",
            ));
        }
        let mut dados = json!({
            "perfil": perfil,
            "finalidade": finalidade,
        });
        if let Some(s) = sessao {
            dados["sessao"] = json!(s);
        }
        let ret = self
            .pedir_ao_servidor_com_erro(
                "credencial_agente.obter",
                dados,
                Duration::from_secs(15),
                contrato::PERFIL_CREDENCIAL_INDISPONIVEL,
            )
            .await
            .map_err(|e| {
                if e.codigo == contrato::PERFIL_CREDENCIAL_INDISPONIVEL.codigo {
                    e
                } else {
                    Erro::novo(
                        contrato::PERFIL_CREDENCIAL_INDISPONIVEL,
                        format!("Credencial de agente indisponível: {}", e.mensagem),
                    )
                }
            })?;
        let seg_str = ret
            .get("segredo")
            .and_then(Value::as_str)
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= contrato::TETO_SEGREDO_AGENTE_BYTES
                    && !s.contains(['\r', '\n', '\0'])
            })
            .ok_or_else(|| {
                Erro::novo(
                    contrato::PERFIL_CREDENCIAL_INDISPONIVEL,
                    "O servidor devolveu credencial de agente ausente ou mal formada.",
                )
            })?;
        let variante = ret
            .get("variante")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 32)
            .map(|s| s.to_ascii_lowercase());
        let seg = segredos::Segredo::novo(seg_str.to_owned());
        self.mascara.registrar(seg.expor());
        Ok(Some(ChaveApiObtida {
            segredo: seg,
            variante,
        }))
    }

    // ---- eventos ----

    pub fn emitir(&self, evs: Vec<EventoNovo>) {
        if let Err(e) = self.arm.escrever(|t| {
            for ev in evs {
                t.evento(ev)?;
            }
            Ok(())
        }) {
            eprintln!("motor: falha ao gravar evento: {e}");
        }
    }

    pub fn aviso(&self, sessao: Option<&str>, tipo: &str, texto: &str, extra: Value) -> EventoNovo {
        let mut d = json!({"tipo": tipo, "de": "motor", "texto": texto});
        if let Value::Object(o) = extra {
            for (k, v) in o {
                d[k] = v;
            }
        }
        EventoNovo::novo("aviso", sessao, None, d)
    }

    // ---- sessões ----

    pub fn registrar_sessao(&self, id: &str, tx: mpsc::UnboundedSender<Msg>) {
        self.sessoes
            .lock()
            .expect("sessoes")
            .insert(id.to_owned(), tx);
    }

    pub fn sessao_tx(&self, id: &str) -> Option<mpsc::UnboundedSender<Msg>> {
        self.sessoes.lock().expect("sessoes").get(id).cloned()
    }

    fn avisar_sessoes(&self, msg: impl Fn() -> Msg) {
        for tx in self.sessoes.lock().expect("sessoes").values() {
            let _ = tx.send(msg());
        }
    }

    /// M-72, disco cheio. Na primeira falha por falta de espaço, todas as
    /// sessões cancelam o turno. Depois, a cada `INTERVALO_DISCO_CHEIO`, o
    /// motor reabre o armazenamento e tenta gravar o `erro`
    /// `no.armazenamento_cheio`; conseguiu, o disco voltou: as sessões gravam
    /// o que ficou retido e a fila volta a andar.
    pub async fn vigiar_disco(self: Arc<Self>) {
        let mut avisou = false;
        loop {
            if self.saindo() || self.arm.esta_fechado() {
                return;
            }
            tokio::select! {
                _ = self.arm.aviso_cheio.notified() => {}
                _ = tokio::time::sleep(crate::padroes::INTERVALO_DISCO_CHEIO) => {}
            }
            if self.saindo() || self.arm.esta_fechado() {
                return;
            }
            if !self.arm.esta_cheio() {
                continue;
            }
            if !avisou {
                avisou = true;
                self.avisar_sessoes(|| Msg::DiscoCheio);
            }
            if let Err(e) = self.arm.reabrir() {
                if self.saindo() || self.arm.esta_fechado() {
                    return;
                }
                eprintln!("motor: armazenamento ainda sem reabrir: {e}");
                continue;
            }
            let ev = EventoNovo::novo(
                "erro",
                None,
                None,
                json!({"codigo": contrato::ARMAZENAMENTO_CHEIO.codigo, "mensagem": "O disco do armazenamento local ficou cheio: os turnos em andamento foram cancelados e os pedaços de texto que não couberam estão no lacuna de cada sessão.", "pode_repetir": true}),
            );
            if self.arm.escrever(|t| t.evento(ev).map(|_| ())).is_ok() {
                avisou = false;
                self.avisar_sessoes(|| Msg::DiscoVoltou);
                self.avisar_sessoes(|| Msg::Andar);
            }
        }
    }

    /// Saída do motor (SIGTERM): daqui em diante, conexão que cai é a tarefa que a
    /// lia acabando junto com o processo, e não a queda do agente. O ator da
    /// sessão para sem encerrar nada: o anfitrião segue e é adotado na volta
    /// (ADR-001); o agente direto quem encerra é a saída (M-53).
    pub fn sair(&self) {
        self.saindo.store(true, Ordering::SeqCst);
        self.remover_estado_vivo();
        self.arm.lote_aberto.notify_waiters();
        self.arm.fechar_ja.notify_waiters();
        self.arm.aviso_cheio.notify_waiters();
    }

    /// Grava retrato leve e atômico (`0600`, sem segredos) em `estado-vivo.json`
    /// na pasta de execução do motor, permitindo que vigias externos saibam se
    /// há turnos ativos (`sessoes_rodando > 0`) antes de reiniciar o nó/container.
    pub fn gravar_estado_vivo(&self) {
        let sessoes = self.arm.sessoes().unwrap_or_default();
        let abertas = sessoes.iter().filter(|s| s["estado"] != "fechada").count();
        let rodando = sessoes
            .iter()
            .filter(|s| s["estado"] == "rodando" || s["estado"] == "esperando_permissao")
            .count();
        let acordadas = self.vivas();
        self.gravar_estado_vivo_contadores(abertas, rodando, acordadas);
    }

    fn gravar_estado_vivo_contadores(&self, abertas: usize, rodando: usize, acordadas: usize) {
        if self.saindo() {
            return;
        }
        let corpo = json!({
            "pid": std::process::id(),
            "sessoes_abertas": abertas,
            "sessoes_rodando": rodando,
            "sessoes_acordadas": acordadas,
            "atualizado_em": crate::armazenamento::hora_agora(),
        });
        if let Ok(bytes) = serde_json::to_vec(&corpo) {
            let _ = crate::caminhos::gravar_privado(&self.pastas.estado_vivo(), &bytes);
        }
    }

    /// Remove `estado-vivo.json` na saída limpa do motor.
    pub fn remover_estado_vivo(&self) {
        let _ = std::fs::remove_file(self.pastas.estado_vivo());
    }

    pub fn saindo(&self) -> bool {
        self.saindo.load(Ordering::SeqCst)
    }

    /// Encerra apenas as sessões diretas (M-53) e limpa as pastas efêmeras
    /// delas (M-47) na saída limpa do motor. Sessões sob anfitrião persistente
    /// seguem vivas e são adotadas na volta (ADR-001).
    ///
    /// Lê a pasta de execução `a/` uma única vez para pular em memória as
    /// centenas/milhares de sessões `dormindo`/`fechada` sem `pid` nem pasta,
    /// sem abrir descritores nem varrer `/proc`. Devolve quantas sessões
    /// precisaram de checagem/limpeza.
    pub fn encerrar_sessoes_diretas(pastas: &Pastas, sessoes: &[Value]) -> usize {
        let pastas_existentes: Option<HashSet<String>> =
            match std::fs::read_dir(pastas.execucao.join("a")) {
                Ok(dir) => Some(
                    dir.flatten()
                        .filter_map(|e| e.file_name().into_string().ok())
                        .collect(),
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(HashSet::new()),
                Err(_) => None,
            };
        let mut tratadas = 0usize;
        for s in sessoes {
            let Some(id) = s["sessao"].as_str() else {
                continue;
            };
            if s["host_ns"].as_str().is_some_and(|h| !h.is_empty()) {
                continue;
            }
            let pid = s["pid"].as_i64().map(|p| p as i32);
            let tem_pasta = match &pastas_existentes {
                Some(set) => set.contains(id),
                None => true,
            };
            if pid.is_none() && !tem_pasta {
                continue;
            }
            tratadas += 1;
            if crate::anfitriao::tem_anfitriao_vivo(pastas, id) {
                continue;
            }
            if let Some(pid) = pid {
                crate::processo::matar_arvore(pid);
            }
            if tem_pasta {
                crate::processo::limpar_pastas_da_sessao(&pastas.pastas_da_sessao(id));
            }
        }
        tratadas
    }

    fn notificar_vaga_aberta(&self) {
        let esperando: Vec<String> = std::mem::take(
            &mut *self
                .esperando_vaga
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        for s in esperando {
            if let Some(tx) = self.sessao_tx(&s) {
                let _ = tx.send(Msg::Acordar);
            }
        }
    }

    pub fn marcar_viva(&self, id: &str, viva: bool) {
        self.marcar_viva_perfil(id, viva.then_some(""));
    }

    /// Atualiza o conjunto de sessões acordadas e, quando `perfil` é `Some(p)`
    /// (não vazio), associa a sessão acordada ao perfil `p` para `no.estado.perfis[]`.
    pub fn marcar_viva_perfil(&self, id: &str, perfil: Option<&str>) {
        let viva = perfil.is_some();
        {
            let mut vp = self
                .vivas_por_perfil
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match perfil {
                Some(p) if !p.is_empty() => {
                    vp.insert(id.to_owned(), p.to_owned());
                }
                None => {
                    vp.remove(id);
                }
                _ => {}
            }
        }
        let abriu = {
            let mut st = self.vivas.lock().unwrap_or_else(|e| e.into_inner());
            if viva {
                st.vivas.insert(id.to_owned());
                false
            } else {
                st.vivas.remove(id) && !st.reservas.contains_key(id)
            }
        };
        if abriu {
            // Abriu vaga: quem esperava tenta acordar (M-25).
            self.notificar_vaga_aberta();
        }
    }

    /// Promove atomicamente uma reserva em voo (`GuardaVagaSessao`) para sessão
    /// acordada em `vivas` e `vivas_por_perfil` sem janela vazia entre os dois (BF-04).
    pub fn confirmar_vaga_perfil(&self, mut guarda: GuardaVagaSessao, perfil: Option<&str>) {
        guarda.ativa = false;
        if let Some(p) = perfil
            && !p.is_empty()
        {
            self.vivas_por_perfil
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(guarda.id.clone(), p.to_owned());
        }
        let mut st = self.vivas.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = st.reservas.get_mut(&guarda.id) {
            if *n <= 1 {
                st.reservas.remove(&guarda.id);
            } else {
                *n -= 1;
            }
        }
        st.vivas.insert(guarda.id.clone());
    }

    /// T3 (ping de conta): o perfil tem alguma sessão com o processo do agente de pé, que já
    /// mantém o login vivo; o ping não toca nele.
    pub fn perfil_com_sessao_viva(&self, perfil: &str) -> bool {
        self.vivas_por_perfil
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|p| p == perfil)
    }

    pub fn perfil_em_manutencao(&self, perfil: &str) -> bool {
        self.perfis_em_manutencao
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .em_manutencao
            .contains(perfil)
    }

    /// Reserva atomicamente uma abertura/troca em voo neste perfil caso não esteja em manutenção (BF-29).
    pub fn reservar_abertura_perfil(
        self: &Arc<Self>,
        perfil: &str,
    ) -> Result<GuardaAberturaPerfil, Erro> {
        let mut st = self
            .perfis_em_manutencao
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if st.em_manutencao.contains(perfil) {
            return Err(Erro::novo(
                contrato::PERFIL_EM_MANUTENCAO,
                "O perfil está em manutenção (login, importação ou remoção em andamento).",
            ));
        }
        *st.aberturas_em_voo.entry(perfil.to_owned()).or_insert(0) += 1;
        Ok(GuardaAberturaPerfil {
            motor: self.clone(),
            perfil: perfil.to_owned(),
        })
    }

    fn semaforo_partida(&self, perfil: &str) -> Arc<tokio::sync::Semaphore> {
        let mut map = self
            .partidas_perfil
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.entry(perfil.to_owned())
            .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(1)))
            .clone()
    }

    /// C10-08.2 / C10-08.4: serializa a partida de sessões no mesmo perfil
    /// (subida do processo até `initialize` + `session/new|resume|load`), salvo
    /// quando a tabela declara `renovacao_concorrente = "segura"`.
    pub async fn adquirir_partida_perfil(
        &self,
        perfil: &str,
        agente: &str,
    ) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, Erro> {
        if self.perfil_em_manutencao(perfil) {
            return Err(Erro::novo(
                contrato::PERFIL_EM_MANUTENCAO,
                "O perfil está em manutenção (login, importação ou remoção em andamento).",
            ));
        }
        let dispensa = self
            .tabela
            .agentes
            .iter()
            .any(|e| e.id == agente && e.renovacao_concorrente.as_deref() == Some("segura"));
        if dispensa {
            return Ok(None);
        }
        let sem = self.semaforo_partida(perfil);
        let permit =
            match tokio::time::timeout(self.cfg.prazo_partida_perfil, sem.acquire_owned()).await {
                Ok(Ok(p)) => p,
                Ok(Err(_)) | Err(_) => {
                    return Err(Erro::novo(
                        contrato::PERFIL_PARTIDA_OCUPADA,
                        "Outra sessão já está iniciando neste perfil; tente novamente.",
                    ));
                }
            };
        if self.perfil_em_manutencao(perfil) {
            drop(permit);
            return Err(Erro::novo(
                contrato::PERFIL_EM_MANUTENCAO,
                "O perfil entrou em manutenção enquanto esta sessão aguardava partida.",
            ));
        }
        Ok(Some(permit))
    }

    /// C10-08.2: entra em manutenção exclusiva no perfil `perfil`.
    /// Recusa se já estiver em manutenção (`perfil.em_manutencao`), se houver
    /// sessão em turno (`perfil.em_uso`, `detalhes.sessoes_em_turno`) ou se
    /// houver sessão acordada sem retomada nativa (`perfil.em_uso`,
    /// `detalhes.sessoes_sem_retomada`). Hiberna as sessões ociosas elegíveis.
    pub async fn entrar_manutencao_perfil(
        self: &Arc<Self>,
        perfil: &str,
    ) -> Result<GuardaManutencaoPerfil, Erro> {
        {
            let mut m = self
                .perfis_em_manutencao
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !m.em_manutencao.insert(perfil.to_owned()) {
                return Err(Erro::novo(
                    contrato::PERFIL_EM_MANUTENCAO,
                    "Já há uma manutenção em andamento neste perfil.",
                ));
            }
        }
        let guarda = GuardaManutencaoPerfil {
            motor: self.clone(),
            perfil: perfil.to_owned(),
        };
        // BF-29: aguarda qualquer abertura/troca de perfil já em andamento concluir
        // (inclusive registro em `self.sessoes`) antes de inspecionar as sessões.
        let prazo_abertura = tokio::time::Instant::now() + self.cfg.prazo_partida_perfil;
        loop {
            let notified = self.manutencao_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let pendentes = self
                .perfis_em_manutencao
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .aberturas_em_voo
                .get(perfil)
                .copied()
                .unwrap_or(0);
            if pendentes == 0 {
                break;
            }
            if tokio::time::timeout_at(prazo_abertura, notified)
                .await
                .is_err()
            {
                return Err(Erro::novo(
                    contrato::PERFIL_PARTIDA_OCUPADA,
                    "O perfil tem uma abertura em andamento que não terminou no prazo.",
                ));
            }
        }
        // Aguarda eventual partida em voo neste perfil encerrar antes de inspecionar sessões.
        let sem = self.semaforo_partida(perfil);
        let _partida =
            match tokio::time::timeout(self.cfg.prazo_partida_perfil, sem.acquire_owned()).await {
                Ok(Ok(p)) => p,
                Ok(Err(_)) | Err(_) => {
                    return Err(Erro::novo(
                        contrato::PERFIL_PARTIDA_OCUPADA,
                        "O perfil tem uma partida em andamento que não terminou no prazo.",
                    ));
                }
            };
        let txs: Vec<(String, mpsc::UnboundedSender<Msg>)> = self
            .sessoes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(id, tx)| (id.clone(), tx.clone()))
            .collect();

        let mut em_turno: Vec<String> = Vec::new();
        let mut sem_retomada: Vec<String> = Vec::new();
        let mut a_hibernar: Vec<(String, mpsc::UnboundedSender<Msg>)> = Vec::new();

        for (sid, tx) in txs {
            let (rtx, rrx) = oneshot::channel();
            if tx.send(Msg::InspecionarManutencao { r: rtx }).is_err() {
                continue;
            }
            let Ok(info) = rrx.await else {
                continue;
            };
            if info.fechada || info.perfil != perfil {
                continue;
            }
            if info.em_turno {
                em_turno.push(sid);
            } else if info.acordada {
                if !info.suporta_retomada {
                    sem_retomada.push(sid);
                } else {
                    a_hibernar.push((sid, tx));
                }
            }
        }

        if !em_turno.is_empty() {
            em_turno.sort();
            let mut e = Erro::novo(
                contrato::PERFIL_EM_USO,
                "Há sessão em turno usando este perfil; aguarde ou pare o turno antes.",
            );
            e.detalhes = Some(json!({ "sessoes_em_turno": em_turno }));
            return Err(e);
        }
        if !sem_retomada.is_empty() {
            sem_retomada.sort();
            let mut e = Erro::novo(
                contrato::PERFIL_EM_USO,
                "Há sessão acordada sem retomada nativa usando este perfil; feche-a antes.",
            );
            e.detalhes = Some(json!({ "sessoes_sem_retomada": sem_retomada }));
            return Err(e);
        }

        for (sid, tx) in a_hibernar {
            let (rtx, rrx) = oneshot::channel();
            if tx.send(Msg::HibernarParaManutencao { r: rtx }).is_err() {
                continue;
            }
            match rrx.await {
                Ok(Ok(_)) => {}
                Ok(Err(ErroManutencaoSessao::EmTurno)) => {
                    let mut e = Erro::novo(
                        contrato::PERFIL_EM_USO,
                        "Uma sessão entrou em turno durante a preparação da manutenção.",
                    );
                    e.detalhes = Some(json!({ "sessoes_em_turno": [sid] }));
                    return Err(e);
                }
                Ok(Err(ErroManutencaoSessao::SemRetomada)) => {
                    let mut e = Erro::novo(
                        contrato::PERFIL_EM_USO,
                        "Sessão acordada sem retomada nativa bloqueou a manutenção.",
                    );
                    e.detalhes = Some(json!({ "sessoes_sem_retomada": [sid] }));
                    return Err(e);
                }
                Err(_) => {}
            }
        }
        drop(_partida);
        Ok(guarda)
    }

    pub fn vivas(&self) -> usize {
        self.vivas
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .vivas
            .len()
    }

    /// CONV-88: registra se a sessão está com trabalho em 2º plano ativo.
    pub fn marcar_segundo_plano(&self, id: &str, ativo: bool) {
        let mut s = self
            .segundo_plano_ativas
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if ativo {
            s.insert(id.to_owned());
        } else {
            s.remove(id);
        }
    }

    /// CONV-88: quantas sessões têm trabalho em 2º plano ativo neste momento.
    pub fn segundo_plano_ativos(&self) -> usize {
        self.segundo_plano_ativas
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// CONV-88: reinício gracioso automático só é permitido sem sessões em 2º plano ativo.
    pub fn pode_reiniciar_graciosamente(&self) -> bool {
        self.segundo_plano_ativos() == 0
    }

    /// Sem teto de sessões acordadas: toda sessão pode acordar livremente.
    pub fn ha_vaga(&self, _id: &str) -> bool {
        true
    }

    /// BF-04: reserva atomicamente a vaga em voo no mesmo mutex de `vivas`
    /// (sem teto fixo de sessões acordadas).
    pub fn reservar_vaga(self: &Arc<Self>, id: &str) -> Option<GuardaVagaSessao> {
        let mut st = self.vivas.lock().unwrap_or_else(|e| e.into_inner());
        *st.reservas.entry(id.to_owned()).or_insert(0) += 1;
        Some(GuardaVagaSessao {
            motor: self.clone(),
            id: id.to_owned(),
            ativa: true,
        })
    }

    pub fn esperar_vaga(&self, id: &str) {
        let mut e = self.esperando_vaga.lock().expect("esperando");
        if !e.iter().any(|x| x == id) {
            e.push(id.to_owned());
        }
    }

    /// Acorda todas as sessões (o registro de eventos saiu do degrau 1, o
    /// nó voltou a ter conexão...).
    pub fn cutucar_sessoes(&self) {
        for tx in self.sessoes.lock().expect("sessoes").values() {
            let _ = tx.send(Msg::Andar);
        }
    }

    // ---- comandos ----

    /// Trata uma mensagem `comando` do servidor. Roda numa tarefa própria.
    pub async fn receber_comando(self: Arc<Self>, msg: Value, versao_ok: bool) {
        let id = msg["id"].as_str().unwrap_or_default().to_owned();
        let erro = |e: Erro| RespostaGuardada {
            ok: false,
            resultado: None,
            erro: Some(e),
        };
        if !versao_ok {
            let r = erro(Erro::novo(
                contrato::VERSAO_INCOMPATIVEL,
                "O nó não fala a versão do contrato escolhida pelo servidor; nenhum comando é aceito.",
            ));
            return self.responder(&id, &r, false).await;
        }
        let v = msg["v"].as_u64().unwrap_or(0) as u32;
        let nome = msg["nome"].as_str().unwrap_or_default().to_owned();
        let chave = msg["chave"].as_str().map(str::to_owned);
        let dados = msg.get("dados").cloned().unwrap_or(json!({}));
        let cmd = match contrato::conferir_comando(v, &nome, chave.as_deref()) {
            Ok(c) => c,
            Err(c) => {
                let frase = match c.codigo {
                    "contrato.chave_ausente" => {
                        "Comando que muda estado precisa de chave de idempotência (16 a 128 caracteres)."
                    }
                    "contrato.comando_desconhecido" => "Comando desconhecido.",
                    _ => "Versão do contrato não suportada.",
                };
                return self
                    .responder(&id, &erro(Erro::novo(c, frase)), false)
                    .await;
            }
        };
        if !dados.is_object() {
            return self.responder(&id, &erro(campo_invalido("")), false).await;
        }
        if !cmd.muda_estado {
            let r = match self.clone().executar(&nome, &dados, None).await {
                Ok(v) => RespostaGuardada {
                    ok: true,
                    resultado: Some(v),
                    erro: None,
                },
                Err(e) => erro(e),
            };
            return self.responder(&id, &r, false).await;
        }
        let Some(chave) = chave else {
            return self
                .responder(
                    &id,
                    &erro(Erro::novo(
                        contrato::CHAVE_AUSENTE,
                        "Comando que muda estado precisa de chave de idempotência (16 a 128 caracteres).",
                    )),
                    false,
                )
                .await;
        };
        let conteudo = resumo_conteudo(&nome, &dados);
        // M-15: chave já vista?
        match self.arm.comando(&chave) {
            Ok(Some(reg)) => {
                if reg.conteudo != conteudo {
                    let e = Erro::novo(
                        contrato::CONFLITO_IDEMPOTENCIA,
                        "Esta chave de idempotência já foi usada com outro conteúdo.",
                    );
                    return self.responder(&id, &erro(e), false).await;
                }
                if !self.recebido(&id).await {
                    return;
                }
                if let Some(r) = reg.resposta {
                    return self.responder(&id, &r, true).await;
                }
                // Primeira execução ainda andando: espera a resposta única pelo canal em voo.
                // Fora de `comandos_em_voo` e sem resposta, ela parou no meio (Lyber 1214 #28):
                // responde `comando.interrompido` sem repetir.
                let rx_voo = self
                    .comandos_em_voo
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&chave)
                    .map(|(_, tx)| tx.subscribe());
                if let Some(mut rx) = rx_voo {
                    let r_voo = rx
                        .wait_for(Option::is_some)
                        .await
                        .ok()
                        .and_then(|g| g.as_ref().cloned());
                    if let Some(r) = r_voo {
                        return self.responder(&id, &r, true).await;
                    }
                }
                match self.arm.comando(&chave) {
                    Ok(Some(RegistroComando {
                        resposta: Some(r), ..
                    })) => return self.responder(&id, &r, true).await,
                    Ok(reg) => return self.responder_interrompido(&id, &chave, reg).await,
                    Err(e) => {
                        return self.responder(&id, &erro(e.para_contrato()), false).await;
                    }
                }
            }
            Ok(None) => {}
            Err(e) => return self.responder(&id, &erro(e.para_contrato()), false).await,
        }
        // Em voo desde antes de gravar o registro até depois de gravar ou limpar a resposta.
        enum EntradaEmVoo {
            Novo(watch::Sender<Option<RespostaGuardada>>),
            Aguardar(watch::Receiver<Option<RespostaGuardada>>),
            Conflito,
        }
        let entrada = {
            let mut mapa = self
                .comandos_em_voo
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((conteudo_voo, existente)) = mapa.get(&chave) {
                if conteudo_voo != &conteudo {
                    EntradaEmVoo::Conflito
                } else {
                    EntradaEmVoo::Aguardar(existente.subscribe())
                }
            } else {
                let (tx, _) = watch::channel(None);
                mapa.insert(chave.clone(), (conteudo.clone(), tx.clone()));
                EntradaEmVoo::Novo(tx)
            }
        };
        let tx_voo = match entrada {
            EntradaEmVoo::Conflito => {
                let e = Erro::novo(
                    contrato::CONFLITO_IDEMPOTENCIA,
                    "Esta chave de idempotência já foi usada com outro conteúdo.",
                );
                return self.responder(&id, &erro(e), false).await;
            }
            EntradaEmVoo::Aguardar(mut rx) => {
                if !self.recebido(&id).await {
                    return;
                }
                let r_voo = rx
                    .wait_for(Option::is_some)
                    .await
                    .ok()
                    .and_then(|g| g.as_ref().cloned());
                if let Some(r) = r_voo {
                    return self.responder(&id, &r, true).await;
                }
                match self.arm.comando(&chave) {
                    Ok(Some(RegistroComando {
                        resposta: Some(r), ..
                    })) => return self.responder(&id, &r, true).await,
                    Ok(reg) => return self.responder_interrompido(&id, &chave, reg).await,
                    Err(e) => {
                        return self.responder(&id, &erro(e.para_contrato()), false).await;
                    }
                }
            }
            EntradaEmVoo::Novo(tx) => tx,
        };
        let _em_voo = GuardaComandoEmVoo {
            motor: self.clone(),
            chave: chave.clone(),
        };
        // Reconfere se outra execução concluiu e gravou logo antes de entrarmos em `comandos_em_voo`.
        if let Ok(Some(reg)) = self.arm.comando(&chave) {
            if reg.conteudo != conteudo {
                let e = Erro::novo(
                    contrato::CONFLITO_IDEMPOTENCIA,
                    "Esta chave de idempotência já foi usada com outro conteúdo.",
                );
                return self.responder(&id, &erro(e), false).await;
            }
            if !self.recebido(&id).await {
                return;
            }
            return match reg.resposta {
                Some(r) => self.responder(&id, &r, true).await,
                None => self.responder_interrompido(&id, &chave, Some(reg)).await,
            };
        }
        // M-17: grava antes do `recebido`.
        let reg = RegistroComando {
            nome: nome.clone(),
            conteudo,
            hora_ms: agora_ms(),
            resposta: None,
        };
        if let Err(e) = self.arm.escrever(|t| t.comando(&chave, &reg)) {
            let r = erro(e.para_contrato());
            let _ = tx_voo.send(Some(r.clone()));
            return self.responder(&id, &r, false).await;
        }
        if !self.recebido(&id).await {
            return;
        }
        let r = match self.clone().executar(&nome, &dados, Some(&chave)).await {
            Ok(v) => RespostaGuardada {
                ok: true,
                resultado: Some(v),
                erro: None,
            },
            Err(e) => erro(e),
        };
        let erro_transitorio =
            !r.ok && (nome == "sessao.abrir" || r.erro.as_ref().is_some_and(|e| e.pode_repetir));
        if erro_transitorio {
            // Erros transitórios repetíveis (`pode_repetir: true`) e falhas de `sessao.abrir`
            // (onde nenhuma sessão foi criada) não devem ficar presos no cache de idempotência:
            // removemos a chave para que a próxima tentativa com a mesma `Idempotency-Key`
            // reexecute em vez de repetir o erro antigo ou disparar 409 ao rotacionar perfil.
            if let Err(e) = self.arm.escrever(|t| t.remover_comando(&chave)) {
                eprintln!("motor: falha ao limpar chave após erro transitório: {e}");
            }
            let _ = tx_voo.send(Some(r.clone()));
            return self.responder(&id, &r, false).await;
        }
        let reg = RegistroComando {
            resposta: Some(r.clone()),
            ..reg
        };
        if let Err(e) = self.arm.escrever(|t| t.comando(&chave, &reg)) {
            // Entrega 8: a resposta só sai com o resultado durável. Sem
            // isso, vai o erro de armazenamento no lugar do resultado.
            eprintln!("motor: falha ao guardar a resposta do comando: {e}");
            let r_err = erro(e.para_contrato());
            let _ = tx_voo.send(Some(r_err.clone()));
            return self.responder(&id, &r_err, false).await;
        }
        let _ = tx_voo.send(Some(r.clone()));
        self.responder(&id, &r, false).await;
    }

    /// Reenvio de chave cuja primeira execução parou sem resposta: `comando.interrompido`,
    /// guardado como a resposta da chave (Lyber 1214 #28).
    async fn responder_interrompido(&self, id: &str, chave: &str, reg: Option<RegistroComando>) {
        let r = RespostaGuardada {
            ok: false,
            resultado: None,
            erro: Some(Erro::novo(
                contrato::COMANDO_INTERROMPIDO,
                "A execução deste comando parou antes da resposta e o efeito pode ter ficado pela metade. Confira o estado e mande de novo com outra chave.",
            )),
        };
        if let Some(reg) = reg {
            let reg = RegistroComando {
                resposta: Some(r.clone()),
                ..reg
            };
            if let Err(e) = self.arm.escrever(|t| t.comando(chave, &reg)) {
                eprintln!("motor: falha ao guardar comando.interrompido: {e}");
                let r = RespostaGuardada {
                    ok: false,
                    resultado: None,
                    erro: Some(e.para_contrato()),
                };
                return self.responder(id, &r, false).await;
            }
        }
        self.responder(id, &r, true).await;
    }

    async fn para_sessao(
        &self,
        dados: &Value,
        faz: impl FnOnce(oneshot::Sender<Resultado>) -> Msg,
    ) -> Resultado {
        let s = texto(dados, "sessao")?;
        let Some(tx) = self.sessao_tx(s) else {
            return Err(match self.arm.sessao(s) {
                Ok(Some(_)) => Erro::novo(contrato::SESSAO_FECHADA, "A sessão está fechada."),
                _ => Erro::novo(contrato::SESSAO_NAO_ENCONTRADA, "Sessão não encontrada."),
            });
        };
        let (rtx, rrx) = oneshot::channel();
        if tx.send(faz(rtx)).is_err() {
            return Err(Erro::novo(
                contrato::SESSAO_FECHADA,
                "A sessão está fechada.",
            ));
        }
        rrx.await.unwrap_or_else(|_| {
            Err(Erro::novo(
                contrato::INTERNO,
                "A sessão terminou sem responder.",
            ))
        })
    }

    /// `sessao.anexo_gravar` (revisão 8): só para sessão que existe e está aberta, e sempre na
    /// pasta que o nó tem guardada para ela; o servidor não escolhe o lugar.
    async fn anexo_gravar(&self, d: &Value) -> Resultado {
        let s = texto(d, "sessao")?.to_owned();
        let guardada = self.arm.sessao(&s).ok().flatten();
        if self.sessao_tx(&s).is_none() {
            return Err(match &guardada {
                Some(_) => Erro::novo(contrato::SESSAO_FECHADA, "A sessão está fechada."),
                None => Erro::novo(contrato::SESSAO_NAO_ENCONTRADA, "Sessão não encontrada."),
            });
        }
        let pasta = match guardada.as_ref() {
            Some(v) if v["estado"] == "fechada" => {
                return Err(Erro::novo(
                    contrato::SESSAO_FECHADA,
                    "A sessão está fechada.",
                ));
            }
            Some(v) => v["pasta"].as_str().map(PathBuf::from),
            None => None,
        };
        let Some(pasta) = pasta else {
            return Err(Erro::novo(
                contrato::SESSAO_NAO_ENCONTRADA,
                "Sessão não encontrada.",
            ));
        };
        let dados = d.clone();
        tokio::task::spawn_blocking(move || crate::anexos::executar(&pasta, &s, &dados))
            .await
            .unwrap_or_else(|_| {
                Err(Erro::novo(
                    contrato::INTERNO,
                    "A gravação do anexo terminou sem responder.",
                ))
            })
    }

    async fn executar(self: Arc<Self>, nome: &str, d: &Value, chave: Option<&str>) -> Resultado {
        let chave = chave.map(str::to_owned);
        match nome {
            "sessao.abrir" => sessao::abrir(self.clone(), d.clone(), chave).await,
            "sessao.enviar" => {
                self.para_sessao(d, |r| Msg::Enviar {
                    dados: d.clone(),
                    chave,
                    r,
                })
                .await
            }
            "sessao.parar" => self.para_sessao(d, |r| Msg::Parar { r }).await,
            "sessao.definir" => {
                self.para_sessao(d, |r| Msg::Definir {
                    dados: d.clone(),
                    r,
                })
                .await
            }
            "sessao.trocar_perfil" => {
                self.para_sessao(d, |r| Msg::TrocarPerfil {
                    dados: d.clone(),
                    r,
                })
                .await
            }
            "sessao.segundo_plano" => {
                self.para_sessao(d, |r| Msg::SegundoPlano {
                    dados: d.clone(),
                    r,
                })
                .await
            }
            "sessao.presenca" => {
                self.para_sessao(d, |r| Msg::Presenca {
                    dados: d.clone(),
                    r,
                })
                .await
            }
            "sessao.fechar" => self.para_sessao(d, |r| Msg::Fechar { r }).await,
            "sessao.anexo_gravar" => self.anexo_gravar(d).await,
            "fila.editar" => {
                self.para_sessao(d, |r| Msg::FilaEditar {
                    dados: d.clone(),
                    chave,
                    r,
                })
                .await
            }
            "fila.tirar" => {
                self.para_sessao(d, |r| Msg::FilaTirar {
                    dados: d.clone(),
                    chave,
                    r,
                })
                .await
            }
            "fila.soltar" => {
                // P-2: só `automatico: true` (o serviço, por conta própria) preserva a
                // parada de propósito; ausente ou outro valor é a pessoa soltando.
                let automatico = d["automatico"].as_bool() == Some(true);
                self.para_sessao(d, |r| Msg::FilaSoltar { automatico, r })
                    .await
            }
            "fila.promover" => {
                self.para_sessao(d, |r| Msg::FilaPromover {
                    dados: d.clone(),
                    chave,
                    r,
                })
                .await
            }
            "permissao.responder" => self.responder_permissao(d).await,
            "pergunta.responder" => {
                self.para_sessao(d, |r| Msg::ResponderPergunta {
                    dados: d.clone(),
                    r,
                })
                .await
            }
            "sessao.listar" => self.listar(d),
            "sessao.historico" => self.historico(d),
            "fila.listar" => {
                let s = texto(d, "sessao")?;
                let v = self.arm.sessao(s).map_err(|e| e.para_contrato())?;
                let v = v.ok_or_else(|| {
                    Erro::novo(contrato::SESSAO_NAO_ENCONTRADA, "Sessão não encontrada.")
                })?;
                Ok(json!({"fila": sessao::fila_para_contrato(&v)}))
            }
            "no.estado" => Ok(self.no_estado(true)),
            "agente.sondar" => sessao::sondar(self.clone(), d).await,
            "perfil.criar" => self.perfil_criar(d),
            "perfil.gerir" => self.perfil_gerir(d),
            "perfil.remover" => self.perfil_remover(d).await,
            "perfil.login_iniciar" => self.logins.iniciar(self.clone(), d).await,
            "perfil.login_ver" => self.logins.ver(d),
            "perfil.login_entrada" => self.logins.entrada(self.clone(), d).await,
            "perfil.login_conferir" => self.logins.conferir(self.clone(), d).await,
            "perfil.login_cancelar" => self.logins.cancelar(d).await,
            "perfil.conferir" => crate::login_conduzido::comando_conferir(self.clone(), d).await,
            // Leo: login e conferência sob demanda de CLI do nó (`gh`, `wrangler`).
            "cli.login" => crate::login_cli::comando_login(self.clone(), d).await,
            "cli.conferir" => crate::login_cli::comando_conferir(self.clone()).await,
            // Leo: processamento local de voz (STT/TTS) no próprio nó (GPU/CPU em loopback).
            "voz.transcrever" => crate::voz_no::comando_transcrever(self.clone(), d).await,
            "voz.falar" => crate::voz_no::comando_falar(self.clone(), d).await,
            "voz.conferir" => crate::voz_no::comando_conferir(self.clone()).await,
            "area.arquivo_ler" => crate::arquivo_ler::comando_ler(self.clone(), d).await,
            "perfil.importar" => self.perfil_importar(d),
            "revisor.perguntar" => crate::revisor::perguntar(self.clone(), d).await,
            _ => Err(Erro::novo(
                contrato::COMANDO_DESCONHECIDO,
                "Comando desconhecido.",
            )),
        }
    }

    /// EP10-04 / C10-17.4: `perfil.importar { perfil, agente, origem: { tipo: "pasta", caminho } }`.
    fn perfil_importar(&self, d: &Value) -> Resultado {
        let pol = self.politica();
        pol.exigir_valida()?;
        pol.exigir_importar_perfil()?;
        let nome = texto(d, "perfil")?;
        if !segredos::nome_perfil_valido(nome) {
            return Err(campo_invalido("/perfil"));
        }
        let agente = texto(d, "agente")?;
        if !id_valido(agente) {
            return Err(campo_invalido("/agente"));
        }
        let Some(entrada) = self.tabela.entrada_para_instalada(agente) else {
            return Err(Erro::novo(
                contrato::AGENTE_DESCONHECIDO,
                "Agente fora da tabela de agentes.",
            ));
        };
        if !entrada.aceita(TipoCredencial::LoginNoAgente) {
            return Err(Erro::novo(
                contrato::PERFIL_TIPO_NAO_ACEITO,
                "Este agente não aceita perfil de login no próprio agente.",
            ));
        }
        let origem = d
            .get("origem")
            .filter(|v| v.is_object())
            .ok_or_else(|| campo_invalido("/origem"))?;
        if origem.get("tipo").and_then(Value::as_str) != Some("pasta") {
            return Err(campo_invalido("/origem/tipo"));
        }
        let caminho = origem
            .get("caminho")
            .and_then(Value::as_str)
            .ok_or_else(|| campo_invalido("/origem/caminho"))?;
        let res = crate::importar::importar_pasta(
            &self.segredos,
            &self.pastas,
            Some(&pol),
            &self.cfg,
            nome,
            agente,
            Path::new(caminho),
            true,
        )?;
        Ok(json!({
            "perfil": nome,
            "arquivos": res.arquivos,
            "bytes": res.bytes,
        }))
    }

    /// EP10-01 + F8 (§2.9): `perfil.criar { perfil, agente, tipo, repasse? }`.
    fn perfil_criar(&self, d: &Value) -> Resultado {
        let pol = self.politica();
        pol.exigir_valida()?;
        pol.exigir_perfis_geridos()?;
        let nome = texto(d, "perfil")?;
        if !segredos::nome_perfil_valido(nome) {
            return Err(campo_invalido("/perfil"));
        }
        let agente = texto(d, "agente")?;
        if !id_valido(agente) {
            return Err(campo_invalido("/agente"));
        }
        let tipo_str = texto(d, "tipo")?;
        let Some(tipo) = TipoCredencial::de_str(tipo_str) else {
            return Err(campo_invalido("/tipo"));
        };
        let repasse = match d.get("repasse") {
            None => false,
            Some(v) => match v.as_bool() {
                Some(b) => b,
                None => return Err(campo_invalido("/repasse")),
            },
        };
        let Some(entrada) = self.tabela.entrada_para_instalada(agente) else {
            return Err(Erro::novo(
                contrato::AGENTE_DESCONHECIDO,
                "Agente fora da tabela de agentes.",
            ));
        };
        if !entrada.aceita_perfil(tipo, repasse) {
            return Err(Erro::novo(
                contrato::PERFIL_TIPO_NAO_ACEITO,
                "Este agente não aceita este tipo de credencial na tabela.",
            ));
        }
        if tipo == TipoCredencial::LoginNoAgente && !pol.regras.permitir_login_no_agente {
            return Err(Erro::da_politica(
                contrato::PERFIL_TIPO_NAO_ACEITO,
                "Perfil de login no próprio agente bloqueado pela política local.",
                "permitir_login_no_agente",
            ));
        }
        let estado = self
            .segredos
            .criar_perfil_gerido_com_opcoes(nome, agente, tipo, repasse)?;
        Ok(json!({ "perfil": nome, "estado": estado }))
    }

    /// EP10-01: `perfil.gerir { perfil }`.
    fn perfil_gerir(&self, d: &Value) -> Resultado {
        let pol = self.politica();
        pol.exigir_valida()?;
        pol.exigir_perfis_geridos()?;
        let nome = texto(d, "perfil")?;
        if !segredos::nome_perfil_valido(nome) {
            return Err(campo_invalido("/perfil"));
        }
        self.segredos.marcar_gerido(nome)?;
        Ok(json!({ "perfil": nome, "gerido": true }))
    }

    /// EP10-01 / C10-08.2: `perfil.remover { perfil }`.
    async fn perfil_remover(self: Arc<Self>, d: &Value) -> Resultado {
        let pol = self.politica();
        pol.exigir_valida()?;
        pol.exigir_perfis_geridos()?;
        let nome = texto(d, "perfil")?;
        if !segredos::nome_perfil_valido(nome) {
            return Err(campo_invalido("/perfil"));
        }
        let Some(p) = self.segredos.perfil(nome) else {
            return Ok(json!({ "situacao": "inexistente" }));
        };
        if !p.gerido {
            return Err(Erro::novo(
                contrato::PERFIL_TIPO_NAO_ACEITO,
                "Só perfis geridos pelo servidor podem ser removidos por comando.",
            ));
        }
        let _guarda = self.entrar_manutencao_perfil(nome).await?;
        let revogacao = if p.tipo == TipoCredencial::LoginNoAgente {
            if let Some(entrada) = self.tabela.entrada_para_instalada(&p.agente) {
                self.executar_logout_perfil(entrada, nome).await
            } else {
                "nao_feita"
            }
        } else {
            "nao_feita"
        };
        self.segredos.remover_perfil(nome)?;
        self.cache_verificacao.remover_perfil(nome);
        self.controlador_uso.remover_perfil(nome);
        Ok(json!({
            "situacao": "removido",
            "revogacao_no_fornecedor": revogacao,
        }))
    }

    /// Executa `credenciais.logout` (melhor esforço, com ambiente limpo,
    /// `umask 077`, sem tela e com barramento de sessão inválido) antes de
    /// remover um perfil. Nunca falha a remoção.
    pub async fn executar_logout_perfil(&self, entrada: &Entrada, perfil: &str) -> &'static str {
        let Some(logout) = &entrada.credenciais.logout else {
            return "nao_feita";
        };
        let Some(exe) = processo::achar_executavel(&logout.executavel) else {
            return "nao_feita";
        };
        let pasta_config = self.segredos.pasta_config_do_perfil(perfil);
        if self
            .segredos
            .conferir_permissoes_raiz_perfil(perfil)
            .is_err()
        {
            return "falhou";
        }
        let pasta_tmp = self
            .pastas
            .execucao
            .join(format!("logout-{}", uuid::Uuid::new_v4()));
        if crate::caminhos::criar_pasta_privada(&pasta_tmp).is_err() {
            return "falhou";
        }
        let mut vars: std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString> =
            crate::login::ambiente(
                entrada,
                &pasta_config,
                Some(&pasta_tmp),
                std::env::vars_os(),
            )
            .into_iter()
            .collect();
        for tirar in ["DISPLAY", "WAYLAND_DISPLAY", "BROWSER"] {
            vars.remove(&std::ffi::OsString::from(tirar));
        }
        vars.insert(
            std::ffi::OsString::from("DBUS_SESSION_BUS_ADDRESS"),
            std::ffi::OsString::from("unix:path=/nonexistent"),
        );
        let amb = processo::AmbienteAgente {
            vars,
            segredo: None,
        };
        let ok = match processo::subir(
            &exe,
            &logout.argumentos,
            &pasta_tmp,
            amb,
            self.politica().regras.privilegio_liberado,
        ) {
            Ok(mut filho) => {
                let pid = filho.id().unwrap_or(0) as i32;
                let res = tokio::time::timeout(Duration::from_secs(15), filho.wait()).await;
                match res {
                    Ok(Ok(st)) if st.success() => true,
                    _ => {
                        if pid > 0 {
                            processo::matar_arvore(pid);
                        }
                        let _ = filho.wait().await;
                        false
                    }
                }
            }
            Err(_) => false,
        };
        processo::limpar_pastas_da_sessao(&pasta_tmp);
        if ok { "feita" } else { "falhou" }
    }

    fn listar(&self, d: &Value) -> Resultado {
        let estados: Option<Vec<&str>> = d
            .get("estados")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect());
        let agente = d.get("agente").and_then(Value::as_str);
        let pasta = d.get("pasta").and_then(Value::as_str);
        let mut v = Vec::new();
        for s in self.arm.sessoes().map_err(|e| e.para_contrato())? {
            let est = s["estado"].as_str().unwrap_or_default();
            if estados.as_ref().is_some_and(|e| !e.contains(&est))
                || agente.is_some_and(|a| s["agente"] != a)
                || pasta.is_some_and(|p| s["pasta"] != p)
            {
                continue;
            }
            let mut item = json!({
                "sessao": s["sessao"], "estado": est, "pasta": s["pasta"], "agente": s["agente"],
                "perfil": s["perfil"], "modo": s["modo"], "ultima_atividade": s["ultima_atividade"],
                "fila": {"itens": s["fila"].as_array().map_or(0, Vec::len), "parada": s["fila_parada"]},
            });
            // P-2: o motivo só acompanha a fila parada (sessão antiga não o tem).
            if s["fila_parada"] == true && !s["fila_parada_por"].is_null() {
                item["fila"]["parada_por"] = s["fila_parada_por"].clone();
            }
            if s["interrompida"] == true {
                item["interrompida"] = json!(true);
            }
            if !s["modelo"].is_null() {
                item["modelo"] = s["modelo"].clone();
            }
            if !s["contexto"].is_null() {
                item["contexto"] = s["contexto"].clone();
            }
            if s["segundo_plano"]["ativo"] == true {
                item["segundo_plano"] = s["segundo_plano"].clone();
            }
            if !s["hibernada_em"].is_null() {
                item["hibernada_em"] = s["hibernada_em"].clone();
            }
            if s["host_ns"].as_str().is_some_and(|h| !h.is_empty()) {
                item["anfitriao_persistente"] = json!(true);
            }
            v.push(item);
        }
        Ok(json!({"sessoes": v}))
    }

    fn historico(&self, d: &Value) -> Resultado {
        let s = texto(d, "sessao")?;
        if self.arm.sessao(s).map_err(|e| e.para_contrato())?.is_none() {
            return Err(Erro::novo(
                contrato::SESSAO_NAO_ENCONTRADA,
                "Sessão não encontrada.",
            ));
        }
        let desde = d.get("desde_seq").and_then(Value::as_u64).unwrap_or(0);
        let limite = d
            .get("limite")
            .and_then(Value::as_u64)
            .unwrap_or(1000)
            .clamp(1, 5000) as usize;
        let (eventos, mais) = self
            .arm
            .eventos_da_sessao(s, desde, limite)
            .map_err(|e| e.para_contrato())?;
        let mut r = json!({"eventos": eventos, "mais": mais});
        if let Some(ch) = d.get("saida_de").and_then(Value::as_str) {
            let t = self
                .arm
                .saida(s, ch)
                .map_err(|e| e.para_contrato())?
                .unwrap_or_default();
            r["saida"] = json!({"chamada": ch, "texto": t, "total_bytes": t.len()});
        }
        Ok(r)
    }

    /// `permissao.responder` (M-26, M-27, M-71, M-75). A ordem das
    /// conferências é a da tabela do contrato, seção 4.5.
    async fn responder_permissao(self: Arc<Self>, d: &Value) -> Resultado {
        let s = texto(d, "sessao")?;
        let turno = texto(d, "turno")?;
        let pedido = texto(d, "pedido")?;
        let resumo = texto(d, "resumo")?;
        let opcao = texto(d, "opcao")?;
        let quem = d
            .get("quem")
            .filter(|q| q["pessoa"].is_string())
            .ok_or_else(|| campo_invalido("/quem"))?
            .clone();
        let sem_efeito = |m: &str| Ok(json!({"situacao": "sem_efeito", "motivo": m}));
        let Some(p) = self.arm.pedido(pedido).map_err(|e| e.para_contrato())? else {
            return sem_efeito("nao_encontrado");
        };
        if p["sessao"] != s {
            return sem_efeito("sessao_diferente");
        }
        if p["turno"] != turno {
            return sem_efeito("turno_diferente");
        }
        let guardado = p["resumo"].as_str().unwrap_or_default();
        if !iguais_tempo_constante(guardado.as_bytes(), resumo.as_bytes()) {
            return sem_efeito("resumo_diferente");
        }
        match p["estado"].as_str() {
            Some("turno_cancelado") => return sem_efeito("turno_cancelado"),
            Some("sessao_reiniciou") => return sem_efeito("sessao_reiniciou"),
            Some("vencida") => return sem_efeito("vencida"),
            Some("respondida") => return sem_efeito("ja_respondida"),
            _ => {}
        }
        if p["vence_ms"].as_u64().is_some_and(|v| v <= agora_ms()) && p["estado"] == "pendente" {
            return sem_efeito("vencida");
        }
        let Some(op) = p["opcoes"]
            .as_array()
            .and_then(|a| a.iter().find(|o| o["opcao"] == opcao))
            .cloned()
        else {
            // M-71, P-22: opção que o motor reteve diz por que foi retida.
            if let Some(m) = p["retidas"]
                .as_array()
                .and_then(|a| a.iter().find(|o| o["opcao"] == opcao))
                .and_then(|o| o["motivo"].as_str())
            {
                return sem_efeito(m);
            }
            return sem_efeito("opcao_invalida");
        };
        if op["tipo"] == "permitir_sempre" && self.politica().regras.permitir_sempre_proibido {
            return sem_efeito("permitir_sempre_proibido");
        }
        if p["estado"] == "teto_de_pedidos" {
            return sem_efeito("teto_de_pedidos");
        }
        let Some(tx) = self.sessao_tx(s) else {
            return sem_efeito("sessao_reiniciou");
        };
        let (rtx, rrx) = oneshot::channel();
        if tx
            .send(Msg::Responder {
                pedido: pedido.to_owned(),
                opcao: opcao.to_owned(),
                quem,
                r: rtx,
            })
            .is_err()
        {
            return sem_efeito("sessao_reiniciou");
        }
        rrx.await.unwrap_or_else(|_| sem_efeito("sessao_reiniciou"))
    }

    /// Objeto `no_estado` (contrato, seção 4.6). `completo` no comando; no
    /// sinal de vida vão só os obrigatórios.
    pub fn no_estado(&self, completo: bool) -> Value {
        let sessoes = self.arm.sessoes().unwrap_or_default();
        let abertas = sessoes.iter().filter(|s| s["estado"] != "fechada").count();
        // Regra P-16: `sessoes_rodando` (M-9) conta as sessões em turno;
        // `sessoes_acordadas` conta as com o agente de pé, que é o que o
        // teto `teto_sessoes_acordadas` da política limita.
        let rodando = sessoes
            .iter()
            .filter(|s| s["estado"] == "rodando" || s["estado"] == "esperando_permissao")
            .count();
        let acordadas = self.vivas();
        self.gravar_estado_vivo_contadores(abertas, rodando, acordadas);
        let mut mem = processo::rss(std::process::id() as i32);
        for s in sessoes.iter() {
            let pid_ag = s["pid"].as_i64().map(|p| p as i32);
            if let Some(pid) = pid_ag {
                mem += processo::memoria_da_sessao(pid);
            }
            if let Some(pid_host) = s["pid_anfitriao"].as_i64().map(|p| p as i32)
                && Some(pid_host) != pid_ag
            {
                mem += processo::rss(pid_host);
            }
        }
        let mut v = json!({
            "motor": crate::VERSAO_MOTOR, "contrato": contrato::VERSOES_CONTRATO,
            "revisao_contrato": contrato::REVISAO_CONTRATO,
            "sessoes_abertas": abertas, "sessoes_rodando": rodando, "sessoes_acordadas": acordadas, "memoria_bytes": mem,
            "recursos": [
                contrato::RECURSO_ANEXO_GRAVAR,
                contrato::RECURSO_REPASSE,
                contrato::RECURSO_VOZ_NO,
                contrato::RECURSO_ARQUIVO_LER,
            ],
        });
        // Revisão 9: a carga vai em todo retrato, inclusive no sinal de vida (só lê arquivos).
        v["carga"] = self.carga_para_no_estado(acordadas, mem);
        // Leo: login das CLIs dos agentes (só lê o último retrato do fio de checagem).
        v["logins_cli"] = crate::login_cli::retrato();
        // Leo: processamento local de voz (STT/TTS) e GPU no nó (só lê o último retrato).
        v["voz"] = crate::voz_no::retrato();
        if completo {
            let pol = self.politica();
            v["politica"] = pol.para_no_estado();
            let mut agentes_no: Vec<(String, bool)> = Vec::new();
            for e in &self.tabela.agentes {
                let inst = processo::achar_executavel(&e.executavel).is_some();
                if let Some((_, ja_inst)) = agentes_no.iter_mut().find(|(id, _)| id == &e.id) {
                    *ja_inst |= inst;
                } else {
                    agentes_no.push((e.id.clone(), inst));
                }
            }
            v["agentes"] = Value::Array(
                agentes_no
                    .into_iter()
                    .map(|(id, inst)| json!({"agente": id, "instalado": inst}))
                    .collect(),
            );
            let manut = self
                .perfis_em_manutencao
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .em_manutencao
                .clone();
            let mut acordadas_por_perfil: HashMap<String, usize> = HashMap::new();
            for p in self
                .vivas_por_perfil
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
            {
                *acordadas_por_perfil.entry(p.clone()).or_insert(0) += 1;
            }
            v["perfis"] = self
                .segredos
                .perfis_para_no_estado_com(&manut, &acordadas_por_perfil);
            v["limites"] = processo::limites_para_no_estado(self.isolamento.as_ref());
            v["sistema"] = crate::sistema::para_no_estado();
            v["config_imposta"] = self.config_imposta(None);
            v["credenciais"] = self.segredos.credenciais_para_no_estado();
            let r = self.arm.retencao();
            v["eventos"] = json!({"nao_confirmados": r.nao_confirmados, "bytes_nao_confirmados": r.bytes_nao_confirmados, "degrau": r.degrau});
            let sp = self.segundo_plano_ativos();
            v["segundo_plano_ativos"] = json!(sp);
            v["bloqueia_reinicio_gracioso"] = json!(sp > 0);
            v["anfitriao_persistente"] = json!(self.cfg.anfitriao_persistente);
        }
        v
    }

    /// Bloco `carga` (contrato 4.6, revisão 9): medida da máquina, fila local e tetos da
    /// política vigente, com a opinião do nó sobre estar saturado.
    fn carga_para_no_estado(&self, acordadas: usize, memoria_bytes: u64) -> Value {
        let regras = self.politica().regras;
        let tetos = crate::carga::Tetos {
            sessoes_acordadas: 0,
            memoria_no_mb: regras.teto_memoria_no_mb,
        };
        let contagens = crate::carga::Contagens {
            sessoes_acordadas: u32::try_from(acordadas).unwrap_or(u32::MAX),
            memoria_bytes,
            fila_local: u32::try_from(self.esperando_vaga.lock().map(|e| e.len()).unwrap_or(0))
                .unwrap_or(u32::MAX),
        };
        let medida = self
            .carga
            .medir_com_disco(&self.pastas.dados, crate::armazenamento::espaco_disco_em);
        crate::carga::montar(
            &crate::armazenamento::hora_agora(),
            &medida,
            &contagens,
            &tetos,
        )
    }

    /// M-56, regra P-6: configuração imposta pela máquina.
    pub fn config_imposta(&self, agente: Option<&str>) -> Value {
        let mut fontes = Vec::new();
        let mut remota = false;
        for e in self
            .tabela
            .agentes
            .iter()
            .filter(|e| agente.is_none_or(|a| a == e.id))
        {
            remota |= e.config_imposta.remota_possivel;
            for c in &e.config_imposta.caminhos {
                if Path::new(c).exists() {
                    fontes.push(json!({"agente": e.id, "caminho": c, "descricao": "configuração gerenciada pela máquina"}));
                }
            }
        }
        let ativa = if !fontes.is_empty() {
            json!(true)
        } else if remota {
            Value::Null
        } else {
            json!(false)
        };
        json!({"ativa": ativa, "fontes": fontes})
    }
}

pub fn iguais_tempo_constante(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Classe pedida em `pedido_modo` (contrato, seção 4.2).
pub fn classe_pedida(
    tabela: &Tabela,
    agente: &str,
    pedido: &Value,
) -> Result<(ClasseModo, Option<String>), Erro> {
    if !pedido.is_object() {
        return Err(campo_invalido("/modo"));
    }
    let id = pedido.get("id").and_then(Value::as_str).map(str::to_owned);
    if let Some(c) = pedido.get("classe") {
        let c: ClasseModo =
            serde_json::from_value(c.clone()).map_err(|_| campo_invalido("/modo/classe"))?;
        return Ok((c, id));
    }
    let Some(i) = &id else {
        return Err(campo_invalido("/modo"));
    };
    let classe = tabela
        .agentes
        .iter()
        .filter(|e| e.id == agente)
        .map(|e| e.classe_do_modo(i))
        .find(|c| *c != ClasseModo::Desconhecido)
        .unwrap_or(ClasseModo::Desconhecido);
    Ok((classe, id))
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn conteudo_canonico_ignora_ordem_e_espacos() {
        let a: Value = serde_json::from_str(r#"{"b": [1, {"y": 2, "x": 1}], "a": "t"}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":"t","b":[1,{"x":1,"y":2}]}"#).unwrap();
        assert_eq!(resumo_conteudo("n", &a), resumo_conteudo("n", &b));
        let c: Value = serde_json::from_str(r#"{"a":"t","b":[{"x":1,"y":2},1]}"#).unwrap();
        assert_ne!(resumo_conteudo("n", &a), resumo_conteudo("n", &c));
    }

    fn motor_de_teste(nome: &str) -> (PathBuf, Arc<Motor>) {
        let raiz = std::env::temp_dir().join(format!("motor-nucleo-{nome}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&raiz);
        let p = Pastas {
            config: raiz.join("c"),
            dados: raiz.join("d"),
            execucao: raiz.join("x"),
        };
        let mascara = Arc::new(Mascara::nova());
        let cfg = Config::carregar(&raiz.join("nao-existe.toml"));
        let segredos = Segredos::novo(&p).expect("segredos");
        let arm = Armazenamento::abrir(&p, mascara.clone(), cfg.clone()).expect("armazenamento");
        let m = Motor::novo(
            p,
            arm,
            mascara,
            cfg,
            Tabela::embutida(),
            segredos,
            [7u8; 32],
            Box::new(crate::processo::SemIsolamento::de(Ok(()))),
        );
        (raiz, m)
    }

    async fn proxima_resposta(rx: &mut mpsc::UnboundedReceiver<String>) -> Value {
        loop {
            let txt = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("resposta em 5 s")
                .expect("saída aberta");
            let v: Value = serde_json::from_str(&txt).expect("json");
            if v["tipo"] == "resposta" {
                return v;
            }
        }
    }

    /// Lyber 1214 #28: reenvio cuja primeira execução parou no meio (motor
    /// reiniciou: registro sem resposta e nada em voo) recebe `comando.interrompido` na hora, e
    /// o erro fica guardado; reenvio com a primeira execução ainda em voo espera e recebe a
    /// resposta dela.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reenvio_de_comando_parado_no_meio_recebe_interrompido_e_em_voo_espera() {
        let (raiz, m) = motor_de_teste("interrompido");
        tokio::spawn(m.clone().fechar_lotes());
        let (tx, mut rx) = mpsc::unbounded_channel();
        m.ligar_saida(Some(tx));
        let nome = "sessao.enviar";
        let dados = json!({"sessao": "s-x", "texto": "oi", "origem": "pessoa"});
        let reg = || RegistroComando {
            nome: nome.to_owned(),
            conteudo: resumo_conteudo(nome, &dados),
            hora_ms: agora_ms(),
            resposta: None,
        };
        let msg = |id: &str, k: &str| json!({"v": 1, "tipo": "comando", "id": id, "nome": nome, "chave": k, "dados": dados});

        // (1) Parou no meio: registro sem resposta e a chave fora do conjunto em voo.
        let k1 = "chave-interrompida-0001";
        m.arm.escrever(|t| t.comando(k1, &reg())).unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            m.clone().receber_comando(msg("r1", k1), true),
        )
        .await
        .expect("responde na hora, sem esperar para sempre");
        let r1 = proxima_resposta(&mut rx).await;
        assert_eq!(r1["id"], "r1");
        assert_eq!(r1["ok"], false, "{r1}");
        assert_eq!(r1["erro"]["codigo"], "comando.interrompido", "{r1}");
        assert_eq!(r1["erro"]["pode_repetir"], false, "{r1}");
        let guardada = m.arm.comando(k1).unwrap().unwrap().resposta.unwrap();
        assert_eq!(guardada.erro.unwrap().codigo, "comando.interrompido");

        // (2) Primeira execução ainda em voo: o reenvio espera e recebe a resposta dela.
        let k2 = "chave-em-voo-000000002";
        m.arm.escrever(|t| t.comando(k2, &reg())).unwrap();
        let (tx_voo_k2, _) = watch::channel(None);
        m.comandos_em_voo
            .lock()
            .unwrap()
            .insert(k2.to_owned(), (resumo_conteudo(nome, &dados), tx_voo_k2));
        let h = tokio::spawn(m.clone().receber_comando(msg("r2", k2), true));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!h.is_finished(), "com a primeira em voo, o reenvio espera");
        while let Ok(txt) = rx.try_recv() {
            assert!(
                !txt.contains("\"resposta\""),
                "respondeu antes da hora: {txt}"
            );
        }
        let primeira = RespostaGuardada {
            ok: true,
            resultado: Some(json!({"pedido": "p-1"})),
            erro: None,
        };
        m.arm
            .escrever(|t| {
                t.comando(
                    k2,
                    &RegistroComando {
                        resposta: Some(primeira),
                        ..reg()
                    },
                )
            })
            .unwrap();
        m.comandos_em_voo.lock().unwrap().remove(k2);
        tokio::time::timeout(Duration::from_secs(5), h)
            .await
            .expect("termina depois da primeira")
            .unwrap();
        let r2 = proxima_resposta(&mut rx).await;
        assert_eq!(r2["id"], "r2");
        assert_eq!(r2["ok"], true, "{r2}");
        assert_eq!(r2["resultado"], json!({"pedido": "p-1"}));
        assert_eq!(r2["repetida"], true);

        m.ligar_saida(None);
        let _ = std::fs::remove_dir_all(raiz);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bf04_reserva_atomica_de_vaga_conta_em_voo_e_libera_ao_cair() {
        let (raiz, m) = motor_de_teste("bf04");
        std::fs::create_dir_all(&m.pastas.config).unwrap();
        std::fs::write(m.pastas.politica(), "teto_sessoes_acordadas = 2\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(m.pastas.politica(), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }

        let g1 = m.reservar_vaga("s1").expect("1a vaga");
        assert!(m.ha_vaga("s2"));
        let g2 = m.reservar_vaga("s2").expect("2a vaga");
        // Sem teto de sessões acordadas, teto legado = 2 continua liberando s3 e reservas contam em ocupadas().
        assert!(m.ha_vaga("s3"));
        let g3 = m.reservar_vaga("s3").expect("3a vaga sem teto");
        assert_eq!(m.vivas.lock().unwrap().ocupadas(), 3);

        // Cancelamento/erro da reserva g1 devolve a vaga automaticamente via RAII.
        drop(g1);
        assert_eq!(m.vivas.lock().unwrap().ocupadas(), 2);

        // Promover g2 para viva mantém ocupação=2 sem contar duas vezes.
        m.confirmar_vaga_perfil(g2, Some("p1"));
        assert_eq!(m.vivas(), 1);
        assert_eq!(m.vivas.lock().unwrap().ocupadas(), 2);

        drop(g3);
        assert_eq!(m.vivas.lock().unwrap().ocupadas(), 1);
        let _ = std::fs::remove_dir_all(raiz);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bf29_manutencao_espera_abertura_em_voo_registrar_sessao() {
        let (raiz, m) = motor_de_teste("bf29");
        let guarda_abertura = m
            .reservar_abertura_perfil("p1")
            .expect("abertura em voo antes da manutencao");

        // Manutenção entra e deve esperar até que a abertura registre em `sessoes` e solte a guarda.
        let m_bg = m.clone();
        let h_manut = tokio::spawn(async move { m_bg.entrar_manutencao_perfil("p1").await });
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !h_manut.is_finished(),
            "manutencao nao pode prosseguir antes de registrar sessao em voo"
        );
        // Enquanto espera, novas aberturas para o mesmo perfil já são recusadas.
        assert!(m.reservar_abertura_perfil("p1").is_err());

        // Simula registro da sessão em `self.sessoes` com turno em uso, depois libera guarda.
        let (tx, mut rx) = mpsc::unbounded_channel();
        m.registrar_sessao("s-em-voo", tx);
        let responder = tokio::spawn(async move {
            if let Some(Msg::InspecionarManutencao { r }) = rx.recv().await {
                let _ = r.send(sessao::InfoManutencaoSessao {
                    perfil: "p1".into(),
                    fechada: false,
                    acordada: true,
                    suporta_retomada: true,
                    em_turno: true,
                });
            }
        });
        drop(guarda_abertura);

        let err = tokio::time::timeout(Duration::from_secs(3), h_manut)
            .await
            .expect("termina apos liberar guarda")
            .unwrap()
            .err()
            .expect("deve enxergar a sessao registrada e recusar com PERFIL_EM_USO");
        assert_eq!(err.codigo, contrato::PERFIL_EM_USO.codigo);
        let _ = responder.await;
        let _ = std::fs::remove_dir_all(raiz);
    }

    #[test]
    fn encerrar_sessoes_diretas_pula_dormindo_e_limpa_so_diretas_com_pasta() {
        let raiz =
            std::env::temp_dir().join(format!("motor-encerrar-sessoes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&raiz);
        let p = Pastas {
            config: raiz.join("c"),
            dados: raiz.join("d"),
            execucao: raiz.join("x"),
        };
        p.preparar().unwrap();

        let pasta_direta = p.pastas_da_sessao("s-direta");
        let pasta_anf = p.pastas_da_sessao("s-anf");
        std::fs::create_dir_all(&pasta_direta).unwrap();
        std::fs::write(pasta_direta.join("tmp.txt"), b"x").unwrap();
        std::fs::create_dir_all(&pasta_anf).unwrap();
        std::fs::write(pasta_anf.join("keep.txt"), b"y").unwrap();

        let mut sessoes = Vec::with_capacity(1802);
        for i in 0..1800 {
            sessoes.push(json!({
                "sessao": format!("s-dormindo-{i}"),
                "estado": if i % 10 == 0 { "fechada" } else { "dormindo" },
                "pid": null,
                "host_ns": null,
            }));
        }
        sessoes.push(json!({
            "sessao": "s-anf",
            "estado": "rodando",
            "pid": null,
            "host_ns": "0123456789abcdef",
        }));
        sessoes.push(json!({
            "sessao": "s-direta",
            "estado": "livre",
            "pid": null,
            "host_ns": null,
        }));

        let tratadas = Motor::encerrar_sessoes_diretas(&p, &sessoes);
        assert_eq!(
            tratadas, 1,
            "deve tratar apenas a sessão direta com pasta existente"
        );
        assert!(!pasta_direta.exists(), "pasta da sessão direta deve sumir");
        assert!(
            pasta_anf.join("keep.txt").exists(),
            "pasta da sessão com host_ns deve ser preservada"
        );
        let _ = std::fs::remove_dir_all(raiz);
    }

    #[test]
    fn gravar_estado_vivo_reflete_turnos_ativos_com_modo_0600_e_remove_na_saida() {
        let (raiz, m) = motor_de_teste("estado-vivo");
        let arq = m.pastas.estado_vivo();

        // Sem sessões rodando: grava 0/0/0 com permissão 0600 e timestamp RFC3339.
        m.gravar_estado_vivo();
        let texto = std::fs::read_to_string(&arq).expect("estado-vivo.json deve existir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let modo = std::fs::metadata(&arq).unwrap().permissions().mode() & 0o777;
            assert_eq!(modo, 0o600);
        }
        let v0: Value = serde_json::from_str(&texto).unwrap();
        assert_eq!(v0["pid"], json!(std::process::id()));
        assert_eq!(v0["sessoes_abertas"], json!(0));
        assert_eq!(v0["sessoes_rodando"], json!(0));
        assert_eq!(v0["sessoes_acordadas"], json!(0));
        assert!(v0["atualizado_em"].as_str().unwrap_or("").ends_with('Z'));

        // Com 1 sessão rodando, 1 esperando_permissao, 1 livre e 1 fechada:
        // abertas = 3, rodando = 2 (P-16), acordadas = 1.
        m.arm
            .escrever(|t| {
                t.sessao("s-rod", &json!({"sessao": "s-rod", "estado": "rodando"}))?;
                t.sessao(
                    "s-perm",
                    &json!({"sessao": "s-perm", "estado": "esperando_permissao"}),
                )?;
                t.sessao("s-liv", &json!({"sessao": "s-liv", "estado": "livre"}))?;
                t.sessao("s-fech", &json!({"sessao": "s-fech", "estado": "fechada"}))?;
                Ok(())
            })
            .unwrap();
        m.marcar_viva("s-rod", true);
        let _ = m.no_estado(false);

        let v1: Value = serde_json::from_str(&std::fs::read_to_string(&arq).unwrap()).unwrap();
        assert_eq!(v1["sessoes_abertas"], json!(3));
        assert_eq!(v1["sessoes_rodando"], json!(2));
        assert_eq!(v1["sessoes_acordadas"], json!(1));

        // Após encerrar os turnos (livres/dormindo), sessoes_rodando volta a 0.
        m.arm
            .escrever(|t| {
                t.sessao("s-rod", &json!({"sessao": "s-rod", "estado": "livre"}))?;
                t.sessao("s-perm", &json!({"sessao": "s-perm", "estado": "dormindo"}))?;
                Ok(())
            })
            .unwrap();
        m.gravar_estado_vivo();
        let v2: Value = serde_json::from_str(&std::fs::read_to_string(&arq).unwrap()).unwrap();
        assert_eq!(v2["sessoes_abertas"], json!(3));
        assert_eq!(v2["sessoes_rodando"], json!(0));
        assert_eq!(v2["sessoes_acordadas"], json!(1));

        // Saída limpa remove o arquivo e impede recriação tardia.
        m.sair();
        assert!(
            !arq.exists(),
            "estado-vivo.json deve ser removido em sair()"
        );
        m.gravar_estado_vivo();
        assert!(
            !arq.exists(),
            "gravar_estado_vivo nao deve recriar arquivo apos sair()"
        );
        let _ = std::fs::remove_dir_all(raiz);
    }
}
