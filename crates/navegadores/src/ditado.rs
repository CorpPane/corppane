//! Serviço de ditado e transcrição de áudio no núcleo (porte limpo de `ditado.ts`,
//! sem fila em disco de roteador legado nem tabela aposentada de coletas).
//!
//! Invariantes de segurança e operação (Onda 7 / N3b):
//! - Tetos alinhados ao caderno de telas: `15 MiB` (`MAX_AUDIO_BYTES`) e `10 min` (`MAX_DURACAO_MS`);
//! - Validação dupla de tipo: MIME na lista de áudio + conferência de magic bytes reais do contêiner;
//! - Limite de concorrência por titular (`MAX_JUNTAS = 3`) protegido por guarda RAII (`Drop`), sem
//!   manter `Mutex` através de `.await`;
//! - Anti-IDOR estrito (`403` para pedido de outro titular, `404` para inexistente);
//! - Cooldown de aquecimento (`30 s`) e poda ativa de entradas antigas em RAM (`MAX_FALAS_RAM`,
//!   `MAX_AQUECIDOS_RAM`).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nucleo_arquivos_eventos::texto::{cortar_chars, hex_aleatorio};
use nucleo_fundacao::Recusa;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

pub const MAX_AUDIO_BYTES: usize = 15 * 1024 * 1024;
pub const MAX_DURACAO_MS: i64 = 10 * 60_000;
pub const MAX_TEXTO: usize = 60_000;
pub const ESPERA_MS: u64 = 25_000;
pub const GUARDA_MS: i64 = 10 * 60_000;
pub const MAX_JUNTAS: usize = 3;
pub const AQUECER_COOLDOWN_MS: i64 = 30_000;
pub const MAX_FALAS_RAM: usize = 2_048;
pub const MAX_AQUECIDOS_RAM: usize = 2_048;

pub const TIPOS_AUDIO_PERMITIDOS: &[&str] = &[
    "audio/webm",
    "audio/ogg",
    "audio/mp4",
    "audio/mpeg",
    "audio/wav",
    "audio/x-wav",
    "audio/aac",
    "audio/x-m4a",
    "audio/m4a",
];

pub type FutDitado<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Extrai o tipo MIME base (sem parâmetros como `;codecs=opus`), em minúsculas e aparado.
pub fn tipo_de(cru: &str) -> String {
    cru.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Retorna `true` se o MIME base estiver na lista estrita de áudio aceita para ditado.
pub fn mime_audio_valido(cru: &str) -> bool {
    let base = tipo_de(cru);
    TIPOS_AUDIO_PERMITIDOS.contains(&base.as_str())
}

/// Valida o formato canônico de identificador de fala (`24` dígitos hex minúsculos).
pub fn id_pedido_valido(id: &str) -> bool {
    id.len() == 24
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Valida assinatura binária (magic bytes) do contêiner de áudio compatível com o MIME informado.
pub fn validar_magic_bytes_audio(mime_base: &str, bytes: &[u8]) -> Result<(), Recusa> {
    if bytes.len() < 4 {
        return Err(Recusa::entrada_invalida(
            "O arquivo de áudio está vazio ou truncado demais.",
        ));
    }
    let ok = match mime_base {
        // EBML (Matroska / WebM): 1A 45 DF A3
        "audio/webm" => bytes.starts_with(&[0x1a, 0x45, 0xdf, 0xa3]),
        // Ogg container: "OggS"
        "audio/ogg" => bytes.starts_with(b"OggS"),
        // WAV: "RIFF" .... "WAVE"
        "audio/wav" | "audio/x-wav" => {
            bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WAVE"
        }
        // ISO BMFF (MP4 / M4A): bytes 4..8 == "ftyp"
        "audio/mp4" | "audio/m4a" | "audio/x-m4a" => bytes.len() >= 8 && &bytes[4..8] == b"ftyp",
        // MP3: tag "ID3" ou cabeçalho de frame MPEG (FF E0..FF)
        "audio/mpeg" => {
            bytes.starts_with(b"ID3")
                || (bytes[0] == 0xff && (bytes[1] & 0xe0) == 0xe0 && (bytes[1] & 0x06) != 0)
        }
        // AAC: ADTS sync (FF F0..FF com layer == 0) ou ADIF ("ADIF") ou MP4 ("ftyp")
        "audio/aac" => {
            bytes.starts_with(b"ADIF")
                || (bytes[0] == 0xff && (bytes[1] & 0xf6) == 0xf0)
                || (bytes.len() >= 8 && &bytes[4..8] == b"ftyp")
        }
        _ => false,
    };
    if !ok {
        return Err(Recusa::nova(
            415,
            "O conteúdo do arquivo não corresponde ao formato de áudio informado.",
        ));
    }
    Ok(())
}

/// Normaliza e valida nome de arquivo opcional enviado junto ao áudio (evita path traversal/controle).
pub fn validar_nome_audio(nome: Option<&str>) -> Result<String, Recusa> {
    let Some(cru) = nome else {
        return Ok("fala.webm".to_owned());
    };
    let limpo = cru.trim();
    if limpo.is_empty() {
        return Ok("fala.webm".to_owned());
    }
    if limpo.len() > 120
        || limpo.contains('/')
        || limpo.contains('\\')
        || limpo.contains("..")
        || limpo.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(Recusa::entrada_invalida(
            "Nome de arquivo de áudio inválido.",
        ));
    }
    Ok(limpo.to_owned())
}

/// Erro devolvido pelo motor de transcrição.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErroMotorDitado {
    pub mensagem_interna: String,
    pub mensagem_publica: Option<String>,
    pub status: u16,
}

impl ErroMotorDitado {
    pub fn publico(status: u16, mensagem: impl Into<String>) -> Self {
        let m = mensagem.into();
        Self {
            mensagem_interna: m.clone(),
            mensagem_publica: Some(m),
            status,
        }
    }

    pub fn interno(mensagem: impl Into<String>) -> Self {
        Self {
            mensagem_interna: mensagem.into(),
            mensagem_publica: None,
            status: 502,
        }
    }
}

/// Pedido de transcrição encaminhado ao [`MotorDitado`].
#[derive(Debug, Clone)]
pub struct PedidoMotorDitado {
    pub audio: Vec<u8>,
    pub mime: String,
    pub nome: String,
    pub idioma: String,
    pub duracao_ms: Option<i64>,
}

/// Resultado de transcrição retornado pelo [`MotorDitado`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoMotorDitado {
    pub texto: String,
    pub idioma: String,
    pub duracao_ms: Option<i64>,
}

/// Motor plugável de transcrição (ex.: serviço local de fala ou cliente HTTP configurado).
pub trait MotorDitado: Send + Sync {
    fn transcrever<'a>(
        &'a self,
        pedido: PedidoMotorDitado,
    ) -> FutDitado<'a, Result<ResultadoMotorDitado, ErroMotorDitado>>;

    fn aquecer<'a>(&'a self) -> FutDitado<'a, Result<(), ErroMotorDitado>> {
        Box::pin(async { Ok(()) })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoFala {
    Transcrevendo,
    Pronto,
    Erro,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RespostaTranscricao {
    pub id: String,
    pub estado: EstadoFala,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub texto: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idioma: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duracao_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub erro: Option<String>,
    pub esperando: bool,
}

#[derive(Debug, Clone)]
pub struct EntradaTranscricao {
    pub email: String,
    pub audio: Vec<u8>,
    pub mime: String,
    pub nome: Option<String>,
    pub idioma: Option<String>,
    pub duracao_ms: Option<i64>,
}

#[derive(Debug, Clone)]
struct RegistroFala {
    id: String,
    email: String,
    estado: EstadoFala,
    texto: Option<String>,
    idioma: Option<String>,
    duracao_ms: Option<i64>,
    erro: Option<String>,
    atualizado_em: i64,
    notificador: Arc<Notify>,
}

impl RegistroFala {
    fn resposta(&self) -> RespostaTranscricao {
        RespostaTranscricao {
            id: self.id.clone(),
            estado: self.estado,
            texto: self.texto.clone(),
            idioma: self.idioma.clone(),
            duracao_ms: self.duracao_ms,
            erro: self.erro.clone(),
            esperando: self.estado == EstadoFala::Transcrevendo,
        }
    }
}

#[derive(Default)]
struct EstadoInternoDitado {
    falas: HashMap<String, RegistroFala>,
    em_curso_por_email: HashMap<String, HashSet<String>>,
    aquecidos: HashMap<String, i64>,
}

/// Guarda RAII que libera a vaga de concorrência (`em_curso_por_email`) mesmo em cancelamento.
struct GuardaFalaEmail {
    estado: Arc<Mutex<EstadoInternoDitado>>,
    email: String,
    fala_id: String,
}

impl Drop for GuardaFalaEmail {
    fn drop(&mut self) {
        if let Ok(mut g) = self.estado.lock()
            && let Some(conj) = g.em_curso_por_email.get_mut(&self.email)
        {
            conj.remove(&self.fala_id);
            if conj.is_empty() {
                g.em_curso_por_email.remove(&self.email);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConfigDitado {
    pub espera_ms: u64,
    pub guarda_ms: i64,
    pub max_juntas: usize,
    pub aquecer_cooldown_ms: i64,
    pub idioma_padrao: String,
}

impl Default for ConfigDitado {
    fn default() -> Self {
        Self {
            espera_ms: ESPERA_MS,
            guarda_ms: GUARDA_MS,
            max_juntas: MAX_JUNTAS,
            aquecer_cooldown_ms: AQUECER_COOLDOWN_MS,
            idioma_padrao: "pt".to_owned(),
        }
    }
}

fn agora_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Serviço de ditado e transcrição em memória limitada, sem fila em disco nem tabela legada.
pub struct ServicoDitado {
    motor: Arc<dyn MotorDitado>,
    cfg: ConfigDitado,
    estado: Arc<Mutex<EstadoInternoDitado>>,
}

impl ServicoDitado {
    pub fn novo(motor: Arc<dyn MotorDitado>, cfg: ConfigDitado) -> Self {
        Self {
            motor,
            cfg,
            estado: Arc::new(Mutex::new(EstadoInternoDitado::default())),
        }
    }

    pub fn com_padrao(motor: Arc<dyn MotorDitado>) -> Self {
        Self::novo(motor, ConfigDitado::default())
    }

    /// Recebe um áudio validado, inicia a transcrição assíncrona sob guarda RAII e aguarda até
    /// `espera_ms` antes de devolver o resultado pronto ou `esperando: true` com o `id` da fala.
    pub async fn transcrever(
        &self,
        entrada: EntradaTranscricao,
    ) -> Result<RespostaTranscricao, Recusa> {
        let email = entrada.email.trim().to_ascii_lowercase();
        if email.is_empty() {
            return Err(Recusa::nao_autenticado("Sessão de usuário obrigatória."));
        }
        if entrada.audio.is_empty() {
            return Err(Recusa::entrada_invalida("Envie um áudio para transcrever."));
        }
        if entrada.audio.len() > MAX_AUDIO_BYTES {
            return Err(Recusa::nova(
                413,
                "O áudio passou do limite de 15 MB. Grave um trecho mais curto.",
            ));
        }
        if let Some(dur) = entrada.duracao_ms {
            if dur <= 0 {
                return Err(Recusa::entrada_invalida(
                    "A duração informada do áudio é inválida.",
                ));
            }
            if dur > MAX_DURACAO_MS {
                return Err(Recusa::nova(
                    413,
                    "O áudio passou do limite de 10 minutos. Grave um trecho mais curto.",
                ));
            }
        }

        let mime_base = tipo_de(&entrada.mime);
        if !TIPOS_AUDIO_PERMITIDOS.contains(&mime_base.as_str()) {
            return Err(Recusa::nova(
                415,
                "Formato de áudio não suportado para ditado.",
            ));
        }
        validar_magic_bytes_audio(&mime_base, &entrada.audio)?;
        let nome = validar_nome_audio(entrada.nome.as_deref())?;
        let idioma = entrada
            .idioma
            .as_deref()
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 16
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
            .unwrap_or(&self.cfg.idioma_padrao)
            .to_owned();

        let id = hex_aleatorio(12)?;
        let agora = agora_ms();
        let notificador = Arc::new(Notify::new());

        {
            let mut g = self
                .estado
                .lock()
                .map_err(|_| Recusa::erro_interno("Estado de ditado indisponível."))?;
            self.varrer_sob_lock(&mut g, agora);

            let ativas = g
                .em_curso_por_email
                .get(&email)
                .map(HashSet::len)
                .unwrap_or(0);
            if ativas >= self.cfg.max_juntas {
                return Err(Recusa::nova(
                    429,
                    "Muitas transcrições em andamento ao mesmo tempo. Aguarde uma terminar.",
                ));
            }

            g.em_curso_por_email
                .entry(email.clone())
                .or_default()
                .insert(id.clone());
            g.falas.insert(
                id.clone(),
                RegistroFala {
                    id: id.clone(),
                    email: email.clone(),
                    estado: EstadoFala::Transcrevendo,
                    texto: None,
                    idioma: Some(idioma.clone()),
                    duracao_ms: entrada.duracao_ms,
                    erro: None,
                    atualizado_em: agora,
                    notificador: Arc::clone(&notificador),
                },
            );
        }

        let guarda = GuardaFalaEmail {
            estado: Arc::clone(&self.estado),
            email: email.clone(),
            fala_id: id.clone(),
        };
        let motor = Arc::clone(&self.motor);
        let estado_bg = Arc::clone(&self.estado);
        let id_bg = id.clone();
        let pedido = PedidoMotorDitado {
            audio: entrada.audio,
            mime: mime_base,
            nome,
            idioma,
            duracao_ms: entrada.duracao_ms,
        };

        let espera_notificacao = notificador.notified();
        tokio::pin!(espera_notificacao);
        espera_notificacao.as_mut().enable();

        tokio::spawn(async move {
            let _guarda = guarda;
            let res = motor.transcrever(pedido).await;
            let fim = agora_ms();
            if let Ok(mut g) = estado_bg.lock()
                && let Some(reg) = g.falas.get_mut(&id_bg)
            {
                reg.atualizado_em = fim;
                match res {
                    Ok(ok) => {
                        let texto_limpo = cortar_chars(ok.texto.trim(), MAX_TEXTO, false);
                        reg.estado = EstadoFala::Pronto;
                        reg.texto = Some(texto_limpo);
                        reg.idioma = Some(ok.idioma);
                        if ok.duracao_ms.is_some() {
                            reg.duracao_ms = ok.duracao_ms;
                        }
                        reg.erro = None;
                    }
                    Err(err) => {
                        reg.estado = EstadoFala::Erro;
                        reg.erro = Some(err.mensagem_publica.unwrap_or_else(|| {
                            "Não foi possível transcrever o áudio agora. Tente novamente."
                                .to_owned()
                        }));
                    }
                }
                reg.notificador.notify_waiters();
            }
        });

        let _ = tokio::time::timeout(
            Duration::from_millis(self.cfg.espera_ms),
            espera_notificacao,
        )
        .await;

        self.consultar(&email, &id)
    }

    /// Consulta o estado de uma fala por `id`, com bloqueio anti-IDOR (`403` se de outro titular,
    /// `404` se inexistente ou já expirada).
    pub fn consultar(&self, email: &str, id: &str) -> Result<RespostaTranscricao, Recusa> {
        let email_norm = email.trim().to_ascii_lowercase();
        if email_norm.is_empty() {
            return Err(Recusa::nao_autenticado("Sessão de usuário obrigatória."));
        }
        if !id_pedido_valido(id) {
            return Err(Recusa::nao_encontrado("Transcrição não encontrada."));
        }
        let agora = agora_ms();
        let mut g = self
            .estado
            .lock()
            .map_err(|_| Recusa::erro_interno("Estado de ditado indisponível."))?;
        self.varrer_sob_lock(&mut g, agora);

        let Some(reg) = g.falas.get(id) else {
            return Err(Recusa::nao_encontrado("Transcrição não encontrada."));
        };
        if reg.email != email_norm {
            return Err(Recusa::proibido(
                "Você não tem permissão para consultar esta transcrição.",
            ));
        }
        Ok(reg.resposta())
    }

    /// Aquece o motor de transcrição respeitando cooldown por titular (`30 s` padrão).
    /// Retorna `true` se o aquecimento foi efetivamente disparado, `false` se pulado pelo cooldown.
    pub async fn aquecer(&self, email: &str) -> Result<bool, Recusa> {
        let email_norm = email.trim().to_ascii_lowercase();
        if email_norm.is_empty() {
            return Err(Recusa::nao_autenticado("Sessão de usuário obrigatória."));
        }
        let agora = agora_ms();
        {
            let mut g = self
                .estado
                .lock()
                .map_err(|_| Recusa::erro_interno("Estado de ditado indisponível."))?;
            self.varrer_sob_lock(&mut g, agora);
            if let Some(&ultimo) = g.aquecidos.get(&email_norm)
                && agora.saturating_sub(ultimo) < self.cfg.aquecer_cooldown_ms
            {
                return Ok(false);
            }
            if g.aquecidos.len() >= MAX_AQUECIDOS_RAM {
                let limite = agora.saturating_sub(self.cfg.aquecer_cooldown_ms);
                g.aquecidos.retain(|_, ts| *ts > limite);
                if g.aquecidos.len() >= MAX_AQUECIDOS_RAM {
                    g.aquecidos.clear();
                }
            }
            g.aquecidos.insert(email_norm, agora);
        }
        let _ = self.motor.aquecer().await;
        Ok(true)
    }

    /// Remove entradas expiradas em RAM (útil em `passo()` periódico ou manutenção).
    pub fn varrer(&self) -> usize {
        let agora = agora_ms();
        let Ok(mut g) = self.estado.lock() else {
            return 0;
        };
        let antes = g.falas.len();
        self.varrer_sob_lock(&mut g, agora);
        antes.saturating_sub(g.falas.len())
    }

    fn varrer_sob_lock(&self, g: &mut EstadoInternoDitado, agora: i64) {
        let limite = agora.saturating_sub(self.cfg.guarda_ms);
        g.falas
            .retain(|_, r| r.estado == EstadoFala::Transcrevendo || r.atualizado_em >= limite);
        if g.falas.len() > MAX_FALAS_RAM {
            let mut ids_finalizadas: Vec<(i64, String)> = g
                .falas
                .iter()
                .filter(|(_, r)| r.estado != EstadoFala::Transcrevendo)
                .map(|(k, r)| (r.atualizado_em, k.clone()))
                .collect();
            ids_finalizadas.sort_by_key(|(ts, _)| *ts);
            let excedente = g.falas.len().saturating_sub(MAX_FALAS_RAM);
            for (_, k) in ids_finalizadas.into_iter().take(excedente) {
                g.falas.remove(&k);
            }
        }
        let limite_aq = agora.saturating_sub(self.cfg.aquecer_cooldown_ms.saturating_mul(2));
        g.aquecidos.retain(|_, ts| *ts >= limite_aq);
    }

    /// Quantidade atual de entradas em RAM (útil para métricas e testes de poda).
    pub fn total_em_memoria(&self) -> usize {
        self.estado.lock().map(|g| g.falas.len()).unwrap_or(0)
    }
}
