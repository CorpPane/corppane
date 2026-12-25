#![forbid(unsafe_code)]

//! Motor JSON-RPC CDP `1.3` delimitado por `\0` (`--remote-debugging-pipe`, `PS-N1`, `PS-N4`,
//! `PS-N5`).
//!
//! Abstrai o transporte de pipe (`AsyncRead + AsyncWrite`) atrás de [`LancadorChromePipe`] para
//! permitir cobertura integral do protocolo em memória (par duplex) na etapa 3B-1 e encaixe direto
//! do lançador `command-fds` (fds 3/4) na etapa 3B-2 sem duplicação.
//!
//! Reaproveita integralmente o domínio puro de [`crate::c7::politica_cdp`]:
//! - Flags obrigatórias/proibidas ([`construir_flags_chrome`], [`validar_flags_chrome`]);
//! - Guarda anti-SSRF `R12` ([`validar_url_navegador_r12`]) reaplicada em navegação, histórico,
//!   `Fetch.requestPaused` (redirects e subrecursos) e popups `window.open`;
//! - Proteções de sessão (`Browser.setDownloadBehavior: deny`,
//!   `Page.setInterceptFileChooserDialog(true)`, negação padrão de permissões via
//!   `Browser.setPermission`, perfil persistente `0700` e efêmero via
//!   `Target.createBrowserContext`);
//! - `copiar_selecao`, `ler_pagina` e `localizar_elemento` exclusivamente em mundo isolado
//!   (`Page.createIsolatedWorld` + script fixo, opções só como argumento tipado);
//! - Screencast adaptativo (`calcular_cadencia_screencast`: `12 → 2 → 0 FPS`, `<= 512 KiB`, `1`
//!   quadro em voo por assinante, `Page.stopScreencast` imediato ao cair o último assinante);
//! - Tetos normativos: `<= 8` abas/perfil (`429`), `<= 2` perfis/processos (`429`), idle `15 min`
//!   e auditoria sem vazamento ([`auditoria_url_sem_vazamento`]).

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use url::Url;

use crate::c7::politica_cdp::{
    AlvoElementoPagina, AuditoriaUrlSegura, ConfigPerfilNavegador, ContextoValidacaoR12, DPR_MAX,
    DPR_MIN, DecisaoCadencia, EstadoCadenciaScreencast, EventoEntradaCdp, FormatoScreencast,
    IP_PROXY_SAIDA_PADRAO, MAX_ABAS_PADRAO, MAX_LIGADOS_PADRAO, ModoControle, MotivoCadencia,
    MotorNavegador, OpcoesLerPagina, PORTA_PROXY_SAIDA_PADRAO, ParametrosScreencast,
    PoliticaPerfilValidada, PoliticaSsrfNavegador, SuperficieSessao, TIMEOUT_BROWSER_CLOSE_S,
    TipoEventoMouse, TipoEventoTecla, TipoEventoToque, TipoPerfil, VIEWPORT_ALTURA_MAX,
    VIEWPORT_ALTURA_MIN, VIEWPORT_LARGURA_MAX, VIEWPORT_LARGURA_MIN, auditoria_url_sem_vazamento,
    calcular_cadencia_screencast, codigo_virtual_tecla, construir_flags_chrome,
    validar_config_perfil, validar_flags_chrome, validar_importacao_cookies_perfil,
    validar_lote_entrada, validar_parametros_screencast, validar_tamanho_copiar,
    validar_tamanho_leitura, validar_tamanho_quadro, validar_tamanho_upload,
    validar_url_navegador_r12, verificar_abertura_aba,
};
use crate::c7::{
    ERRO_ENTRADA_INVALIDA, ERRO_PERFIL_INVALIDO, ERRO_SCREENCAST_INVALIDO,
    ERRO_SSRF_DESTINO_BLOQUEADO, ErroC7,
};
use crate::cookies_util::CookieSanitizado;

pub const ERRO_LIMITE_PERFIS: &str = "navegador.limite_perfis";
pub const ERRO_PERFIL_NAO_ENCONTRADO: &str = "navegador.perfil_nao_encontrado";
pub const ERRO_ABA_NAO_ENCONTRADA: &str = "navegador.aba_nao_encontrada";
pub const ERRO_CDP_PROTOCOLO: &str = "navegador.cdp_protocolo";
pub const ERRO_CDP_TIMEOUT: &str = "navegador.cdp_timeout";
pub const ERRO_UPLOAD_INVALIDO: &str = "navegador.upload_invalido";
pub const ERRO_LANCADOR_INDISPONIVEL: &str = "navegador.lancador_indisponivel";
pub const BINARIO_CHROME_PADRAO: &str = "/usr/bin/google-chrome";

pub const TIMEOUT_NAVEGACAO_PADRAO_S: u64 = 30;
pub const TIMEOUT_COMANDO_CDP_PADRAO_S: u64 = 15;
pub const MAX_MENSAGEM_CDP_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_REGISTROS_AUDITORIA: usize = 512;

/// Nome fixo do mundo isolado usado em `Page.createIsolatedWorld` para `copiar_selecao`.
pub const NOME_MUNDO_ISOLADO_COPIAR: &str = "nucleo_leitura_selecao";

/// Script constante de leitura de seleção executado **exclusivamente** no mundo isolado (`PS-N1`).
/// Jamais concatenar texto da página ou da pessoa em expressões enviadas a `Runtime.evaluate`.
pub const SCRIPT_COPIAR_SELECAO_FIXO: &str =
    "(() => { const s = window.getSelection(); return s ? String(s.toString()) : ''; })()";

/// Código do erro de `localizar_elemento`/`ler_pagina` quando nada casa com o alvo pedido. Sai com
/// status 422, não 404: no caminho do chat, 404 quer dizer perfil perdido e faz religar o site
/// (aba nova na URL inicial) e repetir a ação.
pub const ERRO_ELEMENTO_NAO_ENCONTRADO: &str = "navegador.elemento_nao_encontrado";

/// Nome fixo do mundo isolado de `ler_pagina` e `localizar_elemento` (`C7-08.4`).
pub const NOME_MUNDO_ISOLADO_LEITURA: &str = "nucleo_leitura_pagina";

/// Função **fixa** de `ler_pagina` (`C7-08.4`, `PS-N1`), chamada por `Runtime.callFunctionOn` no
/// mundo isolado com as opções tipadas como argumento (nunca concatenadas no código). Devolve
/// texto visível (linhas preservadas), links, campos e botões visíveis, cada um com `ref` `eN`
/// gravada em `data-orq-ref`, para `localizar_elemento` achar o mesmo nó depois. Não lê cookies,
/// armazenamento nem valor de campo de senha, cartão ou código de uso único.
pub const SCRIPT_LER_PAGINA_FIXO: &str = r#"function (opcoes) {
  const o = opcoes && typeof opcoes === 'object' ? opcoes : {};
  const maxCar = Math.max(1, Math.min(100000, Math.floor(Number(o.max_caracteres)) || 20000));
  const maxItens = Math.max(1, Math.min(500, Math.floor(Number(o.max_itens)) || 150));
  const linhas = (t, n) => {
    const s = String(t == null ? '' : t)
      .split('\n')
      .map((l) => l.replace(/\s+/g, ' ').trim())
      .filter(Boolean)
      .join('\n');
    return n && s.length > n ? s.slice(0, n) : s;
  };
  const visivel = (el) => {
    if (!el.getClientRects().length) return false;
    const st = getComputedStyle(el);
    return st.visibility !== 'hidden' && st.display !== 'none';
  };
  let raiz = document.body || document.documentElement;
  if (typeof o.seletor === 'string' && o.seletor) {
    let el = null;
    try {
      el = document.querySelector(o.seletor);
    } catch (_) {
      return { erro: 'seletor_invalido' };
    }
    if (!el) return { erro: 'seletor_sem_resultado' };
    raiz = el;
  }
  const refValida = (r) => /^e[0-9]{1,6}$/.test(String(r || ''));
  let prox = 1;
  for (const el of document.querySelectorAll('[data-orq-ref]')) {
    const r = el.getAttribute('data-orq-ref');
    if (refValida(r) && Number(r.slice(1)) >= prox) prox = Number(r.slice(1)) + 1;
  }
  const ref = (el) => {
    let r = el.getAttribute('data-orq-ref');
    if (!refValida(r)) {
      r = 'e' + prox++;
      el.setAttribute('data-orq-ref', r);
    }
    return r;
  };
  const coletar = (sel, montar) => {
    const todos = Array.from(raiz.querySelectorAll(sel)).filter(visivel);
    return { total: todos.length, itens: todos.slice(0, maxItens).map(montar) };
  };
  const sensivel = (el) => {
    const tipo = String(el.getAttribute('type') || '').toLowerCase();
    const ac = String(el.getAttribute('autocomplete') || '').toLowerCase();
    return tipo === 'password' || /cc-|password|one-time-code/.test(ac);
  };
  const rotuloCampo = (el) => {
    const doLabel = el.labels && el.labels.length
      ? Array.from(el.labels).map((l) => l.innerText).join(' ')
      : '';
    return linhas(doLabel || el.getAttribute('aria-label') || el.getAttribute('placeholder')
      || el.getAttribute('title') || '', 200);
  };
  const texto = linhas(raiz.innerText !== undefined ? raiz.innerText : raiz.textContent);
  const links = coletar('a[href]', (a) => ({
    ref: ref(a),
    texto: linhas(a.innerText || a.getAttribute('aria-label') || a.getAttribute('title') || '', 300),
    url: String(a.href).slice(0, 2048),
  }));
  const campos = coletar(
    'input:not([type="hidden"]):not([type="submit"]):not([type="button"]):not([type="reset"]):not([type="image"]), textarea, select, [contenteditable="true"], [contenteditable=""]',
    (el) => {
      const tag = el.tagName.toLowerCase();
      const tipo = tag === 'input' ? String(el.getAttribute('type') || 'text').toLowerCase() : tag;
      const item = { ref: ref(el), tipo, nome: el.getAttribute('name') || null, rotulo: rotuloCampo(el) };
      if (el.disabled) item.desativado = true;
      if (tipo === 'checkbox' || tipo === 'radio') item.marcado = !!el.checked;
      else if (sensivel(el)) item.valor_oculto = true;
      else if (tag === 'select') {
        const op = el.selectedOptions && el.selectedOptions[0];
        item.valor = linhas(op ? op.text : '', 200);
      } else if (tag === 'input' || tag === 'textarea') item.valor = String(el.value || '').slice(0, 500);
      else item.valor = linhas(el.innerText, 500);
      return item;
    },
  );
  const botoes = coletar(
    'button, [role="button"], input[type="submit"], input[type="button"], input[type="reset"], summary',
    (el) => {
      const item = {
        ref: ref(el),
        texto: linhas(el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('title') || '', 200),
      };
      if (el.disabled || el.getAttribute('aria-disabled') === 'true') item.desativado = true;
      return item;
    },
  );
  return {
    url: location.href,
    titulo: document.title,
    texto: texto.slice(0, maxCar),
    truncado: texto.length > maxCar,
    links: links.itens,
    campos: campos.itens,
    botoes: botoes.itens,
    total: { links: links.total, campos: campos.total, botoes: botoes.total },
  };
}"#;

/// Função **fixa** de `localizar_elemento` (`C7-08.4`, `PS-N1`): acha o alvo (ref `eN`, seletor CSS
/// e/ou texto visível, o mais interno que casa), rola até ele e devolve o centro em pixels CSS da
/// janela, para o clique sair como entrada real (`Input.dispatchMouseEvent`). Diz se outro
/// elemento cobre esse ponto. O alvo chega como argumento, nunca concatenado no código.
pub const SCRIPT_LOCALIZAR_ELEMENTO_FIXO: &str = r#"function (alvo) {
  const a = alvo && typeof alvo === 'object' ? alvo : {};
  const norm = (t) => String(t == null ? '' : t).replace(/\s+/g, ' ').trim();
  const visivel = (el) => {
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return false;
    const st = getComputedStyle(el);
    return st.visibility !== 'hidden' && st.display !== 'none';
  };
  const rotulo = (el) => {
    const tag = el.tagName.toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select') {
      return norm(el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.value
        || el.getAttribute('title') || '');
    }
    return norm(el.innerText || el.getAttribute('aria-label') || el.getAttribute('title')
      || el.getAttribute('alt') || '');
  };
  let candidatos;
  try {
    if (typeof a.referencia === 'string' && a.referencia) {
      candidatos = Array.from(document.querySelectorAll('[data-orq-ref]'))
        .filter((el) => el.getAttribute('data-orq-ref') === a.referencia);
    } else if (typeof a.seletor === 'string' && a.seletor) {
      candidatos = Array.from(document.querySelectorAll(a.seletor));
    } else {
      candidatos = Array.from(document.querySelectorAll('body *'));
    }
  } catch (_) {
    return { erro: 'seletor_invalido' };
  }
  if (typeof a.texto === 'string' && a.texto) {
    const procurado = norm(a.texto).toLowerCase();
    candidatos = candidatos.filter((el) => {
      const t = rotulo(el).toLowerCase();
      return a.exato ? t === procurado : t.includes(procurado);
    });
    const ancestrais = new Set();
    for (const c of candidatos) {
      let p = c.parentElement;
      while (p && !ancestrais.has(p)) {
        ancestrais.add(p);
        p = p.parentElement;
      }
    }
    candidatos = candidatos.filter((c) => !ancestrais.has(c));
  }
  candidatos = candidatos.filter(visivel);
  const indice = Math.max(0, Math.floor(Number(a.indice)) || 0);
  if (indice >= candidatos.length) return { erro: 'nao_encontrado', total: candidatos.length };
  const el = candidatos[indice];
  el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
  const r = el.getBoundingClientRect();
  const x = r.left + r.width / 2;
  const y = r.top + r.height / 2;
  if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) {
    return { erro: 'fora_da_tela', total: candidatos.length };
  }
  const topo = document.elementFromPoint(x, y);
  const livre = !!topo && (topo === el || el.contains(topo) || topo.contains(el));
  return {
    x: Math.round(x * 100) / 100,
    y: Math.round(y * 100) / 100,
    largura: Math.round(r.width),
    altura: Math.round(r.height),
    tag: el.tagName.toLowerCase(),
    texto: rotulo(el).slice(0, 200),
    ref: el.getAttribute('data-orq-ref'),
    total: candidatos.length,
    encoberto: !livre,
    encoberto_por: livre || !topo ? null : topo.tagName.toLowerCase() + (topo.id ? '#' + topo.id : ''),
  };
}"#;

/// Permissões web sensíveis negadas por padrão via `Browser.setPermission` (`PS-N4`, nomes W3C
/// `PermissionDescriptor` aceitos pelo Chromium CDP `1.3`).
pub const PERMISSOES_WEB_NEGADAS: &[&str] = &[
    "camera",
    "microphone",
    "geolocation",
    "notifications",
    "clipboard-read",
    "clipboard-write",
    "midi",
    "display-capture",
    "idle-detection",
    "sensors",
    "usb",
    "serial",
    "hid",
    "bluetooth",
];

// ============================================================================================
// Relógio injetável (para testes determinísticos de 12→2→0 FPS e idle shutdown 15 min)
// ============================================================================================

/// Relógio monotônico em milissegundos usado pela cadência adaptativa e varredura de ociosidade.
pub trait RelogioCdp: Send + Sync {
    fn agora_ms(&self) -> u64;
}

/// Relógio real baseado em `std::time::Instant`.
#[derive(Debug)]
pub struct RelogioMonotonico {
    inicio: Instant,
}

impl Default for RelogioMonotonico {
    fn default() -> Self {
        Self {
            inicio: Instant::now(),
        }
    }
}

impl RelogioCdp for RelogioMonotonico {
    fn agora_ms(&self) -> u64 {
        u64::try_from(self.inicio.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

fn unix_agora_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}

// ============================================================================================
// Transporte de pipe `\0`-delimited e ponto de encaixe `LancadorChromePipe` (3B-1 -> 3B-2)
// ============================================================================================

/// Par de streams assíncronos representando o pipe CDP (`--remote-debugging-pipe`, fds 3/4).
pub struct ParPipeCdp {
    pub leitura: Box<dyn AsyncRead + Unpin + Send>,
    pub escrita: Box<dyn AsyncWrite + Unpin + Send>,
}

impl ParPipeCdp {
    pub fn novo<R, W>(leitura: R, escrita: W) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self {
            leitura: Box::new(leitura),
            escrita: Box::new(escrita),
        }
    }

    /// Cria um par bidirecional em memória (`(lado_motor, lado_chrome)`) sobre dois canais duplex.
    pub fn par_duplex(capacidade_bytes: usize) -> (Self, Self) {
        let cap = capacidade_bytes.max(4096);
        let (motor_tx, chrome_rx) = tokio::io::duplex(cap);
        let (chrome_tx, motor_rx) = tokio::io::duplex(cap);
        (
            Self::novo(motor_rx, motor_tx),
            Self::novo(chrome_rx, chrome_tx),
        )
    }
}

/// Pedido validado enviado ao [`LancadorChromePipe`] (flags já conferidas por `validar_flags_chrome`).
#[derive(Debug, Clone)]
pub struct PedidoLancamentoChrome {
    pub perfil_id: String,
    pub tipo_perfil: TipoPerfil,
    pub motor: MotorNavegador,
    pub user_data_dir: Option<PathBuf>,
    pub flags: Vec<String>,
    pub ip_proxy: IpAddr,
    pub porta_proxy: u16,
}

/// Controle de ciclo de vida do processo Chrome lançado.
pub trait ControleProcessoChrome: Send + Sync {
    fn pid(&self) -> Option<u32>;
    fn encerrar<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<(), ErroC7>> + Send + 'a>>;
}

/// Instância ativa retornada pelo lançador de processo Chrome sobre pipe.
pub struct ProcessoChromePipe {
    pub pipe: ParPipeCdp,
    pub controle: Box<dyn ControleProcessoChrome>,
    pub flags_aplicadas: Vec<String>,
}

/// Ponto de encaixe de lançamento de processo Chrome com `--remote-debugging-pipe`.
/// Na etapa 3B-1 é testado com lançador em memória; na etapa 3B-2 recebe a implementação real
/// com `command-fds` (mapeamento dos fds 3 e 4 sem `unsafe`).
pub trait LancadorChromePipe: Send + Sync {
    fn lancar<'a>(
        &'a self,
        pedido: PedidoLancamentoChrome,
    ) -> Pin<Box<dyn Future<Output = Result<ProcessoChromePipe, ErroC7>> + Send + 'a>>;
}

/// Lançador reservado para testes de erro de lançador indisponível.
#[derive(Debug, Default, Clone, Copy)]
pub struct LancadorChromePendente;

impl LancadorChromePipe for LancadorChromePendente {
    fn lancar<'a>(
        &'a self,
        pedido: PedidoLancamentoChrome,
    ) -> Pin<Box<dyn Future<Output = Result<ProcessoChromePipe, ErroC7>> + Send + 'a>> {
        Box::pin(async move {
            validar_flags_chrome(&pedido.flags)?;
            Err(ErroC7::indisponivel(
                ERRO_LANCADOR_INDISPONIVEL,
                "Lançador de processo Chrome não configurado.",
            )
            .com_regra("PS-N1"))
        })
    }
}

/// Lançador real do Google Chrome / Chromium via `--remote-debugging-pipe` mapeando os fds `3`
/// (leitura do Chrome ← nossa escrita) e `4` (escrita do Chrome → nossa leitura) com `command-fds`
/// sem código `unsafe` (`PS-N1`, etapa 3B-2).
#[derive(Debug, Clone)]
pub struct LancadorChromeReal {
    binario: PathBuf,
}

impl Default for LancadorChromeReal {
    fn default() -> Self {
        Self::padrao()
    }
}

impl LancadorChromeReal {
    pub fn padrao() -> Self {
        Self {
            binario: PathBuf::from(BINARIO_CHROME_PADRAO),
        }
    }

    pub fn com_binario(binario: PathBuf) -> Self {
        Self { binario }
    }

    pub fn binario(&self) -> &Path {
        &self.binario
    }
}

#[cfg(unix)]
struct ControleProcessoChromeReal {
    pid: Option<u32>,
    filho: Mutex<Option<tokio::process::Child>>,
}

#[cfg(unix)]
impl ControleProcessoChromeReal {
    fn novo(filho: tokio::process::Child) -> Self {
        let pid = filho.id();
        Self {
            pid,
            filho: Mutex::new(Some(filho)),
        }
    }
}

#[cfg(unix)]
impl Drop for ControleProcessoChromeReal {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.filho.try_lock()
            && let Some(mut child) = guard.take()
        {
            let _ = child.start_kill();
            let _ = child.try_wait();
        }
    }
}

#[cfg(unix)]
impl ControleProcessoChrome for ControleProcessoChromeReal {
    fn pid(&self) -> Option<u32> {
        self.pid
    }

    fn encerrar<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<(), ErroC7>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.filho.lock().await;
            let Some(mut child) = guard.take() else {
                return Ok(());
            };
            // Após `Browser.close`, aguarda encerramento limpo até TIMEOUT_BROWSER_CLOSE_S (5 s)
            // e força kill + wait caso o processo persista, garantindo 0 órfãos.
            match tokio::time::timeout(Duration::from_secs(TIMEOUT_BROWSER_CLOSE_S), child.wait())
                .await
            {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(e)) => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    Err(ErroC7::indisponivel(
                        ERRO_CDP_PROTOCOLO,
                        format!("Falha ao aguardar encerramento do Chrome: {e}"),
                    )
                    .com_regra("PS-N1"))
                }
                Err(_) => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    Ok(())
                }
            }
        })
    }
}

impl LancadorChromePipe for LancadorChromeReal {
    fn lancar<'a>(
        &'a self,
        pedido: PedidoLancamentoChrome,
    ) -> Pin<Box<dyn Future<Output = Result<ProcessoChromePipe, ErroC7>> + Send + 'a>> {
        Box::pin(async move {
            validar_flags_chrome(&pedido.flags)?;

            #[cfg(unix)]
            {
                use command_fds::{CommandFdExt, FdMapping};
                use std::process::Stdio;

                let meta = std::fs::metadata(&self.binario).map_err(|e| {
                    ErroC7::indisponivel(
                        ERRO_LANCADOR_INDISPONIVEL,
                        format!(
                            "Binário Chrome indisponível em {}: {e}",
                            self.binario.display()
                        ),
                    )
                    .com_regra("PS-N1")
                })?;
                if !meta.is_file() {
                    return Err(ErroC7::indisponivel(
                        ERRO_LANCADOR_INDISPONIVEL,
                        format!(
                            "Caminho do binário Chrome não é arquivo regular: {}",
                            self.binario.display()
                        ),
                    )
                    .com_regra("PS-N1"));
                }

                // Pipe 1: nossa escrita -> fd 3 (leitura do Chrome)
                let (pai_escrita, filho_leitura) = tokio::net::unix::pipe::pipe().map_err(|e| {
                    ErroC7::indisponivel(
                        ERRO_CDP_PROTOCOLO,
                        format!("Falha ao criar pipe CDP fd 3: {e}"),
                    )
                    .com_regra("PS-N1")
                })?;
                let fd_filho_3 = filho_leitura.into_blocking_fd().map_err(|e| {
                    ErroC7::indisponivel(
                        ERRO_CDP_PROTOCOLO,
                        format!("Falha ao preparar fd 3 bloqueante do Chrome: {e}"),
                    )
                    .com_regra("PS-N1")
                })?;

                // Pipe 2: fd 4 (escrita do Chrome) -> nossa leitura
                let (filho_escrita, pai_leitura) = tokio::net::unix::pipe::pipe().map_err(|e| {
                    ErroC7::indisponivel(
                        ERRO_CDP_PROTOCOLO,
                        format!("Falha ao criar pipe CDP fd 4: {e}"),
                    )
                    .com_regra("PS-N1")
                })?;
                let fd_filho_4 = filho_escrita.into_blocking_fd().map_err(|e| {
                    ErroC7::indisponivel(
                        ERRO_CDP_PROTOCOLO,
                        format!("Falha ao preparar fd 4 bloqueante do Chrome: {e}"),
                    )
                    .com_regra("PS-N1")
                })?;

                let mut std_cmd = std::process::Command::new(&self.binario);
                std_cmd
                    .args(&pedido.flags)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());

                std_cmd
                    .fd_mappings(vec![
                        FdMapping {
                            parent_fd: fd_filho_3,
                            child_fd: 3,
                        },
                        FdMapping {
                            parent_fd: fd_filho_4,
                            child_fd: 4,
                        },
                    ])
                    .map_err(|e| {
                        ErroC7::indisponivel(
                            ERRO_CDP_PROTOCOLO,
                            format!("Falha ao mapear fds 3/4 via command-fds: {e}"),
                        )
                        .com_regra("PS-N1")
                    })?;

                let mut tokio_cmd = tokio::process::Command::from(std_cmd);
                tokio_cmd.kill_on_drop(true);

                let filho = tokio_cmd.spawn().map_err(|e| {
                    ErroC7::indisponivel(
                        ERRO_LANCADOR_INDISPONIVEL,
                        format!("Falha ao iniciar Chrome ({}): {e}", self.binario.display()),
                    )
                    .com_regra("PS-N1")
                })?;

                // Fecha imediatamente as pontas do filho mantidas no `Command` no processo pai,
                // garantindo EOF imediato no pipe caso o Chrome encerre.
                drop(tokio_cmd);

                Ok(ProcessoChromePipe {
                    pipe: ParPipeCdp::novo(pai_leitura, pai_escrita),
                    controle: Box::new(ControleProcessoChromeReal::novo(filho)),
                    flags_aplicadas: pedido.flags,
                })
            }

            #[cfg(not(unix))]
            {
                Err(ErroC7::indisponivel(
                    ERRO_LANCADOR_INDISPONIVEL,
                    "Lançamento --remote-debugging-pipe por fds 3/4 requer plataforma Unix.",
                )
                .com_regra("PS-N1"))
            }
        })
    }
}

// ============================================================================================
// Conexão JSON-RPC CDP 1.3 sobre pipe delimitado por `\0`
// ============================================================================================

/// Evento CDP recebido do Chrome no transporte `\0`-delimited.
#[derive(Debug, Clone)]
pub struct EventoCdpBruto {
    pub session_id: Option<String>,
    pub method: String,
    pub params: Value,
}

#[derive(Debug, Clone)]
struct ErroCdpInterno {
    codigo: i64,
    mensagem: String,
}

type RespostaPendenteCdp = oneshot::Sender<Result<Value, ErroCdpInterno>>;
type MapaPendentesCdp = HashMap<u64, RespostaPendenteCdp>;

/// Conexão JSON-RPC CDP 1.3 multiplexada (`flatten: true`) sobre pipe delimitado por `\0`.
pub struct ConexaoCdpPipe {
    escrita: Arc<Mutex<Box<dyn AsyncWrite + Unpin + Send>>>,
    pendentes: Arc<Mutex<MapaPendentesCdp>>,
    prox_id: AtomicU64,
    tarefa_leitura: Mutex<Option<JoinHandle<()>>>,
}

impl ConexaoCdpPipe {
    pub fn iniciar(pipe: ParPipeCdp) -> (Arc<Self>, mpsc::Receiver<EventoCdpBruto>) {
        let (eventos_tx, eventos_rx) = mpsc::channel(256);
        let pendentes: Arc<Mutex<MapaPendentesCdp>> = Arc::new(Mutex::new(HashMap::new()));
        let pendentes_leitura = Arc::clone(&pendentes);
        let mut leitura = pipe.leitura;

        let tarefa = tokio::spawn(async move {
            let mut acumulado: Vec<u8> = Vec::with_capacity(8192);
            let mut chunk = [0u8; 8192];
            loop {
                match leitura.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let fatia = &chunk[..n];
                        let mut inicio = 0usize;
                        for (idx, &byte) in fatia.iter().enumerate() {
                            if byte == 0 {
                                acumulado.extend_from_slice(&fatia[inicio..idx]);
                                if !acumulado.is_empty() {
                                    despachar_quadro_cdp(
                                        &acumulado,
                                        &pendentes_leitura,
                                        &eventos_tx,
                                    )
                                    .await;
                                    acumulado.clear();
                                }
                                inicio = idx + 1;
                            }
                        }
                        if inicio < fatia.len() {
                            acumulado.extend_from_slice(&fatia[inicio..]);
                            if acumulado.len() > MAX_MENSAGEM_CDP_BYTES {
                                // Quadro corrompido ou gigante sem delimitador NUL: descarta e encerra.
                                break;
                            }
                        }
                    }
                }
            }
            // Falha todas as requisições pendentes quando o pipe fecha.
            let mut mapa = pendentes_leitura.lock().await;
            for (_, tx) in mapa.drain() {
                let _ = tx.send(Err(ErroCdpInterno {
                    codigo: -32000,
                    mensagem: "Pipe CDP encerrado antes da resposta.".to_owned(),
                }));
            }
        });

        let conexao = Arc::new(Self {
            escrita: Arc::new(Mutex::new(pipe.escrita)),
            pendentes,
            prox_id: AtomicU64::new(1),
            tarefa_leitura: Mutex::new(Some(tarefa)),
        });

        (conexao, eventos_rx)
    }

    pub async fn enviar_comando(
        &self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ErroC7> {
        let id = self.prox_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut mapa = self.pendentes.lock().await;
            mapa.insert(id, tx);
        }

        let mut payload = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert("sessionId".to_owned(), Value::String(sid.to_owned()));
        }

        let mut bytes = serde_json::to_vec(&payload).map_err(|e| {
            ErroC7::entrada_invalida(
                ERRO_CDP_PROTOCOLO,
                format!("Falha ao serializar comando CDP {method}: {e}"),
            )
            .com_regra("PS-N1")
        })?;
        bytes.push(0);

        let escrita_res = {
            let mut w = self.escrita.lock().await;
            match w.write_all(&bytes).await {
                Ok(()) => w.flush().await,
                Err(e) => Err(e),
            }
        };

        if let Err(e) = escrita_res {
            let mut mapa = self.pendentes.lock().await;
            mapa.remove(&id);
            return Err(ErroC7::indisponivel(
                ERRO_CDP_PROTOCOLO,
                format!("Falha ao escrever no pipe CDP ({method}): {e}"),
            )
            .com_regra("PS-N1"));
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(resultado))) => Ok(resultado),
            Ok(Ok(Err(err))) => Err(ErroC7::nova(
                502,
                ERRO_CDP_PROTOCOLO,
                format!("Erro CDP em {method} ({}): {}", err.codigo, err.mensagem),
                false,
                Some("PS-N1"),
            )),
            Ok(Err(_)) => Err(ErroC7::indisponivel(
                ERRO_CDP_PROTOCOLO,
                format!("Canal de resposta CDP fechado em {method}."),
            )
            .com_regra("PS-N1")),
            Err(_) => {
                let mut mapa = self.pendentes.lock().await;
                mapa.remove(&id);
                Err(ErroC7::nova(
                    504,
                    ERRO_CDP_TIMEOUT,
                    format!("Tempo esgotado aguardando resposta CDP de {method}."),
                    true,
                    Some("PS-N5"),
                ))
            }
        }
    }

    pub async fn encerrar(&self) {
        if let Some(handle) = self.tarefa_leitura.lock().await.take() {
            handle.abort();
        }
        let mut mapa = self.pendentes.lock().await;
        mapa.clear();
    }
}

async fn despachar_quadro_cdp(
    bytes: &[u8],
    pendentes: &Mutex<MapaPendentesCdp>,
    eventos_tx: &mpsc::Sender<EventoCdpBruto>,
) {
    let Ok(val) = serde_json::from_slice::<Value>(bytes) else {
        return;
    };
    let Some(obj) = val.as_object() else {
        return;
    };

    if let Some(id) = obj.get("id").and_then(Value::as_u64) {
        let tx_opt = {
            let mut mapa = pendentes.lock().await;
            mapa.remove(&id)
        };
        if let Some(tx) = tx_opt {
            if let Some(err) = obj.get("error").and_then(Value::as_object) {
                let codigo = err.get("code").and_then(Value::as_i64).unwrap_or(-32000);
                let mensagem = err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("erro CDP sem mensagem")
                    .to_owned();
                let _ = tx.send(Err(ErroCdpInterno { codigo, mensagem }));
            } else {
                let result = obj.get("result").cloned().unwrap_or_else(|| json!({}));
                let _ = tx.send(Ok(result));
            }
        }
        return;
    }

    if let Some(method) = obj.get("method").and_then(Value::as_str) {
        let session_id = obj
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
        let _ = eventos_tx.try_send(EventoCdpBruto {
            session_id,
            method: method.to_owned(),
            params,
        });
    }
}

// ============================================================================================
// Modelos tipados de estado, screencast, upload e auditoria sem vazamento
// ============================================================================================

/// Configuração global do gerenciador CDP pipe (`PS-N1`, `PS-N4`, `PS-N5`).
#[derive(Debug, Clone)]
pub struct ConfigMotorCdp {
    pub pasta_perfis: PathBuf,
    pub pasta_uploads_permitida: Option<PathBuf>,
    pub endereco_proxy: SocketAddr,
    pub politica_ssrf: PoliticaSsrfNavegador,
    pub max_perfis_simultaneos: usize,
    pub max_abas_por_perfil: usize,
    pub lang_padrao: Option<String>,
    pub timeout_comando: Duration,
    pub timeout_navegacao: Duration,
}

impl ConfigMotorCdp {
    pub fn padrao(pasta_perfis: PathBuf) -> Self {
        Self {
            pasta_perfis,
            pasta_uploads_permitida: None,
            endereco_proxy: SocketAddr::from((IP_PROXY_SAIDA_PADRAO, PORTA_PROXY_SAIDA_PADRAO)),
            politica_ssrf: PoliticaSsrfNavegador::default(),
            max_perfis_simultaneos: MAX_LIGADOS_PADRAO,
            max_abas_por_perfil: MAX_ABAS_PADRAO,
            lang_padrao: Some("pt-BR".to_owned()),
            timeout_comando: Duration::from_secs(TIMEOUT_COMANDO_CDP_PADRAO_S),
            timeout_navegacao: Duration::from_secs(TIMEOUT_NAVEGACAO_PADRAO_S),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResumoPerfilCdp {
    pub perfil_id: String,
    pub tipo_perfil: TipoPerfil,
    pub motor: MotorNavegador,
    pub ligado: bool,
    pub abas_qtd: usize,
    pub ocioso_min: u32,
    pub max_abas: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_data_dir: Option<String>,
    pub flags_aplicadas: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct InfoAbaCdp {
    pub aba_id: String,
    pub target_id: String,
    pub titulo: String,
    pub url: String,
    pub ativa: bool,
    pub carregando: bool,
    pub pode_voltar: bool,
    pub pode_avancar: bool,
    pub largura: u32,
    pub altura: u32,
    pub dpr: f64,
    pub modo_controle: ModoControle,
    pub screencast_ativo: bool,
    pub fps_atual: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct QuadroScreencastCdp {
    pub seq: u64,
    pub aba_id: String,
    pub formato: FormatoScreencast,
    pub largura: u32,
    pub altura: u32,
    pub dados_b64: String,
    pub tamanho_bytes: usize,
    pub fps_efetivo: u8,
    pub ts_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PedidoUploadCdp {
    pub pedido_id: String,
    pub perfil_id: String,
    pub aba_id: String,
    pub multiplo: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_node_id: Option<i64>,
}

/// Evento emitido para assinantes de screencast / estado de uma aba.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "evento", rename_all = "snake_case")]
pub enum EventoAbaCdp {
    Quadro(QuadroScreencastCdp),
    Estado {
        aba_id: String,
        url: String,
        titulo: String,
        carregando: bool,
        fps_atual: u8,
    },
    UploadPedido(PedidoUploadCdp),
    Encerrado {
        aba_id: String,
        motivo: String,
    },
}

/// Registro seguro de auditoria (`PS-N4`): jamais armazena query string, caminho, `code=` OAuth,
/// cookies, teclas, texto colado ou quadros — apenas `host` e `eTLD+1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RegistroAuditoriaCdp {
    pub ts_unix_s: i64,
    pub perfil_id: String,
    pub acao: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destino: Option<AuditoriaUrlSegura>,
    pub bloqueado: bool,
}

/// Contadores de diagnóstico e segurança do motor CDP.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct MetricasMotorCdp {
    pub quadros_entregues: u64,
    pub quadros_descartados_tamanho: u64,
    pub quadros_descartados_cadencia: u64,
    pub quadros_descartados_em_voo: u64,
    pub bloqueios_fetch_r12: u64,
    pub bloqueios_popup_r12: u64,
    pub bloqueios_popup_limite: u64,
    pub downloads_negados: u64,
    pub paradas_screencast_automaticas: u64,
    pub perfis_encerrados_por_ociosidade: u64,
}

/// Assinatura ativa de fluxo de uma aba (`1` quadro em voo por assinante).
pub struct AssinaturaAbaCdp {
    pub assinante_id: u64,
    pub perfil_id: String,
    pub aba_id: String,
    pub receptor: mpsc::Receiver<EventoAbaCdp>,
}

struct AssinanteInterno {
    superficie: SuperficieSessao,
    aba_visivel: bool,
    ocultada_em_ms: Option<u64>,
    tx: mpsc::Sender<EventoAbaCdp>,
}

struct AbaAtiva {
    aba_id: String,
    target_id: String,
    session_id: String,
    titulo: String,
    url: String,
    ativa: bool,
    carregando: bool,
    pode_voltar: bool,
    pode_avancar: bool,
    largura: u32,
    altura: u32,
    dpr: f64,
    modo_controle: ModoControle,
    parametros_screencast: ParametrosScreencast,
    screencast_ligado: bool,
    ultima_entrada_ms: u64,
    ultimo_quadro_enviado_ms: Option<u64>,
    seq_quadro: u64,
    fps_atual: u8,
    assinantes: HashMap<u64, AssinanteInterno>,
    pedidos_upload: HashMap<String, PedidoUploadCdp>,
}

struct PerfilAtivo {
    perfil_id: String,
    politica: PoliticaPerfilValidada,
    browser_context_id: Option<String>,
    user_data_dir: Option<PathBuf>,
    pasta_efemera_limpar: Option<PathBuf>,
    flags_aplicadas: Vec<String>,
    conexao: Arc<ConexaoCdpPipe>,
    controle: Arc<dyn ControleProcessoChrome>,
    tarefa_eventos: JoinHandle<()>,
    abas: HashMap<String, AbaAtiva>,
    aba_ativa_id: Option<String>,
    aberturas_em_curso: usize,
    ultima_atividade_ms: u64,
}

struct EstadoCompartilhadoMotor {
    perfis: HashMap<String, PerfilAtivo>,
    auditoria: VecDeque<RegistroAuditoriaCdp>,
    metricas: MetricasMotorCdp,
    prox_assinante_id: u64,
    prox_aba_seq: u64,
    prox_upload_seq: u64,
}

impl EstadoCompartilhadoMotor {
    fn novo() -> Self {
        Self {
            perfis: HashMap::new(),
            auditoria: VecDeque::with_capacity(MAX_REGISTROS_AUDITORIA),
            metricas: MetricasMotorCdp::default(),
            prox_assinante_id: 1,
            prox_aba_seq: 1,
            prox_upload_seq: 1,
        }
    }

    fn registrar_auditoria(
        &mut self,
        perfil_id: &str,
        acao: &str,
        url_opt: Option<&str>,
        bloqueado: bool,
    ) {
        let destino = url_opt.and_then(|u| auditoria_url_sem_vazamento(u).ok());
        if self.auditoria.len() >= MAX_REGISTROS_AUDITORIA {
            self.auditoria.pop_front();
        }
        self.auditoria.push_back(RegistroAuditoriaCdp {
            ts_unix_s: unix_agora_s(),
            perfil_id: perfil_id.to_owned(),
            acao: acao.to_owned(),
            destino,
            bloqueado,
        });
    }
}

/// Gerenciador de perfis, abas, segurança CDP, screencast adaptativo e ociosidade.
pub struct GerenciadorCdpPipe {
    config: ConfigMotorCdp,
    lancador: Arc<dyn LancadorChromePipe>,
    relogio: Arc<dyn RelogioCdp>,
    estado: Arc<Mutex<EstadoCompartilhadoMotor>>,
}

impl GerenciadorCdpPipe {
    pub fn novo(config: ConfigMotorCdp, lancador: Arc<dyn LancadorChromePipe>) -> Arc<Self> {
        Self::com_relogio(config, lancador, Arc::new(RelogioMonotonico::default()))
    }

    pub fn com_relogio(
        config: ConfigMotorCdp,
        lancador: Arc<dyn LancadorChromePipe>,
        relogio: Arc<dyn RelogioCdp>,
    ) -> Arc<Self> {
        Arc::new(Self {
            config,
            lancador,
            relogio,
            estado: Arc::new(Mutex::new(EstadoCompartilhadoMotor::novo())),
        })
    }

    pub fn config(&self) -> &ConfigMotorCdp {
        &self.config
    }

    /// Snapshot da auditoria sem vazamento (`PS-N4`: apenas `host` e `eTLD+1`).
    pub async fn auditoria(&self) -> Vec<RegistroAuditoriaCdp> {
        self.estado.lock().await.auditoria.iter().cloned().collect()
    }

    /// Snapshot das métricas de segurança e screencast do motor.
    pub async fn metricas(&self) -> MetricasMotorCdp {
        self.estado.lock().await.metricas.clone()
    }

    /// Lista perfis ligados atualmente no daemon.
    pub async fn listar_perfis(&self) -> Vec<ResumoPerfilCdp> {
        let guard = self.estado.lock().await;
        guard.perfis.values().map(resumo_perfil_de_ativo).collect()
    }

    fn politica_ssrf_fase2(&self) -> PoliticaSsrfNavegador {
        // Fase 2 (D6): sem exceção de loopback.
        let mut p = self.config.politica_ssrf.clone();
        p.excecoes_dev_local.clear();
        p
    }

    /// Abre (ou reutiliza se já ligado) um perfil isolado de navegador (`PS-N1`, `PS-N4`, `PS-N5`).
    pub async fn abrir_perfil(
        self: &Arc<Self>,
        perfil_id: &str,
        cfg_perfil: &ConfigPerfilNavegador,
    ) -> Result<ResumoPerfilCdp, ErroC7> {
        validar_identificador_seguro(perfil_id, "perfil_id")?;
        let politica_perfil = validar_config_perfil(cfg_perfil)?;
        let teto_perfis = self
            .config
            .max_perfis_simultaneos
            .min(politica_perfil.max_ligados)
            .max(1);

        {
            let mut guard = self.estado.lock().await;
            if let Some(existente) = guard.perfis.get_mut(perfil_id) {
                existente.ultima_atividade_ms = self.relogio.agora_ms();
                return Ok(resumo_perfil_de_ativo(existente));
            }
            if guard.perfis.len() >= teto_perfis {
                return Err(ErroC7::muitas_requisicoes(
                    ERRO_LIMITE_PERFIS,
                    format!(
                        "Limite de processos Chrome simultâneos atingido ({}/{teto_perfis}).",
                        guard.perfis.len()
                    ),
                )
                .com_regra("PS-N5"));
            }
        }

        let (user_data_dir, pasta_efemera_limpar, dir_lancamento) =
            if politica_perfil.tipo.eh_persistente() {
                let dir = criar_pasta_perfil_0700(&self.config.pasta_perfis, perfil_id)?;
                (Some(dir.clone()), None, dir)
            } else {
                let dir_ef = criar_pasta_efemera_0700(&self.config.pasta_perfis, perfil_id)?;
                (None, Some(dir_ef.clone()), dir_ef)
            };

        let mut flags = construir_flags_chrome(
            self.config.endereco_proxy.ip(),
            self.config.endereco_proxy.port(),
        )?;
        let dir_str = dir_lancamento.to_str().ok_or_else(|| {
            if let Some(ref p) = pasta_efemera_limpar {
                let _ = std::fs::remove_dir_all(p);
            }
            ErroC7::entrada_invalida(
                ERRO_PERFIL_INVALIDO,
                "Caminho de perfil não é UTF-8 válido.",
            )
            .com_regra("PS-N1")
        })?;
        flags.push(format!("--user-data-dir={dir_str}"));
        if let Some(ref lang) = self.config.lang_padrao {
            flags.push(format!("--lang={lang}"));
        }
        validar_flags_chrome(&flags)?;

        let pedido = PedidoLancamentoChrome {
            perfil_id: perfil_id.to_owned(),
            tipo_perfil: politica_perfil.tipo,
            motor: politica_perfil.motor,
            user_data_dir: Some(dir_lancamento),
            flags: flags.clone(),
            ip_proxy: self.config.endereco_proxy.ip(),
            porta_proxy: self.config.endereco_proxy.port(),
        };

        let proc_chrome = match self.lancador.lancar(pedido).await {
            Ok(p) => p,
            Err(e) => {
                if let Some(ref p) = pasta_efemera_limpar {
                    let _ = std::fs::remove_dir_all(p);
                }
                return Err(e);
            }
        };
        if let Err(e) = validar_flags_chrome(&proc_chrome.flags_aplicadas) {
            let _ = proc_chrome.controle.encerrar().await;
            if let Some(ref p) = pasta_efemera_limpar {
                let _ = std::fs::remove_dir_all(p);
            }
            return Err(e);
        }

        let (conexao, eventos_rx) = ConexaoCdpPipe::iniciar(proc_chrome.pipe);
        let controle: Arc<dyn ControleProcessoChrome> = Arc::from(proc_chrome.controle);

        // Inicialização obrigatória de segurança no nível do navegador (PS-N4)
        let browser_context_id = if politica_perfil.tipo.eh_efemero() {
            let resp = match conexao
                .enviar_comando(
                    None,
                    "Target.createBrowserContext",
                    json!({ "disposeOnDetach": true }),
                    self.config.timeout_comando,
                )
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    conexao.encerrar().await;
                    let _ = controle.encerrar().await;
                    if let Some(ref p) = pasta_efemera_limpar {
                        let _ = std::fs::remove_dir_all(p);
                    }
                    return Err(e);
                }
            };
            let Some(ctx_id) = resp
                .get("browserContextId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                // Mesmo teardown dos outros erros da subida: sem ele ficavam o Chrome e a
                // pasta efêmera do perfil.
                conexao.encerrar().await;
                let _ = controle.encerrar().await;
                if let Some(ref p) = pasta_efemera_limpar {
                    let _ = std::fs::remove_dir_all(p);
                }
                return Err(ErroC7::nova(
                    502,
                    ERRO_CDP_PROTOCOLO,
                    "Target.createBrowserContext não devolveu browserContextId.",
                    false,
                    Some("PS-N4"),
                ));
            };
            Some(ctx_id.to_owned())
        } else {
            None
        };

        if let Err(e) = aplicar_protecoes_browser(
            &conexao,
            browser_context_id.as_deref(),
            self.config.timeout_comando,
        )
        .await
        {
            conexao.encerrar().await;
            let _ = controle.encerrar().await;
            if let Some(ref p) = pasta_efemera_limpar {
                let _ = std::fs::remove_dir_all(p);
            }
            return Err(e);
        }

        let self_cl = Arc::clone(self);
        let pid_str = perfil_id.to_owned();
        let tarefa_eventos = tokio::spawn(async move {
            loop_eventos_perfil(self_cl, pid_str, eventos_rx).await;
        });

        let agora = self.relogio.agora_ms();
        let mut guard = self.estado.lock().await;
        if guard.perfis.len() >= teto_perfis {
            drop(guard);
            tarefa_eventos.abort();
            conexao.encerrar().await;
            let _ = controle.encerrar().await;
            if let Some(ref p) = pasta_efemera_limpar {
                let _ = std::fs::remove_dir_all(p);
            }
            return Err(ErroC7::muitas_requisicoes(
                ERRO_LIMITE_PERFIS,
                format!("Limite de processos Chrome simultâneos atingido ({teto_perfis})."),
            )
            .com_regra("PS-N5"));
        }

        let ativo = PerfilAtivo {
            perfil_id: perfil_id.to_owned(),
            politica: politica_perfil,
            browser_context_id,
            user_data_dir,
            pasta_efemera_limpar,
            flags_aplicadas: proc_chrome.flags_aplicadas,
            conexao,
            controle,
            tarefa_eventos,
            abas: HashMap::new(),
            aba_ativa_id: None,
            aberturas_em_curso: 0,
            ultima_atividade_ms: agora,
        };
        let resumo = resumo_perfil_de_ativo(&ativo);
        guard.perfis.insert(perfil_id.to_owned(), ativo);
        guard.registrar_auditoria(perfil_id, "abrir_perfil", None, false);
        Ok(resumo)
    }

    /// Encerra um perfil de forma limpa: para todos os screencasts, descarta contexto efêmero,
    /// envia `Browser.close` e finaliza o processo (`PS-N1`, `PS-N4`).
    pub async fn encerrar_perfil(&self, perfil_id: &str) -> Result<(), ErroC7> {
        let perfil = {
            let mut guard = self.estado.lock().await;
            let Some(p) = guard.perfis.remove(perfil_id) else {
                return Err(ErroC7::nova(
                    404,
                    ERRO_PERFIL_NAO_ENCONTRADO,
                    format!("Perfil \"{perfil_id}\" não está ligado."),
                    false,
                    Some("PS-N1"),
                ));
            };
            guard.registrar_auditoria(perfil_id, "encerrar_perfil", None, false);
            p
        };

        executar_teardown_perfil(perfil, self.config.timeout_comando).await;
        Ok(())
    }

    /// Lista todas as abas abertas de um perfil.
    pub async fn listar_abas(&self, perfil_id: &str) -> Result<Vec<InfoAbaCdp>, ErroC7> {
        let guard = self.estado.lock().await;
        let Some(perfil) = guard.perfis.get(perfil_id) else {
            return Err(erro_perfil_ausente(perfil_id));
        };
        let mut abas: Vec<InfoAbaCdp> = perfil.abas.values().map(info_de_aba).collect();
        abas.sort_by(|a, b| a.aba_id.cmp(&b.aba_id));
        Ok(abas)
    }

    /// Abre nova aba multiplexada via `Target.attachToTarget` (`flatten: true`), validando teto
    /// (`<= 8` -> `429`), guarda `R12` e instalando `Fetch.enable` + `Page.setInterceptFileChooserDialog`.
    pub async fn abrir_aba(
        &self,
        perfil_id: &str,
        url_inicial: Option<&str>,
        largura: Option<u32>,
        altura: Option<u32>,
        dpr: Option<f64>,
    ) -> Result<InfoAbaCdp, ErroC7> {
        let url_str = url_inicial
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("about:blank");

        let (conexao, browser_context_id, tipo_perfil) = {
            let mut guard = self.estado.lock().await;
            let Some(perfil) = guard.perfis.get_mut(perfil_id) else {
                return Err(erro_perfil_ausente(perfil_id));
            };
            let teto_abas = perfil
                .politica
                .max_abas
                .min(self.config.max_abas_por_perfil);
            verificar_abertura_aba(perfil.abas.len(), teto_abas)?;
            perfil.aberturas_em_curso = perfil.aberturas_em_curso.saturating_add(1);
            (
                Arc::clone(&perfil.conexao),
                perfil.browser_context_id.clone(),
                perfil.politica.tipo,
            )
        };

        let politica_r12 = self.politica_ssrf_fase2();
        let destino = match validar_url_navegador_r12(
            url_str,
            ContextoValidacaoR12 {
                tipo_perfil,
                permitir_about_blank: true,
            },
            &politica_r12,
        ) {
            Ok(d) => d,
            Err(e) => {
                self.decrementar_abertura_em_curso(perfil_id).await;
                return Err(e);
            }
        };

        // Cria o target sempre em `about:blank` para ativar `Fetch.enable` e
        // `Page.setInterceptFileChooserDialog` ANTES do primeiro byte da URL alvo!
        let mut create_params = json!({ "url": "about:blank" });
        if let Some(ref ctx_id) = browser_context_id
            && let Some(obj) = create_params.as_object_mut()
        {
            obj.insert("browserContextId".to_owned(), Value::String(ctx_id.clone()));
        }

        let criado = match conexao
            .enviar_comando(
                None,
                "Target.createTarget",
                create_params,
                self.config.timeout_navegacao,
            )
            .await
        {
            Ok(v) => v,
            Err(e) => {
                self.decrementar_abertura_em_curso(perfil_id).await;
                return Err(e);
            }
        };
        let Some(target_id) = criado
            .get("targetId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
        else {
            self.decrementar_abertura_em_curso(perfil_id).await;
            return Err(ErroC7::nova(
                502,
                ERRO_CDP_PROTOCOLO,
                "Target.createTarget não devolveu targetId.",
                false,
                Some("PS-N1"),
            ));
        };

        let (session_id, w, h, dpr_clamped) = match anexar_e_proteger_aba(
            &conexao,
            &target_id,
            largura.unwrap_or(1_280),
            altura.unwrap_or(800),
            dpr.unwrap_or(1.0),
            self.config.timeout_comando,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                self.decrementar_abertura_em_curso(perfil_id).await;
                let _ = conexao
                    .enviar_comando(
                        None,
                        "Target.closeTarget",
                        json!({ "targetId": target_id }),
                        self.config.timeout_comando,
                    )
                    .await;
                return Err(e);
            }
        };

        if destino.url_normalizada != "about:blank"
            && let Err(e) = conexao
                .enviar_comando(
                    Some(&session_id),
                    "Page.navigate",
                    json!({ "url": destino.url_normalizada }),
                    self.config.timeout_navegacao,
                )
                .await
        {
            self.decrementar_abertura_em_curso(perfil_id).await;
            let _ = conexao
                .enviar_comando(
                    None,
                    "Target.closeTarget",
                    json!({ "targetId": target_id }),
                    self.config.timeout_comando,
                )
                .await;
            return Err(e);
        }

        let agora = self.relogio.agora_ms();
        let mut guard = self.estado.lock().await;
        let prox_seq = guard.prox_aba_seq;
        guard.prox_aba_seq = guard.prox_aba_seq.saturating_add(1);

        let Some(perfil) = guard.perfis.get_mut(perfil_id) else {
            return Err(erro_perfil_ausente(perfil_id));
        };
        perfil.aberturas_em_curso = perfil.aberturas_em_curso.saturating_sub(1);
        let teto_abas = perfil
            .politica
            .max_abas
            .min(self.config.max_abas_por_perfil);
        if let Err(e) = verificar_abertura_aba(perfil.abas.len(), teto_abas) {
            drop(guard);
            let _ = conexao
                .enviar_comando(
                    None,
                    "Target.closeTarget",
                    json!({ "targetId": target_id }),
                    self.config.timeout_comando,
                )
                .await;
            return Err(e);
        }

        for existente in perfil.abas.values_mut() {
            existente.ativa = false;
        }

        let aba_id = format!("aba-{prox_seq}");
        let aba = AbaAtiva {
            aba_id: aba_id.clone(),
            target_id,
            session_id,
            titulo: String::new(),
            url: destino.url_normalizada.clone(),
            ativa: true,
            carregando: false,
            pode_voltar: false,
            pode_avancar: false,
            largura: w,
            altura: h,
            dpr: dpr_clamped,
            modo_controle: ModoControle::Assumido,
            parametros_screencast: ParametrosScreencast {
                viewport_largura: w,
                viewport_altura: h,
                dpr: dpr_clamped,
                ..ParametrosScreencast::default()
            },
            screencast_ligado: false,
            ultima_entrada_ms: agora,
            ultimo_quadro_enviado_ms: None,
            seq_quadro: 0,
            fps_atual: 0,
            assinantes: HashMap::new(),
            pedidos_upload: HashMap::new(),
        };
        let info = info_de_aba(&aba);
        perfil.aba_ativa_id = Some(aba_id.clone());
        perfil.ultima_atividade_ms = agora;
        perfil.abas.insert(aba_id, aba);
        guard.registrar_auditoria(
            perfil_id,
            "abrir_aba",
            if destino.url_normalizada == "about:blank" {
                None
            } else {
                Some(&destino.url_normalizada)
            },
            false,
        );
        Ok(info)
    }

    /// Fecha aba, parando imediatamente qualquer screencast ativo (`PS-N5`).
    pub async fn fechar_aba(&self, perfil_id: &str, aba_id: &str) -> Result<(), ErroC7> {
        let (conexao, target_id, session_id, tinha_screencast, assinantes) = {
            let mut guard = self.estado.lock().await;
            let Some(perfil) = guard.perfis.get_mut(perfil_id) else {
                return Err(erro_perfil_ausente(perfil_id));
            };
            let Some(aba) = perfil.abas.remove(aba_id) else {
                return Err(erro_aba_ausente(aba_id));
            };
            if perfil.aba_ativa_id.as_deref() == Some(aba_id) {
                perfil.aba_ativa_id = perfil.abas.keys().next().cloned();
                if let Some(ref nova_ativa) = perfil.aba_ativa_id
                    && let Some(a) = perfil.abas.get_mut(nova_ativa)
                {
                    a.ativa = true;
                }
            }
            perfil.ultima_atividade_ms = self.relogio.agora_ms();
            let con = Arc::clone(&perfil.conexao);
            guard.registrar_auditoria(perfil_id, "fechar_aba", None, false);
            (
                con,
                aba.target_id,
                aba.session_id,
                aba.screencast_ligado,
                aba.assinantes,
            )
        };

        for sub in assinantes.into_values() {
            let _ = sub.tx.try_send(EventoAbaCdp::Encerrado {
                aba_id: aba_id.to_owned(),
                motivo: "aba_fechada".to_owned(),
            });
        }

        if tinha_screencast {
            let _ = conexao
                .enviar_comando(
                    Some(&session_id),
                    "Page.stopScreencast",
                    json!({}),
                    self.config.timeout_comando,
                )
                .await;
        }

        let _ = conexao
            .enviar_comando(
                None,
                "Target.closeTarget",
                json!({ "targetId": target_id }),
                self.config.timeout_comando,
            )
            .await?;
        Ok(())
    }

    /// Ativa aba no Chrome e pausa eventual screencast da aba anteriormente ativa (`PS-N5`).
    pub async fn ativar_aba(&self, perfil_id: &str, aba_id: &str) -> Result<(), ErroC7> {
        let (conexao, target_id, sessoes_parar) = {
            let mut guard = self.estado.lock().await;
            let Some(perfil) = guard.perfis.get_mut(perfil_id) else {
                return Err(erro_perfil_ausente(perfil_id));
            };
            if !perfil.abas.contains_key(aba_id) {
                return Err(erro_aba_ausente(aba_id));
            }
            let mut parar = Vec::new();
            let mut alvo_target = String::new();
            for (id, aba) in &mut perfil.abas {
                if id == aba_id {
                    aba.ativa = true;
                    alvo_target = aba.target_id.clone();
                } else {
                    aba.ativa = false;
                    if aba.screencast_ligado {
                        aba.screencast_ligado = false;
                        aba.fps_atual = 0;
                        parar.push(aba.session_id.clone());
                    }
                }
            }
            perfil.aba_ativa_id = Some(aba_id.to_owned());
            perfil.ultima_atividade_ms = self.relogio.agora_ms();
            (Arc::clone(&perfil.conexao), alvo_target, parar)
        };

        for sid in sessoes_parar {
            let _ = conexao
                .enviar_comando(
                    Some(&sid),
                    "Page.stopScreencast",
                    json!({}),
                    self.config.timeout_comando,
                )
                .await;
        }

        let _ = conexao
            .enviar_comando(
                None,
                "Target.activateTarget",
                json!({ "targetId": target_id }),
                self.config.timeout_comando,
            )
            .await?;
        Ok(())
    }

    /// Navega para uma URL após reaplicar integralmente a guarda `R12` e registra apenas
    /// `host`/`eTLD+1` na auditoria (`PS-N2`, `PS-N4`, `PS-N5`).
    pub async fn navegar(
        &self,
        perfil_id: &str,
        aba_id: &str,
        url_crua: &str,
    ) -> Result<String, ErroC7> {
        let (conexao, session_id, tipo_perfil) = self.obter_sessao_aba(perfil_id, aba_id).await?;
        let politica_r12 = self.politica_ssrf_fase2();
        let destino = match validar_url_navegador_r12(
            url_crua,
            ContextoValidacaoR12 {
                tipo_perfil,
                permitir_about_blank: true,
            },
            &politica_r12,
        ) {
            Ok(d) => d,
            Err(e) => {
                let mut guard = self.estado.lock().await;
                guard.registrar_auditoria(perfil_id, "navegar_bloqueado", None, true);
                return Err(e);
            }
        };

        let _ = conexao
            .enviar_comando(
                Some(&session_id),
                "Page.navigate",
                json!({ "url": destino.url_normalizada }),
                self.config.timeout_navegacao,
            )
            .await?;

        let agora = self.relogio.agora_ms();
        let mut guard = self.estado.lock().await;
        if let Some(perfil) = guard.perfis.get_mut(perfil_id) {
            perfil.ultima_atividade_ms = agora;
            if let Some(aba) = perfil.abas.get_mut(aba_id) {
                aba.url = destino.url_normalizada.clone();
                aba.ultima_entrada_ms = agora;
            }
        }
        guard.registrar_auditoria(
            perfil_id,
            "navegar",
            if destino.url_normalizada == "about:blank" {
                None
            } else {
                Some(&destino.url_normalizada)
            },
            false,
        );

        Ok(destino.url_normalizada)
    }

    /// Navega 1 passo para trás no histórico remoto (`Page.getNavigationHistory` + `navigateToHistoryEntry`).
    pub async fn voltar(&self, perfil_id: &str, aba_id: &str) -> Result<bool, ErroC7> {
        self.mover_historico(perfil_id, aba_id, -1).await
    }

    /// Navega 1 passo para frente no histórico remoto.
    pub async fn avancar(&self, perfil_id: &str, aba_id: &str) -> Result<bool, ErroC7> {
        self.mover_historico(perfil_id, aba_id, 1).await
    }

    async fn mover_historico(
        &self,
        perfil_id: &str,
        aba_id: &str,
        delta: isize,
    ) -> Result<bool, ErroC7> {
        let (conexao, session_id, tipo_perfil) = self.obter_sessao_aba(perfil_id, aba_id).await?;
        let hist = conexao
            .enviar_comando(
                Some(&session_id),
                "Page.getNavigationHistory",
                json!({}),
                self.config.timeout_comando,
            )
            .await?;

        let current_index = hist
            .get("currentIndex")
            .and_then(Value::as_i64)
            .and_then(|i| isize::try_from(i).ok())
            .unwrap_or(0);
        let Some(entries) = hist.get("entries").and_then(Value::as_array) else {
            return Ok(false);
        };
        let destino_idx = current_index + delta;
        if destino_idx < 0 || (destino_idx as usize) >= entries.len() {
            return Ok(false);
        }
        let entry = &entries[destino_idx as usize];
        let Some(entry_id) = entry.get("id").and_then(Value::as_i64) else {
            return Ok(false);
        };
        if let Some(entry_url) = entry.get("url").and_then(Value::as_str) {
            let politica_r12 = self.politica_ssrf_fase2();
            validar_url_navegador_r12(
                entry_url,
                ContextoValidacaoR12 {
                    tipo_perfil,
                    permitir_about_blank: true,
                },
                &politica_r12,
            )?;
        }

        let _ = conexao
            .enviar_comando(
                Some(&session_id),
                "Page.navigateToHistoryEntry",
                json!({ "entryId": entry_id }),
                self.config.timeout_navegacao,
            )
            .await?;

        let mut guard = self.estado.lock().await;
        if let Some(perfil) = guard.perfis.get_mut(perfil_id) {
            perfil.ultima_atividade_ms = self.relogio.agora_ms();
            if let Some(aba) = perfil.abas.get_mut(aba_id) {
                aba.pode_voltar = destino_idx > 0;
                aba.pode_avancar = (destino_idx as usize) + 1 < entries.len();
                if let Some(u) = entry.get("url").and_then(Value::as_str) {
                    aba.url = u.to_owned();
                }
            }
        }
        Ok(true)
    }

    /// Recarrega a aba atual (`Page.reload`).
    pub async fn recarregar(
        &self,
        perfil_id: &str,
        aba_id: &str,
        ignorar_cache: bool,
    ) -> Result<(), ErroC7> {
        let (conexao, session_id, _) = self.obter_sessao_aba(perfil_id, aba_id).await?;
        let _ = conexao
            .enviar_comando(
                Some(&session_id),
                "Page.reload",
                json!({ "ignoreCache": ignorar_cache }),
                self.config.timeout_navegacao,
            )
            .await?;
        self.tocar_atividade(perfil_id).await;
        Ok(())
    }

    /// Redimensiona viewport com clamp normativo (`320..=2560 × 320..=1600`, `dpr 1.0..=2.0`).
    pub async fn redimensionar(
        &self,
        perfil_id: &str,
        aba_id: &str,
        largura: u32,
        altura: u32,
        dpr: Option<f64>,
    ) -> Result<(u32, u32, f64), ErroC7> {
        let w = largura.clamp(VIEWPORT_LARGURA_MIN, VIEWPORT_LARGURA_MAX);
        let h = altura.clamp(VIEWPORT_ALTURA_MIN, VIEWPORT_ALTURA_MAX);
        let d = dpr
            .filter(|v| v.is_finite())
            .unwrap_or(1.0)
            .clamp(DPR_MIN, DPR_MAX);

        let (conexao, session_id, _) = self.obter_sessao_aba(perfil_id, aba_id).await?;
        let _ = conexao
            .enviar_comando(
                Some(&session_id),
                "Emulation.setDeviceMetricsOverride",
                json!({
                    "width": w,
                    "height": h,
                    "deviceScaleFactor": d,
                    "mobile": false,
                }),
                self.config.timeout_comando,
            )
            .await?;

        let mut guard = self.estado.lock().await;
        if let Some(perfil) = guard.perfis.get_mut(perfil_id) {
            perfil.ultima_atividade_ms = self.relogio.agora_ms();
            if let Some(aba) = perfil.abas.get_mut(aba_id) {
                aba.largura = w;
                aba.altura = h;
                aba.dpr = d;
                aba.parametros_screencast.viewport_largura = w;
                aba.parametros_screencast.viewport_altura = h;
                aba.parametros_screencast.dpr = d;
            }
        }
        Ok((w, h, d))
    }

    /// Altera o modo de controle da aba (`observar` | `assumido`).
    pub async fn definir_modo_controle(
        &self,
        perfil_id: &str,
        aba_id: &str,
        modo: ModoControle,
    ) -> Result<ModoControle, ErroC7> {
        let mut guard = self.estado.lock().await;
        let Some(perfil) = guard.perfis.get_mut(perfil_id) else {
            return Err(erro_perfil_ausente(perfil_id));
        };
        let Some(aba) = perfil.abas.get_mut(aba_id) else {
            return Err(erro_aba_ausente(aba_id));
        };
        aba.modo_controle = modo;
        perfil.ultima_atividade_ms = self.relogio.agora_ms();
        Ok(modo)
    }

    /// Envia lote interativo (`1..=32` eventos, `colar <= 64 KiB`) respeitando `modo_controle == assumido`.
    pub async fn enviar_entrada(
        &self,
        perfil_id: &str,
        aba_id: &str,
        eventos: &[EventoEntradaCdp],
        modo_override: Option<ModoControle>,
    ) -> Result<usize, ErroC7> {
        let (conexao, session_id, modo_efetivo) = {
            let guard = self.estado.lock().await;
            let Some(perfil) = guard.perfis.get(perfil_id) else {
                return Err(erro_perfil_ausente(perfil_id));
            };
            let Some(aba) = perfil.abas.get(aba_id) else {
                return Err(erro_aba_ausente(aba_id));
            };
            (
                Arc::clone(&perfil.conexao),
                aba.session_id.clone(),
                modo_override.unwrap_or(aba.modo_controle),
            )
        };

        validar_lote_entrada(modo_efetivo, eventos)?;

        for ev in eventos {
            despachar_evento_entrada_cdp(&conexao, &session_id, ev, self.config.timeout_comando)
                .await?;
        }

        let agora = self.relogio.agora_ms();
        let mut guard = self.estado.lock().await;
        if let Some(perfil) = guard.perfis.get_mut(perfil_id) {
            perfil.ultima_atividade_ms = agora;
            if let Some(aba) = perfil.abas.get_mut(aba_id) {
                aba.ultima_entrada_ms = agora;
            }
        }
        Ok(eventos.len())
    }

    /// Inicia (ou anexa novo assinante a) screencast adaptativo da aba (`12 → 2 → 0 FPS`, `<= 512 KiB`,
    /// `1` quadro em voo por assinante).
    pub async fn iniciar_screencast(
        &self,
        perfil_id: &str,
        aba_id: &str,
        parametros: ParametrosScreencast,
        superficie: SuperficieSessao,
    ) -> Result<AssinaturaAbaCdp, ErroC7> {
        validar_parametros_screencast(&parametros)?;

        // Canal de capacidade 1 garante no máximo 1 quadro em voo por assinante (PS-N5).
        let (tx, rx) = mpsc::channel(1);
        let agora = self.relogio.agora_ms();

        let (assinante_id, conexao, session_id, precisa_ligar_cdp) = {
            let mut guard = self.estado.lock().await;
            let id = guard.prox_assinante_id;
            guard.prox_assinante_id = guard.prox_assinante_id.saturating_add(1);

            let Some(perfil) = guard.perfis.get_mut(perfil_id) else {
                return Err(erro_perfil_ausente(perfil_id));
            };
            let Some(aba) = perfil.abas.get_mut(aba_id) else {
                return Err(erro_aba_ausente(aba_id));
            };

            aba.parametros_screencast = parametros.clone();
            aba.ultima_entrada_ms = agora;
            aba.assinantes.insert(
                id,
                AssinanteInterno {
                    superficie,
                    aba_visivel: true,
                    ocultada_em_ms: None,
                    tx,
                },
            );
            let ligar = !aba.screencast_ligado;
            aba.screencast_ligado = true;
            aba.fps_atual = calcular_cadencia_screencast(EstadoCadenciaScreencast {
                assinantes_ativos: aba.assinantes.len(),
                superficie,
                aba_visivel: true,
                segundos_aba_oculta: 0,
                segundos_sem_entrada: 0,
            })
            .fps;
            perfil.ultima_atividade_ms = agora;
            (
                id,
                Arc::clone(&perfil.conexao),
                aba.session_id.clone(),
                ligar,
            )
        };

        if precisa_ligar_cdp
            && let Err(e) = conexao
                .enviar_comando(
                    Some(&session_id),
                    "Page.startScreencast",
                    json!({
                        "format": parametros.format.as_str(),
                        "quality": parametros.quality,
                        "maxWidth": parametros.max_width,
                        "maxHeight": parametros.max_height,
                        "everyNthFrame": 1,
                    }),
                    self.config.timeout_comando,
                )
                .await
        {
            let mut guard = self.estado.lock().await;
            if let Some(perfil) = guard.perfis.get_mut(perfil_id)
                && let Some(aba) = perfil.abas.get_mut(aba_id)
            {
                aba.assinantes.remove(&assinante_id);
                if aba.assinantes.is_empty() {
                    aba.screencast_ligado = false;
                    aba.fps_atual = 0;
                }
            }
            return Err(e);
        }

        Ok(AssinaturaAbaCdp {
            assinante_id,
            perfil_id: perfil_id.to_owned(),
            aba_id: aba_id.to_owned(),
            receptor: rx,
        })
    }

    /// Atualiza visibilidade de um assinante (aba oculta pausa após 120 s desktop / 30 s mobile).
    pub async fn atualizar_visibilidade_assinante(
        &self,
        perfil_id: &str,
        aba_id: &str,
        assinante_id: u64,
        visivel: bool,
    ) -> Result<DecisaoCadencia, ErroC7> {
        let agora = self.relogio.agora_ms();
        let (decisao, parar_cdp) = {
            let mut guard = self.estado.lock().await;
            let Some(perfil) = guard.perfis.get_mut(perfil_id) else {
                return Err(erro_perfil_ausente(perfil_id));
            };
            let Some(aba) = perfil.abas.get_mut(aba_id) else {
                return Err(erro_aba_ausente(aba_id));
            };
            if let Some(sub) = aba.assinantes.get_mut(&assinante_id) {
                sub.aba_visivel = visivel;
                sub.ocultada_em_ms = if visivel { None } else { Some(agora) };
            }
            let dec = calcular_cadencia_da_aba(aba, agora);
            aba.fps_atual = dec.fps;
            let parar = if !dec.screencast_ativo && aba.screencast_ligado {
                aba.screencast_ligado = false;
                Some((Arc::clone(&perfil.conexao), aba.session_id.clone()))
            } else {
                None
            };
            (dec, parar)
        };

        if let Some((con, sid)) = parar_cdp {
            let _ = con
                .enviar_comando(
                    Some(&sid),
                    "Page.stopScreencast",
                    json!({}),
                    self.config.timeout_comando,
                )
                .await;
            self.estado
                .lock()
                .await
                .metricas
                .paradas_screencast_automaticas += 1;
        }

        Ok(decisao)
    }

    /// Reavalia a cadência atual da aba sob o relógio corrente e chama `Page.stopScreencast` se
    /// a decisão cair para `0 FPS` (`SemAssinante` ou `AbaOcultaExpirada`).
    pub async fn reavaliar_cadencia_aba(
        &self,
        perfil_id: &str,
        aba_id: &str,
    ) -> Result<DecisaoCadencia, ErroC7> {
        let agora = self.relogio.agora_ms();
        let (decisao, parar_cdp) = {
            let mut guard = self.estado.lock().await;
            let Some(perfil) = guard.perfis.get_mut(perfil_id) else {
                return Err(erro_perfil_ausente(perfil_id));
            };
            let Some(aba) = perfil.abas.get_mut(aba_id) else {
                return Err(erro_aba_ausente(aba_id));
            };
            // Poda assinantes cujos receptores já foram derrubados.
            aba.assinantes.retain(|_, sub| !sub.tx.is_closed());
            let dec = calcular_cadencia_da_aba(aba, agora);
            aba.fps_atual = dec.fps;
            let parar = if !dec.screencast_ativo && aba.screencast_ligado {
                aba.screencast_ligado = false;
                Some((Arc::clone(&perfil.conexao), aba.session_id.clone()))
            } else {
                None
            };
            (dec, parar)
        };

        if let Some((con, sid)) = parar_cdp {
            let _ = con
                .enviar_comando(
                    Some(&sid),
                    "Page.stopScreencast",
                    json!({}),
                    self.config.timeout_comando,
                )
                .await;
            self.estado
                .lock()
                .await
                .metricas
                .paradas_screencast_automaticas += 1;
        }

        Ok(decisao)
    }

    /// Remove um assinante (ou todos, se `assinante_id == None`). Ao cair o último assinante,
    /// envia `Page.stopScreencast` imediatamente (`PS-N5`, `PS-G8`).
    pub async fn parar_screencast(
        &self,
        perfil_id: &str,
        aba_id: &str,
        assinante_id: Option<u64>,
    ) -> Result<bool, ErroC7> {
        let parar_cdp = {
            let mut guard = self.estado.lock().await;
            let Some(perfil) = guard.perfis.get_mut(perfil_id) else {
                return Err(erro_perfil_ausente(perfil_id));
            };
            let Some(aba) = perfil.abas.get_mut(aba_id) else {
                return Err(erro_aba_ausente(aba_id));
            };
            match assinante_id {
                Some(id) => {
                    aba.assinantes.remove(&id);
                }
                None => {
                    aba.assinantes.clear();
                }
            }
            aba.assinantes.retain(|_, sub| !sub.tx.is_closed());
            if aba.assinantes.is_empty() && aba.screencast_ligado {
                aba.screencast_ligado = false;
                aba.fps_atual = 0;
                Some((Arc::clone(&perfil.conexao), aba.session_id.clone()))
            } else {
                None
            }
        };

        if let Some((conexao, session_id)) = parar_cdp {
            let _ = conexao
                .enviar_comando(
                    Some(&session_id),
                    "Page.stopScreencast",
                    json!({}),
                    self.config.timeout_comando,
                )
                .await?;
            self.estado
                .lock()
                .await
                .metricas
                .paradas_screencast_automaticas += 1;
            return Ok(true);
        }

        Ok(false)
    }

    /// Captura screenshot da aba (`Page.captureScreenshot`).
    pub async fn capturar(
        &self,
        perfil_id: &str,
        aba_id: &str,
        formato: &str,
        pagina_inteira: bool,
    ) -> Result<(String, String), ErroC7> {
        let fmt_norm = match formato.trim().to_ascii_lowercase().as_str() {
            "" | "png" => ("png", "image/png"),
            "jpeg" | "jpg" => ("jpeg", "image/jpeg"),
            outro => {
                return Err(ErroC7::entrada_invalida(
                    ERRO_SCREENCAST_INVALIDO,
                    format!("Formato de captura inválido: \"{outro}\". Use \"png\" ou \"jpeg\"."),
                )
                .com_regra("PS-N4"));
            }
        };

        let (conexao, session_id, _) = self.obter_sessao_aba(perfil_id, aba_id).await?;
        let resp = conexao
            .enviar_comando(
                Some(&session_id),
                "Page.captureScreenshot",
                json!({
                    "format": fmt_norm.0,
                    "fromSurface": true,
                    "captureBeyondViewport": pagina_inteira,
                }),
                self.config.timeout_comando,
            )
            .await?;

        let dados_b64 = resp
            .get("data")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ErroC7::nova(
                    502,
                    ERRO_CDP_PROTOCOLO,
                    "Page.captureScreenshot não retornou campo data.",
                    false,
                    Some("PS-N4"),
                )
            })?
            .to_owned();

        self.tocar_atividade(perfil_id).await;
        Ok((fmt_norm.1.to_owned(), dados_b64))
    }

    /// Copia a seleção atual **exclusivamente em mundo isolado** (`Page.createIsolatedWorld` +
    /// [`SCRIPT_COPIAR_SELECAO_FIXO`]), respeitando teto `<= 256 KiB` e nunca registrando o texto
    /// em log ou auditoria (`PS-N1`, `PS-N4`, `PS-G7`).
    pub async fn copiar_selecao(&self, perfil_id: &str, aba_id: &str) -> Result<String, ErroC7> {
        let (conexao, session_id, _) = self.obter_sessao_aba(perfil_id, aba_id).await?;

        let frame_tree = conexao
            .enviar_comando(
                Some(&session_id),
                "Page.getFrameTree",
                json!({}),
                self.config.timeout_comando,
            )
            .await?;

        let frame_id = frame_tree
            .pointer("/frameTree/frame/id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ErroC7::nova(
                    502,
                    ERRO_CDP_PROTOCOLO,
                    "Page.getFrameTree não devolveu frameId principal.",
                    false,
                    Some("PS-N1"),
                )
            })?
            .to_owned();

        // Cria mundo isolado dedicado para impedir que a página sobrescreva window.getSelection.
        let mundo = conexao
            .enviar_comando(
                Some(&session_id),
                "Page.createIsolatedWorld",
                json!({
                    "frameId": frame_id,
                    "worldName": NOME_MUNDO_ISOLADO_COPIAR,
                    "grantUniveralAccess": false,
                }),
                self.config.timeout_comando,
            )
            .await?;

        let context_id = mundo
            .get("executionContextId")
            .and_then(Value::as_i64)
            .ok_or_else(|| {
                ErroC7::nova(
                    502,
                    ERRO_CDP_PROTOCOLO,
                    "Page.createIsolatedWorld não devolveu executionContextId.",
                    false,
                    Some("PS-N1"),
                )
            })?;

        let eval = conexao
            .enviar_comando(
                Some(&session_id),
                "Runtime.evaluate",
                json!({
                    "expression": SCRIPT_COPIAR_SELECAO_FIXO,
                    "contextId": context_id,
                    "returnByValue": true,
                    "awaitPromise": false,
                }),
                self.config.timeout_comando,
            )
            .await?;

        let texto = eval
            .pointer("/result/value")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();

        validar_tamanho_copiar(texto.len())?;
        self.tocar_atividade(perfil_id).await;
        Ok(texto)
    }

    /// Lê a página da aba (`C7-08.4`): texto visível, links, campos e botões, com `ref` por item.
    /// Roda [`SCRIPT_LER_PAGINA_FIXO`] **só em mundo isolado**, com as opções como argumento de
    /// `Runtime.callFunctionOn`; o conteúdo lido nunca vai para log nem auditoria (`PS-N4`).
    pub async fn ler_pagina(
        &self,
        perfil_id: &str,
        aba_id: &str,
        opcoes: &OpcoesLerPagina,
    ) -> Result<Value, ErroC7> {
        let opcoes = opcoes.normalizar()?;
        let arg = serde_json::to_value(&opcoes).map_err(|e| {
            ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                format!("Opções de leitura inválidas: {e}"),
            )
        })?;
        let valor = self
            .chamar_funcao_fixa_isolada(perfil_id, aba_id, SCRIPT_LER_PAGINA_FIXO, arg)
            .await?;
        erro_do_script_de_pagina(&valor)?;
        let bytes = serde_json::to_vec(&valor)
            .map(|v| v.len())
            .unwrap_or(usize::MAX);
        validar_tamanho_leitura(bytes)?;
        self.tocar_atividade(perfil_id).await;
        Ok(valor)
    }

    /// Acha um elemento por `ref`, seletor CSS e/ou texto visível (`C7-08.4`), rola até ele e
    /// devolve o centro na janela (pixels CSS), a etiqueta e se outro elemento o cobre. O clique
    /// em si segue por [`Self::enviar_entrada`], como entrada real.
    pub async fn localizar_elemento(
        &self,
        perfil_id: &str,
        aba_id: &str,
        alvo: &AlvoElementoPagina,
    ) -> Result<Value, ErroC7> {
        let alvo = alvo.normalizar()?;
        let arg = serde_json::to_value(&alvo).map_err(|e| {
            ErroC7::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                format!("Alvo de elemento inválido: {e}"),
            )
        })?;
        let valor = self
            .chamar_funcao_fixa_isolada(perfil_id, aba_id, SCRIPT_LOCALIZAR_ELEMENTO_FIXO, arg)
            .await?;
        erro_do_script_de_pagina(&valor)?;
        let coord_ok = |campo: &str| {
            valor
                .get(campo)
                .and_then(Value::as_f64)
                .is_some_and(|v| v.is_finite() && v >= 0.0)
        };
        if !coord_ok("x") || !coord_ok("y") {
            return Err(ErroC7::nova(
                502,
                ERRO_CDP_PROTOCOLO,
                "localizar_elemento não devolveu coordenadas válidas.",
                false,
                Some("C7-08.4"),
            ));
        }
        self.tocar_atividade(perfil_id).await;
        Ok(valor)
    }

    /// Chama uma função **constante** no mundo isolado [`NOME_MUNDO_ISOLADO_LEITURA`] do frame
    /// principal, com um único argumento JSON (`returnByValue`). Nada do agente nem da página entra
    /// no texto da função (`PS-N1`).
    async fn chamar_funcao_fixa_isolada(
        &self,
        perfil_id: &str,
        aba_id: &str,
        funcao_fixa: &'static str,
        argumento: Value,
    ) -> Result<Value, ErroC7> {
        let (conexao, session_id, _) = self.obter_sessao_aba(perfil_id, aba_id).await?;

        let frame_tree = conexao
            .enviar_comando(
                Some(&session_id),
                "Page.getFrameTree",
                json!({}),
                self.config.timeout_comando,
            )
            .await?;
        let frame_id = frame_tree
            .pointer("/frameTree/frame/id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ErroC7::nova(
                    502,
                    ERRO_CDP_PROTOCOLO,
                    "Page.getFrameTree não devolveu frameId principal.",
                    false,
                    Some("C7-08.4"),
                )
            })?
            .to_owned();

        let mundo = conexao
            .enviar_comando(
                Some(&session_id),
                "Page.createIsolatedWorld",
                json!({
                    "frameId": frame_id,
                    "worldName": NOME_MUNDO_ISOLADO_LEITURA,
                    "grantUniveralAccess": false,
                }),
                self.config.timeout_comando,
            )
            .await?;
        let context_id = mundo
            .get("executionContextId")
            .and_then(Value::as_i64)
            .ok_or_else(|| {
                ErroC7::nova(
                    502,
                    ERRO_CDP_PROTOCOLO,
                    "Page.createIsolatedWorld não devolveu executionContextId.",
                    false,
                    Some("C7-08.4"),
                )
            })?;

        let resp = conexao
            .enviar_comando(
                Some(&session_id),
                "Runtime.callFunctionOn",
                json!({
                    "functionDeclaration": funcao_fixa,
                    "executionContextId": context_id,
                    "arguments": [{ "value": argumento }],
                    "returnByValue": true,
                    "awaitPromise": false,
                }),
                self.config.timeout_comando,
            )
            .await?;
        if resp.get("exceptionDetails").is_some() {
            return Err(ErroC7::nova(
                502,
                ERRO_CDP_PROTOCOLO,
                "O script fixo de leitura falhou na página (exceção no mundo isolado).",
                false,
                Some("C7-08.4"),
            ));
        }
        Ok(resp
            .pointer("/result/value")
            .cloned()
            .unwrap_or(Value::Null))
    }

    /// Fornece arquivos a um pedido interceptado por `Page.fileChooserOpened`, validando tamanho
    /// (`<= 50 MiB`) e confinamento na pasta de uploads permitida (`PS-N4`).
    pub async fn fornecer_upload(
        &self,
        perfil_id: &str,
        aba_id: &str,
        pedido_id: &str,
        caminhos: &[PathBuf],
    ) -> Result<usize, ErroC7> {
        if caminhos.is_empty() {
            return Err(ErroC7::entrada_invalida(
                ERRO_UPLOAD_INVALIDO,
                "Informe ao menos um arquivo para o upload.",
            )
            .com_regra("PS-N4"));
        }

        let (conexao, session_id, pedido) = {
            let mut guard = self.estado.lock().await;
            let Some(perfil) = guard.perfis.get_mut(perfil_id) else {
                return Err(erro_perfil_ausente(perfil_id));
            };
            let Some(aba) = perfil.abas.get_mut(aba_id) else {
                return Err(erro_aba_ausente(aba_id));
            };
            // Decidido: manter (#22). O pedido é de uso único também quando a
            // validação abaixo recusa (PS-N4, falha fechada); para tentar de
            // novo, clicar outra vez no campo abre outro seletor.
            let Some(ped) = aba.pedidos_upload.remove(pedido_id) else {
                return Err(ErroC7::entrada_invalida(
                    ERRO_UPLOAD_INVALIDO,
                    format!("Pedido de upload \"{pedido_id}\" não encontrado ou já atendido."),
                )
                .com_regra("PS-N4"));
            };
            (Arc::clone(&perfil.conexao), aba.session_id.clone(), ped)
        };

        if !pedido.multiplo && caminhos.len() > 1 {
            return Err(ErroC7::entrada_invalida(
                ERRO_UPLOAD_INVALIDO,
                "O campo de upload aceita apenas um arquivo.",
            )
            .com_regra("PS-N4"));
        }

        let raiz_uploads = self
            .config
            .pasta_uploads_permitida
            .as_ref()
            .ok_or_else(|| {
                ErroC7::proibido(
                    ERRO_UPLOAD_INVALIDO,
                    "Pasta controlada de uploads não configurada no daemon; caminho arbitrário da VPS é proibido.",
                )
                .com_regra("PS-N4")
            })?;
        let raiz_canon = std::fs::canonicalize(raiz_uploads).map_err(|_| {
            ErroC7::proibido(
                ERRO_UPLOAD_INVALIDO,
                "Pasta controlada de uploads inacessível.",
            )
            .com_regra("PS-N4")
        })?;

        let mut arquivos_validos = Vec::with_capacity(caminhos.len());
        let mut soma_bytes: usize = 0;

        for caminho in caminhos {
            let meta_link = std::fs::symlink_metadata(caminho).map_err(|_| {
                ErroC7::proibido(ERRO_UPLOAD_INVALIDO, "Arquivo de upload inacessível.")
                    .com_regra("PS-N4")
            })?;
            if meta_link.file_type().is_symlink() || !meta_link.file_type().is_file() {
                return Err(ErroC7::proibido(
                    ERRO_UPLOAD_INVALIDO,
                    "Apenas arquivos regulares (sem symlink) são aceitos no upload.",
                )
                .com_regra("PS-N4"));
            }
            let canon = std::fs::canonicalize(caminho).map_err(|_| {
                ErroC7::proibido(ERRO_UPLOAD_INVALIDO, "Falha ao resolver arquivo de upload.")
                    .com_regra("PS-N4")
            })?;
            if !canon.starts_with(&raiz_canon) {
                return Err(ErroC7::proibido(
                    ERRO_UPLOAD_INVALIDO,
                    "Arquivo fora da pasta controlada de uploads da sessão.",
                )
                .com_regra("PS-N4"));
            }
            let tam = usize::try_from(meta_link.len()).unwrap_or(usize::MAX);
            validar_tamanho_upload(tam)?;
            soma_bytes = soma_bytes.saturating_add(tam);
            validar_tamanho_upload(soma_bytes)?;

            let s = canon.to_str().ok_or_else(|| {
                ErroC7::entrada_invalida(
                    ERRO_UPLOAD_INVALIDO,
                    "Caminho de upload não é UTF-8 válido.",
                )
                .com_regra("PS-N4")
            })?;
            arquivos_validos.push(s.to_owned());
        }

        let mut params = json!({ "files": arquivos_validos });
        if let Some(node_id) = pedido.backend_node_id
            && let Some(obj) = params.as_object_mut()
        {
            obj.insert("backendNodeId".to_owned(), json!(node_id));
        }

        let _ = conexao
            .enviar_comando(
                Some(&session_id),
                "DOM.setFileInputFiles",
                params,
                self.config.timeout_comando,
            )
            .await?;

        self.tocar_atividade(perfil_id).await;
        Ok(caminhos.len())
    }

    /// Aplica cookies sanitizados exclusivamente via operação interna do daemon (nunca expõe
    /// leitura de cookies nem `Network.*` no UDS) e recusa perfil `efemero` (`PS-N4`).
    pub async fn aplicar_cookies_interno(
        &self,
        perfil_id: &str,
        cookies: &[CookieSanitizado],
    ) -> Result<usize, ErroC7> {
        let (conexao, session_id_opt, browser_context_id, tipo_perfil) = {
            let guard = self.estado.lock().await;
            let Some(perfil) = guard.perfis.get(perfil_id) else {
                return Err(erro_perfil_ausente(perfil_id));
            };
            let sid = perfil
                .aba_ativa_id
                .as_ref()
                .and_then(|id| perfil.abas.get(id))
                .or_else(|| perfil.abas.values().next())
                .map(|a| a.session_id.clone());
            (
                Arc::clone(&perfil.conexao),
                sid,
                perfil.browser_context_id.clone(),
                perfil.politica.tipo,
            )
        };

        validar_importacao_cookies_perfil(tipo_perfil)?;

        let mut lista_cdp = Vec::with_capacity(cookies.len());
        for c in cookies {
            let mut obj = json!({
                "name": c.name,
                "value": c.value,
                "domain": c.domain,
                "path": c.path,
                "secure": c.secure,
                "httpOnly": c.http_only,
            });
            if let Some(ref ss) = c.same_site
                && let Some(m) = obj.as_object_mut()
            {
                m.insert("sameSite".to_owned(), Value::String(ss.clone()));
            }
            if let Some(exp) = c.expires
                && !c.session
                && let Some(m) = obj.as_object_mut()
            {
                m.insert("expires".to_owned(), json!(exp));
            }
            lista_cdp.push(obj);
        }

        let mut params = json!({ "cookies": lista_cdp });
        if let Some(ref ctx) = browser_context_id
            && let Some(m) = params.as_object_mut()
        {
            m.insert("browserContextId".to_owned(), Value::String(ctx.clone()));
        }

        let _ = conexao
            .enviar_comando(
                session_id_opt.as_deref(),
                "Network.setCookies",
                params,
                self.config.timeout_comando,
            )
            .await?;

        let mut guard = self.estado.lock().await;
        if let Some(perfil) = guard.perfis.get_mut(perfil_id) {
            perfil.ultima_atividade_ms = self.relogio.agora_ms();
        }
        guard.registrar_auditoria(perfil_id, "aplicar_cookies_interno", None, false);
        Ok(cookies.len())
    }

    /// Varre perfis sem assinantes ativos e ociosos há `>= ocioso_min` minutos (padrão `15 min`
    /// persistente / `10 min` efêmero), encerrando-os de forma limpa (`PS-N5`).
    pub async fn varrer_perfis_ociosos(&self) -> Vec<String> {
        let agora = self.relogio.agora_ms();
        let mut encerrar_lista: Vec<PerfilAtivo> = Vec::new();
        let mut encerrados_ids: Vec<String> = Vec::new();

        {
            let mut guard = self.estado.lock().await;
            let candidatos: Vec<String> = guard
                .perfis
                .iter_mut()
                .filter_map(|(id, perfil)| {
                    for aba in perfil.abas.values_mut() {
                        aba.assinantes.retain(|_, sub| !sub.tx.is_closed());
                    }
                    let tem_assinante = perfil.abas.values().any(|a| !a.assinantes.is_empty());
                    if tem_assinante {
                        return None;
                    }
                    let limite_ms = u64::from(perfil.politica.ocioso_min) * 60_000;
                    if agora.saturating_sub(perfil.ultima_atividade_ms) >= limite_ms {
                        Some(id.clone())
                    } else {
                        None
                    }
                })
                .collect();

            for id in candidatos {
                if let Some(p) = guard.perfis.remove(&id) {
                    guard.metricas.perfis_encerrados_por_ociosidade += 1;
                    guard.registrar_auditoria(&id, "encerrar_perfil_ocioso", None, false);
                    encerrados_ids.push(id);
                    encerrar_lista.push(p);
                }
            }
        }

        for perfil in encerrar_lista {
            executar_teardown_perfil(perfil, self.config.timeout_comando).await;
        }

        encerrados_ids
    }

    /// Encerra todos os perfis ligados (usado no desligamento gracioso do daemon).
    pub async fn encerrar_todos(&self) {
        let perfis: Vec<PerfilAtivo> = {
            let mut guard = self.estado.lock().await;
            guard.perfis.drain().map(|(_, p)| p).collect()
        };
        for p in perfis {
            executar_teardown_perfil(p, self.config.timeout_comando).await;
        }
    }

    async fn obter_sessao_aba(
        &self,
        perfil_id: &str,
        aba_id: &str,
    ) -> Result<(Arc<ConexaoCdpPipe>, String, TipoPerfil), ErroC7> {
        let guard = self.estado.lock().await;
        let Some(perfil) = guard.perfis.get(perfil_id) else {
            return Err(erro_perfil_ausente(perfil_id));
        };
        let Some(aba) = perfil.abas.get(aba_id) else {
            return Err(erro_aba_ausente(aba_id));
        };
        Ok((
            Arc::clone(&perfil.conexao),
            aba.session_id.clone(),
            perfil.politica.tipo,
        ))
    }

    async fn tocar_atividade(&self, perfil_id: &str) {
        let mut guard = self.estado.lock().await;
        if let Some(perfil) = guard.perfis.get_mut(perfil_id) {
            perfil.ultima_atividade_ms = self.relogio.agora_ms();
        }
    }

    async fn decrementar_abertura_em_curso(&self, perfil_id: &str) {
        let mut guard = self.estado.lock().await;
        if let Some(perfil) = guard.perfis.get_mut(perfil_id) {
            perfil.aberturas_em_curso = perfil.aberturas_em_curso.saturating_sub(1);
        }
    }
}

// ============================================================================================
// Loop de eventos CDP por perfil (Screencast, Fetch R12, FileChooser, Popups window.open)
// ============================================================================================

async fn loop_eventos_perfil(
    gerenciador: Arc<GerenciadorCdpPipe>,
    perfil_id: String,
    mut rx: mpsc::Receiver<EventoCdpBruto>,
) {
    while let Some(ev) = rx.recv().await {
        match ev.method.as_str() {
            "Page.screencastFrame" => {
                tratar_evento_screencast(
                    &gerenciador,
                    &perfil_id,
                    ev.session_id.as_deref(),
                    &ev.params,
                )
                .await;
            }
            "Fetch.requestPaused" => {
                tratar_evento_fetch_paused(
                    &gerenciador,
                    &perfil_id,
                    ev.session_id.as_deref(),
                    &ev.params,
                )
                .await;
            }
            "Page.fileChooserOpened" => {
                tratar_evento_file_chooser(
                    &gerenciador,
                    &perfil_id,
                    ev.session_id.as_deref(),
                    &ev.params,
                )
                .await;
            }
            "Target.targetCreated" => {
                tratar_evento_target_criado(&gerenciador, &perfil_id, &ev.params).await;
            }
            "Page.frameNavigated" => {
                tratar_evento_frame_navigated(
                    &gerenciador,
                    &perfil_id,
                    ev.session_id.as_deref(),
                    &ev.params,
                )
                .await;
            }
            "Page.loadEventFired" => {
                tratar_evento_load_fired(&gerenciador, &perfil_id, ev.session_id.as_deref()).await;
            }
            "Browser.downloadWillBegin" => {
                let mut guard = gerenciador.estado.lock().await;
                guard.metricas.downloads_negados += 1;
                guard.registrar_auditoria(&perfil_id, "download_negado", None, true);
            }
            _ => {}
        }
    }
}

async fn tratar_evento_screencast(
    gerenciador: &GerenciadorCdpPipe,
    perfil_id: &str,
    session_id_opt: Option<&str>,
    params: &Value,
) {
    let Some(session_id) = session_id_opt else {
        return;
    };
    let data_b64 = params.get("data").and_then(Value::as_str).unwrap_or("");
    let frame_ack_id = params.get("sessionId").and_then(Value::as_i64);
    let largura = params
        .pointer("/metadata/deviceWidth")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let altura = params
        .pointer("/metadata/deviceHeight")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);

    // 1. Confirma ACK ao Chrome imediatamente para não travar o pipeline CDP.
    let conexao_opt = {
        let guard = gerenciador.estado.lock().await;
        guard.perfis.get(perfil_id).map(|p| Arc::clone(&p.conexao))
    };
    let Some(conexao) = conexao_opt else {
        return;
    };
    if let Some(ack_id) = frame_ack_id {
        let _ = conexao
            .enviar_comando(
                Some(session_id),
                "Page.screencastFrameAck",
                json!({ "sessionId": ack_id }),
                gerenciador.config.timeout_comando,
            )
            .await;
    }

    // 2. Valida teto estrito de <= 512 KiB (PS-N5 / PS-G8).
    let tamanho_bytes = calcular_tamanho_b64_ou_decodificar(data_b64);
    if validar_tamanho_quadro(tamanho_bytes).is_err() {
        gerenciador
            .estado
            .lock()
            .await
            .metricas
            .quadros_descartados_tamanho += 1;
        return;
    }

    // 3. Aplica cadência adaptativa (12 → 2 → 0 FPS) e limite de 1 quadro em voo por assinante.
    let agora = gerenciador.relogio.agora_ms();
    let parar_cdp = {
        let mut guard = gerenciador.estado.lock().await;
        let Some(perfil) = guard.perfis.get_mut(perfil_id) else {
            return;
        };
        let Some(aba) = perfil
            .abas
            .values_mut()
            .find(|a| a.session_id == session_id)
        else {
            return;
        };

        aba.assinantes.retain(|_, sub| !sub.tx.is_closed());
        let decisao = calcular_cadencia_da_aba(aba, agora);
        aba.fps_atual = decisao.fps;

        if !decisao.screencast_ativo {
            let devia_parar = aba.screencast_ligado;
            aba.screencast_ligado = false;
            devia_parar
        } else {
            let intervalo_min_ms = if decisao.fps > 0 {
                1_000 / u64::from(decisao.fps)
            } else {
                u64::MAX
            };
            let dentro_intervalo = aba
                .ultimo_quadro_enviado_ms
                .is_some_and(|ult| agora.saturating_sub(ult) < intervalo_min_ms);
            if dentro_intervalo {
                guard.metricas.quadros_descartados_cadencia += 1;
                return;
            }

            aba.ultimo_quadro_enviado_ms = Some(agora);
            aba.seq_quadro = aba.seq_quadro.saturating_add(1);
            let quadro = QuadroScreencastCdp {
                seq: aba.seq_quadro,
                aba_id: aba.aba_id.clone(),
                formato: aba.parametros_screencast.format,
                largura: if largura > 0 {
                    largura
                } else {
                    aba.parametros_screencast.max_width
                },
                altura: if altura > 0 {
                    altura
                } else {
                    aba.parametros_screencast.max_height
                },
                dados_b64: data_b64.to_owned(),
                tamanho_bytes,
                fps_efetivo: decisao.fps,
                ts_ms: agora,
            };

            let mut entregues_neste = 0u64;
            let mut descartados_em_voo = 0u64;
            for sub in aba.assinantes.values() {
                match sub.tx.try_send(EventoAbaCdp::Quadro(quadro.clone())) {
                    Ok(()) => entregues_neste += 1,
                    Err(mpsc::error::TrySendError::Full(_)) => descartados_em_voo += 1,
                    Err(mpsc::error::TrySendError::Closed(_)) => {}
                }
            }
            aba.assinantes.retain(|_, sub| !sub.tx.is_closed());
            let deve_parar = if aba.assinantes.is_empty() && aba.screencast_ligado {
                aba.screencast_ligado = false;
                aba.fps_atual = 0;
                true
            } else {
                false
            };
            guard.metricas.quadros_entregues += entregues_neste;
            guard.metricas.quadros_descartados_em_voo += descartados_em_voo;
            deve_parar
        }
    };

    if parar_cdp {
        let _ = conexao
            .enviar_comando(
                Some(session_id),
                "Page.stopScreencast",
                json!({}),
                gerenciador.config.timeout_comando,
            )
            .await;
        gerenciador
            .estado
            .lock()
            .await
            .metricas
            .paradas_screencast_automaticas += 1;
    }
}

async fn tratar_evento_fetch_paused(
    gerenciador: &GerenciadorCdpPipe,
    perfil_id: &str,
    session_id_opt: Option<&str>,
    params: &Value,
) {
    let Some(session_id) = session_id_opt else {
        return;
    };
    let Some(request_id) = params.get("requestId").and_then(Value::as_str) else {
        return;
    };
    let req_url = params
        .pointer("/request/url")
        .and_then(Value::as_str)
        .unwrap_or("");
    let resource_type = params
        .get("resourceType")
        .and_then(Value::as_str)
        .unwrap_or("Document");
    let response_status = params.get("responseStatusCode").and_then(Value::as_u64);
    let response_error = params.get("responseErrorReason").and_then(Value::as_str);

    let (conexao, tipo_perfil) = {
        let guard = gerenciador.estado.lock().await;
        let Some(perfil) = guard.perfis.get(perfil_id) else {
            return;
        };
        (Arc::clone(&perfil.conexao), perfil.politica.tipo)
    };

    let politica_r12 = gerenciador.politica_ssrf_fase2();
    let eh_documento = resource_type.eq_ignore_ascii_case("document");
    let esquema_subrecurso_local_seguro =
        !eh_documento && (req_url.starts_with("data:") || req_url.starts_with("blob:"));

    let mut bloqueado = false;
    if !esquema_subrecurso_local_seguro
        && validar_url_navegador_r12(
            req_url,
            ContextoValidacaoR12 {
                tipo_perfil,
                permitir_about_blank: eh_documento,
            },
            &politica_r12,
        )
        .is_err()
    {
        bloqueado = true;
    }

    // Se estiver no estágio de resposta 3xx, valida o destino do cabeçalho `Location` contra R12!
    if !bloqueado
        && matches!(response_status, Some(301 | 302 | 303 | 307 | 308))
        && let Some(headers) = params.get("responseHeaders").and_then(Value::as_array)
    {
        for h in headers {
            let nome = h.get("name").and_then(Value::as_str).unwrap_or("");
            if nome.eq_ignore_ascii_case("location") {
                let loc = h.get("value").and_then(Value::as_str).unwrap_or("");
                let alvo_redirect = Url::parse(req_url)
                    .ok()
                    .and_then(|base| base.join(loc.trim()).ok())
                    .map(|u| u.to_string())
                    .unwrap_or_else(|| loc.trim().to_owned());
                if validar_url_navegador_r12(
                    &alvo_redirect,
                    ContextoValidacaoR12 {
                        tipo_perfil,
                        permitir_about_blank: false,
                    },
                    &politica_r12,
                )
                .is_err()
                {
                    bloqueado = true;
                    break;
                }
            }
        }
    }

    if bloqueado {
        {
            let mut guard = gerenciador.estado.lock().await;
            guard.metricas.bloqueios_fetch_r12 += 1;
            guard.registrar_auditoria(perfil_id, "fetch_bloqueado_r12", None, true);
        }
        let _ = conexao
            .enviar_comando(
                Some(session_id),
                "Fetch.failRequest",
                json!({
                    "requestId": request_id,
                    "errorReason": "BlockedByClient",
                }),
                gerenciador.config.timeout_comando,
            )
            .await;
    } else if let Some(err_reason) = response_error {
        let _ = conexao
            .enviar_comando(
                Some(session_id),
                "Fetch.failRequest",
                json!({
                    "requestId": request_id,
                    "errorReason": err_reason,
                }),
                gerenciador.config.timeout_comando,
            )
            .await;
    } else if response_status.is_some() {
        let _ = conexao
            .enviar_comando(
                Some(session_id),
                "Fetch.continueResponse",
                json!({ "requestId": request_id }),
                gerenciador.config.timeout_comando,
            )
            .await;
    } else {
        let _ = conexao
            .enviar_comando(
                Some(session_id),
                "Fetch.continueRequest",
                json!({ "requestId": request_id }),
                gerenciador.config.timeout_comando,
            )
            .await;
    }
}

async fn tratar_evento_file_chooser(
    gerenciador: &GerenciadorCdpPipe,
    perfil_id: &str,
    session_id_opt: Option<&str>,
    params: &Value,
) {
    let Some(session_id) = session_id_opt else {
        return;
    };
    let multiplo = params
        .get("mode")
        .and_then(Value::as_str)
        .is_some_and(|m| m == "selectMultiple");
    let backend_node_id = params.get("backendNodeId").and_then(Value::as_i64);

    let (pedido, assinantes_tx): (PedidoUploadCdp, Vec<mpsc::Sender<EventoAbaCdp>>) = {
        let mut guard = gerenciador.estado.lock().await;
        let seq = guard.prox_upload_seq;
        guard.prox_upload_seq = guard.prox_upload_seq.saturating_add(1);

        let Some(perfil) = guard.perfis.get_mut(perfil_id) else {
            return;
        };
        let Some(aba) = perfil
            .abas
            .values_mut()
            .find(|a| a.session_id == session_id)
        else {
            return;
        };

        let pedido = PedidoUploadCdp {
            pedido_id: format!("up-{seq}"),
            perfil_id: perfil_id.to_owned(),
            aba_id: aba.aba_id.clone(),
            multiplo,
            backend_node_id,
        };
        aba.pedidos_upload
            .insert(pedido.pedido_id.clone(), pedido.clone());
        let txs = aba.assinantes.values().map(|s| s.tx.clone()).collect();
        (pedido, txs)
    };

    for tx in assinantes_tx {
        let _ = tokio::time::timeout(
            Duration::from_millis(250),
            tx.send(EventoAbaCdp::UploadPedido(pedido.clone())),
        )
        .await;
    }
}

async fn tratar_evento_target_criado(
    gerenciador: &GerenciadorCdpPipe,
    perfil_id: &str,
    params: &Value,
) {
    let Some(info) = params.get("targetInfo") else {
        return;
    };
    if info.get("type").and_then(Value::as_str) != Some("page") {
        return;
    }
    let Some(target_id) = info.get("targetId").and_then(Value::as_str) else {
        return;
    };
    let url_popup = info
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or("about:blank");
    let tem_opener = info.get("openerId").and_then(Value::as_str).is_some()
        || info.get("openerFrameId").and_then(Value::as_str).is_some();

    let (conexao, ignorar_evento, dentro_limite, tipo_perfil) = {
        let guard = gerenciador.estado.lock().await;
        let Some(perfil) = guard.perfis.get(perfil_id) else {
            return;
        };
        let existe = perfil.abas.values().any(|a| a.target_id == target_id);
        let eh_abertura_interna =
            !tem_opener && url_popup == "about:blank" && perfil.aberturas_em_curso > 0;
        let teto = perfil
            .politica
            .max_abas
            .min(gerenciador.config.max_abas_por_perfil);
        (
            Arc::clone(&perfil.conexao),
            existe || eh_abertura_interna,
            verificar_abertura_aba(perfil.abas.len(), teto).is_ok(),
            perfil.politica.tipo,
        )
    };

    if ignorar_evento {
        return;
    }

    let politica_r12 = gerenciador.politica_ssrf_fase2();
    let url_valida = validar_url_navegador_r12(
        url_popup,
        ContextoValidacaoR12 {
            tipo_perfil,
            permitir_about_blank: true,
        },
        &politica_r12,
    );

    if url_valida.is_err() || !dentro_limite {
        {
            let mut guard = gerenciador.estado.lock().await;
            if url_valida.is_err() {
                guard.metricas.bloqueios_popup_r12 += 1;
                guard.registrar_auditoria(perfil_id, "popup_bloqueado_r12", None, true);
            } else {
                guard.metricas.bloqueios_popup_limite += 1;
                guard.registrar_auditoria(perfil_id, "popup_bloqueado_limite", None, true);
            }
        }
        let _ = conexao
            .enviar_comando(
                None,
                "Target.closeTarget",
                json!({ "targetId": target_id }),
                gerenciador.config.timeout_comando,
            )
            .await;
        return;
    }

    let Ok((session_id, w, h, d)) = anexar_e_proteger_aba(
        &conexao,
        target_id,
        1_280,
        800,
        1.0,
        gerenciador.config.timeout_comando,
    )
    .await
    else {
        let _ = conexao
            .enviar_comando(
                None,
                "Target.closeTarget",
                json!({ "targetId": target_id }),
                gerenciador.config.timeout_comando,
            )
            .await;
        return;
    };

    let agora = gerenciador.relogio.agora_ms();
    let mut guard = gerenciador.estado.lock().await;
    let seq = guard.prox_aba_seq;
    guard.prox_aba_seq = guard.prox_aba_seq.saturating_add(1);
    let Some(perfil) = guard.perfis.get_mut(perfil_id) else {
        return;
    };
    let teto = perfil
        .politica
        .max_abas
        .min(gerenciador.config.max_abas_por_perfil);
    if verificar_abertura_aba(perfil.abas.len(), teto).is_err() {
        drop(guard);
        let _ = conexao
            .enviar_comando(
                None,
                "Target.closeTarget",
                json!({ "targetId": target_id }),
                gerenciador.config.timeout_comando,
            )
            .await;
        return;
    }
    let aba_id = format!("aba-{seq}");
    perfil.abas.insert(
        aba_id.clone(),
        AbaAtiva {
            aba_id,
            target_id: target_id.to_owned(),
            session_id,
            titulo: info
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            url: url_popup.to_owned(),
            ativa: false,
            carregando: false,
            pode_voltar: false,
            pode_avancar: false,
            largura: w,
            altura: h,
            dpr: d,
            modo_controle: ModoControle::Assumido,
            parametros_screencast: ParametrosScreencast::default(),
            screencast_ligado: false,
            ultima_entrada_ms: agora,
            ultimo_quadro_enviado_ms: None,
            seq_quadro: 0,
            fps_atual: 0,
            assinantes: HashMap::new(),
            pedidos_upload: HashMap::new(),
        },
    );
}

async fn tratar_evento_frame_navigated(
    gerenciador: &GerenciadorCdpPipe,
    perfil_id: &str,
    session_id_opt: Option<&str>,
    params: &Value,
) {
    let Some(session_id) = session_id_opt else {
        return;
    };
    if params.pointer("/frame/parentId").is_some() {
        return;
    }
    let Some(url) = params.pointer("/frame/url").and_then(Value::as_str) else {
        return;
    };

    let mut guard = gerenciador.estado.lock().await;
    let Some(perfil) = guard.perfis.get_mut(perfil_id) else {
        return;
    };
    if let Some(aba) = perfil
        .abas
        .values_mut()
        .find(|a| a.session_id == session_id)
    {
        aba.url = url.to_owned();
        let ev = EventoAbaCdp::Estado {
            aba_id: aba.aba_id.clone(),
            url: aba.url.clone(),
            titulo: aba.titulo.clone(),
            carregando: aba.carregando,
            fps_atual: aba.fps_atual,
        };
        for sub in aba.assinantes.values() {
            let _ = sub.tx.try_send(ev.clone());
        }
    }
    guard.registrar_auditoria(
        perfil_id,
        "frame_navigated",
        if url == "about:blank" {
            None
        } else {
            Some(url)
        },
        false,
    );
}

// ============================================================================================
// Auxiliares internos (proteções CDP, cadência, despacho de entrada, diretórios 0700)
// ============================================================================================

async fn aplicar_protecoes_browser(
    conexao: &ConexaoCdpPipe,
    browser_context_id: Option<&str>,
    timeout: Duration,
) -> Result<(), ErroC7> {
    let mut dl_params = json!({
        "behavior": "deny",
        "eventsEnabled": true,
    });
    if let Some(ctx) = browser_context_id
        && let Some(m) = dl_params.as_object_mut()
    {
        m.insert("browserContextId".to_owned(), Value::String(ctx.to_owned()));
    }
    let _ = conexao
        .enviar_comando(None, "Browser.setDownloadBehavior", dl_params, timeout)
        .await?;

    let mut reset_params = json!({});
    if let Some(ctx) = browser_context_id
        && let Some(m) = reset_params.as_object_mut()
    {
        m.insert("browserContextId".to_owned(), Value::String(ctx.to_owned()));
    }
    let _ = conexao
        .enviar_comando(None, "Browser.resetPermissions", reset_params, timeout)
        .await;

    for &permissao in PERMISSOES_WEB_NEGADAS {
        let mut perm_params = json!({
            "permission": { "name": permissao },
            "setting": "denied",
        });
        if let Some(ctx) = browser_context_id
            && let Some(m) = perm_params.as_object_mut()
        {
            m.insert("browserContextId".to_owned(), Value::String(ctx.to_owned()));
        }
        let res = conexao
            .enviar_comando(None, "Browser.setPermission", perm_params, timeout)
            .await;
        // Permissões críticas exigem sucesso; aliases de hardware opcionais podem variar por build do Chrome.
        let eh_critica = matches!(
            permissao,
            "camera" | "microphone" | "geolocation" | "notifications"
        );
        if eh_critica {
            res?;
        }
    }

    let _ = conexao
        .enviar_comando(
            None,
            "Target.setDiscoverTargets",
            json!({ "discover": true }),
            timeout,
        )
        .await?;

    Ok(())
}

async fn anexar_e_proteger_aba(
    conexao: &ConexaoCdpPipe,
    target_id: &str,
    largura: u32,
    altura: u32,
    dpr: f64,
    timeout: Duration,
) -> Result<(String, u32, u32, f64), ErroC7> {
    let attach = conexao
        .enviar_comando(
            None,
            "Target.attachToTarget",
            json!({
                "targetId": target_id,
                "flatten": true,
            }),
            timeout,
        )
        .await?;

    let session_id = attach
        .get("sessionId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ErroC7::nova(
                502,
                ERRO_CDP_PROTOCOLO,
                "Target.attachToTarget não devolveu sessionId.",
                false,
                Some("PS-N1"),
            )
        })?
        .to_owned();

    let _ = conexao
        .enviar_comando(Some(&session_id), "Page.enable", json!({}), timeout)
        .await?;

    let _ = conexao
        .enviar_comando(
            Some(&session_id),
            "Page.setInterceptFileChooserDialog",
            json!({ "enabled": true }),
            timeout,
        )
        .await?;

    let _ = conexao
        .enviar_comando(
            Some(&session_id),
            "Fetch.enable",
            json!({
                "patterns": [
                    { "urlPattern": "*", "requestStage": "Request" },
                    { "urlPattern": "*", "requestStage": "Response" }
                ]
            }),
            timeout,
        )
        .await?;

    let w = largura.clamp(VIEWPORT_LARGURA_MIN, VIEWPORT_LARGURA_MAX);
    let h = altura.clamp(VIEWPORT_ALTURA_MIN, VIEWPORT_ALTURA_MAX);
    let d = if dpr.is_finite() {
        dpr.clamp(DPR_MIN, DPR_MAX)
    } else {
        1.0
    };

    let _ = conexao
        .enviar_comando(
            Some(&session_id),
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width": w,
                "height": h,
                "deviceScaleFactor": d,
                "mobile": false,
            }),
            timeout,
        )
        .await?;

    Ok((session_id, w, h, d))
}

async fn executar_teardown_perfil(perfil: PerfilAtivo, timeout_cmd: Duration) {
    perfil.tarefa_eventos.abort();

    for aba in perfil.abas.values() {
        for sub in aba.assinantes.values() {
            let _ = sub.tx.try_send(EventoAbaCdp::Encerrado {
                aba_id: aba.aba_id.clone(),
                motivo: "perfil_encerrado".to_owned(),
            });
        }
        if aba.screencast_ligado {
            let _ = perfil
                .conexao
                .enviar_comando(
                    Some(&aba.session_id),
                    "Page.stopScreencast",
                    json!({}),
                    timeout_cmd,
                )
                .await;
        }
    }

    if let Some(ref ctx_id) = perfil.browser_context_id {
        let _ = perfil
            .conexao
            .enviar_comando(
                None,
                "Target.disposeBrowserContext",
                json!({ "browserContextId": ctx_id }),
                Duration::from_secs(TIMEOUT_BROWSER_CLOSE_S),
            )
            .await;
    }

    let _ = perfil
        .conexao
        .enviar_comando(
            None,
            "Browser.close",
            json!({}),
            Duration::from_secs(TIMEOUT_BROWSER_CLOSE_S),
        )
        .await;

    perfil.conexao.encerrar().await;
    let _ = perfil.controle.encerrar().await;
    if let Some(ref pasta_ef) = perfil.pasta_efemera_limpar {
        let _ = std::fs::remove_dir_all(pasta_ef);
    }
}

async fn despachar_evento_entrada_cdp(
    conexao: &ConexaoCdpPipe,
    session_id: &str,
    ev: &EventoEntradaCdp,
    timeout: Duration,
) -> Result<(), ErroC7> {
    match ev {
        EventoEntradaCdp::Mouse {
            tipo,
            x,
            y,
            botao,
            cliques,
            modificadores,
        } => {
            let tipo_cdp = match tipo {
                TipoEventoMouse::Move => "mouseMoved",
                TipoEventoMouse::Down => "mousePressed",
                TipoEventoMouse::Up => "mouseReleased",
            };
            let _ = conexao
                .enviar_comando(
                    Some(session_id),
                    "Input.dispatchMouseEvent",
                    json!({
                        "type": tipo_cdp,
                        "x": x,
                        "y": y,
                        "button": botao.as_deref().unwrap_or("left"),
                        "clickCount": cliques.unwrap_or(1),
                        "modifiers": modificadores,
                    }),
                    timeout,
                )
                .await?;
        }
        EventoEntradaCdp::Roda {
            x,
            y,
            dx,
            dy,
            modificadores,
        } => {
            let _ = conexao
                .enviar_comando(
                    Some(session_id),
                    "Input.dispatchMouseEvent",
                    json!({
                        "type": "mouseWheel",
                        "x": x,
                        "y": y,
                        "deltaX": dx,
                        "deltaY": dy,
                        "modifiers": modificadores,
                    }),
                    timeout,
                )
                .await?;
        }
        EventoEntradaCdp::Tecla {
            tipo,
            key,
            code,
            text,
            modificadores,
        } => {
            // `keyDown` sem texto (Backspace, setas, Ctrl+A) vai como `rawKeyDown`, como o
            // Puppeteer e o Playwright: só o `keyDown` com texto gera o `char`.
            let tipo_cdp = match tipo {
                TipoEventoTecla::Down if text.as_deref().is_some_and(|t| !t.is_empty()) => {
                    "keyDown"
                }
                TipoEventoTecla::Down => "rawKeyDown",
                TipoEventoTecla::Up => "keyUp",
                TipoEventoTecla::Char => "char",
            };
            let mut params = json!({
                "type": tipo_cdp,
                "key": key,
                "modifiers": modificadores,
            });
            if let Some(c) = code
                && let Some(m) = params.as_object_mut()
            {
                m.insert("code".to_owned(), Value::String(c.clone()));
            }
            // Sem o código virtual o Chrome dispara o evento DOM, mas não a ação padrão
            // (apagar, enviar formulário, mover foco). `char` não leva código.
            if *tipo != TipoEventoTecla::Char
                && let Some(vk) = codigo_virtual_tecla(key)
                && let Some(m) = params.as_object_mut()
            {
                m.insert("windowsVirtualKeyCode".to_owned(), json!(vk));
                m.insert("nativeVirtualKeyCode".to_owned(), json!(vk));
            }
            if let Some(t) = text
                && let Some(m) = params.as_object_mut()
            {
                m.insert("text".to_owned(), Value::String(t.clone()));
            }
            let _ = conexao
                .enviar_comando(Some(session_id), "Input.dispatchKeyEvent", params, timeout)
                .await?;
        }
        EventoEntradaCdp::Toque {
            tipo,
            pontos,
            modificadores,
        } => {
            let tipo_cdp = match tipo {
                TipoEventoToque::Start => "touchStart",
                TipoEventoToque::Move => "touchMove",
                TipoEventoToque::End => "touchEnd",
                TipoEventoToque::Cancel => "touchCancel",
            };
            let pontos_cdp: Vec<Value> = pontos
                .iter()
                .map(|p| {
                    let mut obj = json!({ "id": p.id, "x": p.x, "y": p.y });
                    if let Some(rx) = p.raio_x
                        && let Some(m) = obj.as_object_mut()
                    {
                        m.insert("radiusX".to_owned(), json!(rx));
                    }
                    if let Some(ry) = p.raio_y
                        && let Some(m) = obj.as_object_mut()
                    {
                        m.insert("radiusY".to_owned(), json!(ry));
                    }
                    if let Some(f) = p.forca
                        && let Some(m) = obj.as_object_mut()
                    {
                        m.insert("force".to_owned(), json!(f));
                    }
                    obj
                })
                .collect();
            let _ = conexao
                .enviar_comando(
                    Some(session_id),
                    "Input.dispatchTouchEvent",
                    json!({
                        "type": tipo_cdp,
                        "touchPoints": pontos_cdp,
                        "modifiers": modificadores,
                    }),
                    timeout,
                )
                .await?;
        }
        EventoEntradaCdp::Colar { texto } => {
            let _ = conexao
                .enviar_comando(
                    Some(session_id),
                    "Input.insertText",
                    json!({ "text": texto }),
                    timeout,
                )
                .await?;
        }
    }
    Ok(())
}

fn calcular_cadencia_da_aba(aba: &AbaAtiva, agora_ms: u64) -> DecisaoCadencia {
    if aba.assinantes.is_empty() {
        return calcular_cadencia_screencast(EstadoCadenciaScreencast {
            assinantes_ativos: 0,
            superficie: SuperficieSessao::Web,
            aba_visivel: false,
            segundos_aba_oculta: 0,
            segundos_sem_entrada: 0,
        });
    }

    let segundos_sem_entrada = agora_ms.saturating_sub(aba.ultima_entrada_ms) / 1_000;
    let mut melhor = DecisaoCadencia {
        fps: 0,
        screencast_ativo: false,
        motivo: MotivoCadencia::AbaOcultaExpirada,
    };

    for sub in aba.assinantes.values() {
        let segundos_aba_oculta = sub
            .ocultada_em_ms
            .map(|t| agora_ms.saturating_sub(t) / 1_000)
            .unwrap_or(0);
        let d = calcular_cadencia_screencast(EstadoCadenciaScreencast {
            assinantes_ativos: aba.assinantes.len(),
            superficie: sub.superficie,
            aba_visivel: sub.aba_visivel,
            segundos_aba_oculta,
            segundos_sem_entrada,
        });
        if d.fps > melhor.fps || (d.screencast_ativo && !melhor.screencast_ativo) {
            melhor = d;
        }
    }

    melhor
}

fn calcular_tamanho_b64_ou_decodificar(b64: &str) -> usize {
    match base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
        Ok(bytes) => bytes.len(),
        Err(_) => (b64.len() / 4).saturating_mul(3),
    }
}

fn validar_identificador_seguro(valor: &str, campo: &str) -> Result<(), ErroC7> {
    let v = valor.trim();
    if v.is_empty()
        || v.len() > 96
        || v.contains("..")
        || !v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || !v.as_bytes()[0].is_ascii_alphanumeric()
    {
        return Err(ErroC7::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            format!("Identificador inválido para {campo}: \"{valor}\"."),
        )
        .com_regra("PS-N1"));
    }
    Ok(())
}

async fn tratar_evento_load_fired(
    gerenciador: &GerenciadorCdpPipe,
    perfil_id: &str,
    session_id_opt: Option<&str>,
) {
    let Some(session_id) = session_id_opt else {
        return;
    };
    let mut guard = gerenciador.estado.lock().await;
    let Some(perfil) = guard.perfis.get_mut(perfil_id) else {
        return;
    };
    if let Some(aba) = perfil
        .abas
        .values_mut()
        .find(|a| a.session_id == session_id)
    {
        aba.carregando = false;
        let ev = EventoAbaCdp::Estado {
            aba_id: aba.aba_id.clone(),
            url: aba.url.clone(),
            titulo: aba.titulo.clone(),
            carregando: false,
            fps_atual: aba.fps_atual,
        };
        for sub in aba.assinantes.values() {
            let _ = sub.tx.try_send(ev.clone());
        }
    }
}

/// Cria diretório isolado temporário `0700` para perfil efêmero (evita tocar `$HOME/.config` e
/// respeita `ProtectHome=yes`); removido integralmente no teardown do perfil.
fn criar_pasta_efemera_0700(raiz_perfis: &Path, perfil_id: &str) -> Result<PathBuf, ErroC7> {
    validar_identificador_seguro(perfil_id, "perfil_id")?;
    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|e| {
        ErroC7::indisponivel(
            ERRO_PERFIL_INVALIDO,
            format!("Falha ao gerar entropia para diretório efêmero: {e}"),
        )
        .com_regra("PS-N4")
    })?;
    let mut hex = String::with_capacity(16);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let pasta_base = raiz_perfis.join(".efemeros");
    criar_pasta_perfil_0700(&pasta_base, &format!("{perfil_id}-{hex}"))
}

/// Cria diretório isolado de perfil persistente com permissão estrita `0o700` (`PS-N1`, `PS-N4`).
pub fn criar_pasta_perfil_0700(raiz_perfis: &Path, perfil_id: &str) -> Result<PathBuf, ErroC7> {
    validar_identificador_seguro(perfil_id, "perfil_id")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(raiz_perfis).map_err(|e| {
            ErroC7::indisponivel(
                ERRO_PERFIL_INVALIDO,
                format!("Falha ao preparar raiz de perfis: {e}"),
            )
            .com_regra("PS-N1")
        })?;

        let destino = raiz_perfis.join(perfil_id);
        if let Ok(meta) = std::fs::symlink_metadata(&destino)
            && meta.file_type().is_symlink()
        {
            return Err(ErroC7::proibido(
                ERRO_SSRF_DESTINO_BLOQUEADO,
                "Diretório de perfil não pode ser link simbólico.",
            )
            .com_regra("PS-N1"));
        }

        let mut dir_perfil = std::fs::DirBuilder::new();
        dir_perfil.recursive(true).mode(0o700);
        dir_perfil.create(&destino).map_err(|e| {
            ErroC7::indisponivel(
                ERRO_PERFIL_INVALIDO,
                format!("Falha ao criar diretório de perfil: {e}"),
            )
            .com_regra("PS-N1")
        })?;
        std::fs::set_permissions(&destino, std::fs::Permissions::from_mode(0o700)).map_err(
            |e| {
                ErroC7::indisponivel(
                    ERRO_PERFIL_INVALIDO,
                    format!("Falha ao aplicar modo 0700 ao diretório de perfil: {e}"),
                )
                .com_regra("PS-N1")
            },
        )?;
        Ok(destino)
    }

    #[cfg(not(unix))]
    {
        let destino = raiz_perfis.join(perfil_id);
        std::fs::create_dir_all(&destino).map_err(|e| {
            ErroC7::indisponivel(
                ERRO_PERFIL_INVALIDO,
                format!("Falha ao criar diretório de perfil: {e}"),
            )
            .com_regra("PS-N1")
        })?;
        Ok(destino)
    }
}

fn resumo_perfil_de_ativo(perfil: &PerfilAtivo) -> ResumoPerfilCdp {
    ResumoPerfilCdp {
        perfil_id: perfil.perfil_id.clone(),
        tipo_perfil: perfil.politica.tipo,
        motor: perfil.politica.motor,
        ligado: true,
        abas_qtd: perfil.abas.len(),
        ocioso_min: perfil.politica.ocioso_min,
        max_abas: perfil.politica.max_abas,
        pid: perfil.controle.pid(),
        user_data_dir: perfil
            .user_data_dir
            .as_ref()
            .and_then(|p| p.to_str())
            .map(str::to_owned),
        flags_aplicadas: perfil.flags_aplicadas.clone(),
    }
}

fn info_de_aba(aba: &AbaAtiva) -> InfoAbaCdp {
    InfoAbaCdp {
        aba_id: aba.aba_id.clone(),
        target_id: aba.target_id.clone(),
        titulo: aba.titulo.clone(),
        url: aba.url.clone(),
        ativa: aba.ativa,
        carregando: aba.carregando,
        pode_voltar: aba.pode_voltar,
        pode_avancar: aba.pode_avancar,
        largura: aba.largura,
        altura: aba.altura,
        dpr: aba.dpr,
        modo_controle: aba.modo_controle,
        screencast_ativo: aba.screencast_ligado,
        fps_atual: aba.fps_atual,
    }
}

fn erro_perfil_ausente(perfil_id: &str) -> ErroC7 {
    ErroC7::nova(
        404,
        ERRO_PERFIL_NAO_ENCONTRADO,
        format!("Perfil \"{perfil_id}\" não encontrado."),
        false,
        Some("PS-N1"),
    )
}

fn erro_aba_ausente(aba_id: &str) -> ErroC7 {
    ErroC7::nova(
        404,
        ERRO_ABA_NAO_ENCONTRADA,
        format!("Aba \"{aba_id}\" não encontrada."),
        false,
        Some("PS-N1"),
    )
}

/// Traduz o `{ erro: ... }` dos scripts fixos de página (`C7-08.4`) em erro tipado.
fn erro_do_script_de_pagina(valor: &Value) -> Result<(), ErroC7> {
    if !valor.is_object() {
        return Err(ErroC7::nova(
            502,
            ERRO_CDP_PROTOCOLO,
            "O script fixo de leitura não devolveu um objeto.",
            false,
            Some("C7-08.4"),
        ));
    }
    let Some(erro) = valor.get("erro").and_then(Value::as_str) else {
        return Ok(());
    };
    let total = valor.get("total").and_then(Value::as_u64);
    Err(match erro {
        "seletor_invalido" => {
            ErroC7::entrada_invalida(ERRO_ENTRADA_INVALIDA, "Seletor CSS inválido.")
                .com_regra("C7-08.4")
        }
        "seletor_sem_resultado" => ErroC7::nova(
            422,
            ERRO_ELEMENTO_NAO_ENCONTRADO,
            "Nenhum elemento da página casa com o seletor.",
            false,
            Some("C7-08.4"),
        ),
        "fora_da_tela" => ErroC7::nova(
            409,
            ERRO_ELEMENTO_NAO_ENCONTRADO,
            "O elemento existe, mas segue fora da área visível depois de rolar até ele.",
            false,
            Some("C7-08.4"),
        ),
        _ => ErroC7::nova(
            422,
            ERRO_ELEMENTO_NAO_ENCONTRADO,
            match total {
                Some(0) | None => "Nenhum elemento visível casa com o alvo pedido.".to_owned(),
                Some(n) => {
                    format!("O alvo pedido tem só {n} ocorrência(s) visível(is); confira o indice.")
                }
            },
            false,
            Some("C7-08.4"),
        ),
    })
}
