//! Redator automático de segredos (`C6-10.3`, `C6-17.3`), detecção `M-73` e buffer de
//! saída limitado a `256 KiB` (`16 KiB` prefixo + `240 KiB` cauda circular) com margem de
//! sobreposição nas fronteiras (`8 KiB`) para impedir vazamento de segredos ou blocos PEM
//! partidos no ponto de corte.
//!
//! Invariantes de segurança:
//! - Valores de segredos registrados (`>= 8` bytes) e suas formas derivadas (literal, `base64`
//!   padrão/URL-safe com e sem padding nos 3 deslocamentos de alinhamento `0/1/2`, URL-encoded
//!   RFC 3986 e `safe='/'` maiúsculo/minúsculo, e JSON com `\/`) vivem em `Zeroizing<String>`,
//!   com `Debug` redigido (`[REDACTED]`).
//! - Detecção `M-73` (`"direcao"`, `"largura_zero"`, `"controle"`) roda sempre sobre o texto
//!   original antes da limpeza.
//! - Remoção de controles C0/DEL/C1, sequências ANSI CSI/OSC e caracteres de largura zero
//!   ocorre antes da passagem final de redação, impedindo evasão por intercalação.
//! - Detectores de PEM e JWT executam em tempo estritamente linear `O(n)` (imunes a DoS).
//! - `BufferSaidaLimitado` possui `Debug` redigido (somente metadados), armazena buffers crus
//!   em `Zeroizing<Vec<u8>>` com teto rígido e expõe apenas `finalizar_redigido`.

use std::collections::BTreeSet;
use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Rótulo canônico `M-73` para caracteres de controle bidirecional.
pub const SINAL_M73_DIRECAO: &str = "direcao";
/// Rótulo canônico `M-73` para caracteres invisíveis / largura zero.
pub const SINAL_M73_LARGURA_ZERO: &str = "largura_zero";
/// Rótulo canônico `M-73` para caracteres de controle C0/DEL/C1 (exceto `\t` e `\n`).
pub const SINAL_M73_CONTROLE: &str = "controle";

/// Tamanho mínimo (em bytes) de um valor de segredo resolvido elegível à redação exata.
pub const MIN_SEGREDO_BYTES: usize = 8;

/// Teto total da saída redigida em bytes UTF-8 reais (`256 KiB`, `C6-10.3`).
pub const TETO_BUFFER_SAIDA_BYTES: usize = 256 * 1024;
/// Fatia de prefixo preservada no buffer limitado (`16 KiB`, `C6-10.3`).
pub const TETO_PREFIXO_SAIDA_BYTES: usize = 16 * 1024;
/// Fatia de cauda circular preservada no buffer limitado (`240 KiB`, `C6-10.3`).
pub const TETO_CAUDA_SAIDA_BYTES: usize = 240 * 1024;
/// Margem de sobreposição por fronteira (`8 KiB`) usada na redação pré-corte (ALTO #1).
pub const MARGEM_BORDA_SAIDA_BYTES: usize = 8 * 1024;
/// Teto máximo de memória heap mantida internamente pelo buffer padrão (`272 KiB`).
pub const TETO_MEMORIA_INTERNA_BUFFER_BYTES: usize =
    TETO_BUFFER_SAIDA_BYTES + 2 * MARGEM_BORDA_SAIDA_BYTES;

const MAX_CSI_BYTES: usize = 64;
const MAX_OSC_BYTES: usize = 1024;
const MARCA_PREFIXO_REDIGIDO: &str = "[SEGREDO_REDIGIDO:";
const MAX_MARCA_REDIGIDO_BYTES: usize = 96;

/// Resultado estruturado da passagem de limpeza + redação de segredos + sinais `M-73`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoRedacao {
    pub texto: String,
    pub segredos_redigidos_qtd: usize,
    pub sinais_texto: Vec<String>,
}

/// Resultado da finalização redigida de [`BufferSaidaLimitado`] (`C6-10.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaidaCapturadaRedigida {
    pub texto_redigido: String,
    pub bytes_totais: u64,
    pub bytes_omitidos: u64,
    pub truncado: bool,
    pub segredos_redigidos_qtd: usize,
    pub sinais_texto: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LadoCorte {
    /// Corte no fim do prefixo: se um segredo cruzar o corte, mantém o marcador no prefixo.
    FimPrefixo,
    /// Corte no início da cauda: se um segredo cruzar o corte, mantém o marcador na cauda.
    InicioCauda,
}

#[derive(Debug, Clone, Copy)]
struct RastreadorCorte {
    pos: usize,
    lado: LadoCorte,
}

/// Construtor linear que aplica substituições não sobrepostas atualizando `RastreadorCorte`.
struct EditorRastreado<'a> {
    origem: &'a str,
    out: Zeroizing<String>,
    pos_orig: usize,
    corte_orig: Option<usize>,
    corte_lado: LadoCorte,
    corte_novo: Option<usize>,
}

impl<'a> EditorRastreado<'a> {
    fn novo(origem: &'a str, rastreador: Option<&RastreadorCorte>) -> Self {
        Self {
            origem,
            out: Zeroizing::new(String::with_capacity(origem.len())),
            pos_orig: 0,
            corte_orig: rastreador.map(|r| r.pos.min(origem.len())),
            corte_lado: rastreador.map_or(LadoCorte::FimPrefixo, |r| r.lado),
            corte_novo: None,
        }
    }

    fn copiar_ate(&mut self, ate_orig: usize) {
        if ate_orig <= self.pos_orig {
            if self.corte_novo.is_none()
                && let Some(c) = self.corte_orig
                && c == self.pos_orig
            {
                self.corte_novo = Some(self.out.len());
            }
            return;
        }
        if self.corte_novo.is_none()
            && let Some(c) = self.corte_orig
            && c >= self.pos_orig
            && c <= ate_orig
        {
            self.corte_novo = Some(self.out.len() + (c - self.pos_orig));
        }
        self.out.push_str(&self.origem[self.pos_orig..ate_orig]);
        self.pos_orig = ate_orig;
    }

    fn substituir(&mut self, ini_orig: usize, fim_orig: usize, troca: &str) {
        self.copiar_ate(ini_orig);
        let antes = self.out.len();
        self.out.push_str(troca);
        let depois = self.out.len();

        if self.corte_novo.is_none()
            && let Some(c) = self.corte_orig
        {
            if c > ini_orig && c < fim_orig {
                self.corte_novo = Some(match self.corte_lado {
                    LadoCorte::FimPrefixo => depois,
                    LadoCorte::InicioCauda => antes,
                });
            } else if c == fim_orig {
                self.corte_novo = Some(depois);
            }
        }
        self.pos_orig = fim_orig;
    }

    fn finalizar(mut self, rastreador: Option<&mut RastreadorCorte>) -> Zeroizing<String> {
        self.copiar_ate(self.origem.len());
        if let Some(r) = rastreador {
            r.pos = self.corte_novo.unwrap_or(self.out.len());
        }
        self.out
    }
}

#[derive(Clone)]
struct FormaSegredo {
    valor: Zeroizing<String>,
    substituicao: String,
    contem_controle_ou_zero: bool,
}

impl fmt::Debug for FormaSegredo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FormaSegredo")
            .field("valor", &"[REDACTED]")
            .field("substituicao", &self.substituicao)
            .finish()
    }
}

/// Redator de segredos em memória (`C6-10.3`, `C6-17.3`).
#[derive(Clone, Default)]
pub struct RedatorSegredos {
    segredos_registrados: usize,
    formas: Vec<FormaSegredo>,
}

impl fmt::Debug for RedatorSegredos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedatorSegredos")
            .field("segredos_registrados", &self.segredos_registrados)
            .field("formas", &"[REDACTED]")
            .finish()
    }
}

impl RedatorSegredos {
    /// Cria um redator vazio (detecta ainda todos os padrões conhecidos de segredo).
    pub fn novo() -> Self {
        Self::default()
    }

    /// Quantidade de segredos resolvidos registrados (`>= 8` bytes).
    pub fn quantidade_registrada(&self) -> usize {
        self.segredos_registrados
    }

    /// Registra um valor de segredo resolvido (`>= 8` bytes) gerando suas formas:
    /// - literal (e normalizada sem controles/largura zero);
    /// - `base64` padrão e URL-safe (com e sem padding) nos 3 deslocamentos de alinhamento
    ///   (`offset 0, 1, 2`), cobrindo `Authorization: Basic base64("<user>:"+segredo)`;
    /// - URL-encoded RFC 3986 e com `/` crua (`urllib.parse.quote` padrão), em `%XX` maiúsculo
    ///   e minúsculo (e `+` para espaço quando aplicável);
    /// - forma JSON com barra escapada (`\/`).
    ///
    /// Valores com menos de `8` bytes são ignorados para evitar falsos positivos.
    pub fn registrar(&mut self, nome: &str, valor: &str) -> bool {
        if valor.len() < MIN_SEGREDO_BYTES {
            return false;
        }
        let nome_limpo = sanitizar_nome_segredo(nome);
        let substituicao = format!("[SEGREDO_REDIGIDO:{nome_limpo}]");

        let mut candidatas: Vec<Zeroizing<String>> = Vec::with_capacity(28);
        candidatas.push(Zeroizing::new(valor.to_owned()));

        let sem_ctrl = Zeroizing::new(remover_controles_e_ansi(valor));
        if sem_ctrl.len() >= MIN_SEGREDO_BYTES && sem_ctrl.as_str() != valor {
            candidatas.push(sem_ctrl.clone());
        }

        // JSON com barra escapada (`\/`)
        if valor.contains('/') {
            candidatas.push(Zeroizing::new(valor.replace('/', r"\/")));
            if sem_ctrl.contains('/') {
                candidatas.push(Zeroizing::new(sem_ctrl.replace('/', r"\/")));
            }
        }

        let bytes = valor.as_bytes();

        // Base64 padrão e URL-safe (com e sem padding) no offset 0
        candidatas.push(Zeroizing::new(STANDARD.encode(bytes)));
        candidatas.push(Zeroizing::new(STANDARD_NO_PAD.encode(bytes)));
        candidatas.push(Zeroizing::new(URL_SAFE.encode(bytes)));
        candidatas.push(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes)));

        // Base64 nos 3 deslocamentos de alinhamento (offset 0, 1, 2) para cobrir Basic Auth
        // (`base64("<usuario>:" + segredo)`) e embutimentos com prefixo/sufixo arbitrário.
        gerar_formas_base64_deslocadas(bytes, &mut candidatas);

        // URL-encoded RFC 3986 (escapando `/`) e `urllib.parse.quote` padrão (mantendo `/` crua)
        candidatas.push(Zeroizing::new(url_encode(bytes, true, false, false)));
        candidatas.push(Zeroizing::new(url_encode(bytes, false, false, false)));
        if bytes.contains(&b'/') {
            candidatas.push(Zeroizing::new(url_encode(bytes, true, false, true)));
            candidatas.push(Zeroizing::new(url_encode(bytes, false, false, true)));
        }
        if bytes.contains(&b' ') {
            candidatas.push(Zeroizing::new(url_encode(bytes, true, true, false)));
            candidatas.push(Zeroizing::new(url_encode(bytes, false, true, false)));
            if bytes.contains(&b'/') {
                candidatas.push(Zeroizing::new(url_encode(bytes, true, true, true)));
                candidatas.push(Zeroizing::new(url_encode(bytes, false, true, true)));
            }
        }

        let mut inseriu_alguma = false;
        for cand in candidatas {
            if cand.len() < MIN_SEGREDO_BYTES {
                continue;
            }
            if self
                .formas
                .iter()
                .any(|existente| existente.valor.as_str() == cand.as_str())
            {
                continue;
            }
            let contem_controle_ou_zero = contem_controle_ou_largura_zero(cand.as_str());
            self.formas.push(FormaSegredo {
                valor: cand,
                substituicao: substituicao.clone(),
                contem_controle_ou_zero,
            });
            inseriu_alguma = true;
        }

        if inseriu_alguma {
            self.segredos_registrados = self.segredos_registrados.saturating_add(1);
            // Mais longas primeiro para nunca substituir subcadeia antes da forma completa.
            self.formas
                .sort_by_key(|a| std::cmp::Reverse(a.valor.len()));
        }
        inseriu_alguma
    }

    /// Variante construtora encadeável de [`Self::registrar`].
    pub fn com_segredo(mut self, nome: &str, valor: &str) -> Self {
        self.registrar(nome, valor);
        self
    }

    /// Detecta sinais `M-73` no texto original, remove controles C0/DEL/C1, sequências ANSI
    /// CSI/OSC e caracteres de largura zero, e aplica a redação de valores registrados e padrões
    /// conhecidos de segredo.
    pub fn redigir(&self, texto_original: &str) -> ResultadoRedacao {
        self.redigir_interno(texto_original, None)
    }

    fn redigir_interno(
        &self,
        texto_original: &str,
        mut rastreador: Option<&mut RastreadorCorte>,
    ) -> ResultadoRedacao {
        let sinais_texto: Vec<String> = detectar_sinais_m73(texto_original)
            .into_iter()
            .map(str::to_owned)
            .collect();

        let mut qtd: usize = 0;

        // Passagem 0: apenas valores registrados que contenham controles, largura zero ou bidi
        // literais — evitando clonar `texto_original` se nenhuma forma dessa classe casar (R2-4).
        let mut pre_owned: Option<Zeroizing<String>> = None;
        for forma in &self.formas {
            if forma.contem_controle_ou_zero {
                let alvo = forma.valor.as_str();
                let fonte = pre_owned.as_deref().map_or(texto_original, String::as_str);
                if let Some((novo, n)) = substituir_literal_rastreado(
                    fonte,
                    alvo,
                    &forma.substituicao,
                    rastreador.as_deref_mut(),
                ) {
                    pre_owned = Some(novo);
                    qtd = qtd.saturating_add(n);
                }
            }
        }
        let fonte_pre = pre_owned.as_deref().map_or(texto_original, String::as_str);

        // Remoção obrigatória de controles C0/DEL/C1, ANSI CSI/OSC, largura zero e direcao bidi
        // ANTES da passagem final, impedindo evasão/remontagem via intercalação (R2-5).
        let mut atual = remover_controles_e_ansi_rastreado(fonte_pre, rastreador.as_deref_mut());
        drop(pre_owned);

        // Passagem 1: valores resolvidos registrados (literal, base64 0/1/2, URL-encoded, JSON).
        // Só aloca/reescreve quando houver match real (R2-4).
        for forma in &self.formas {
            if !forma.contem_controle_ou_zero
                && let Some((novo, n)) = substituir_literal_rastreado(
                    atual.as_str(),
                    forma.valor.as_str(),
                    &forma.substituicao,
                    rastreador.as_deref_mut(),
                )
            {
                atual = novo;
                qtd = qtd.saturating_add(n);
            }
        }

        // Passagem 2: padrões conhecidos de segredo (PEM completo/truncado/órfão/JSON, URL cred,
        // Bearer, JWT O(n), chaves API), sem clonar em passagens sem match (R2-4).
        let n_padroes = redigir_padroes_conhecidos(&mut atual, rastreador);
        qtd = qtd.saturating_add(n_padroes);

        // O texto em `atual` já está 100% redigido; move o buffer sem clone extra.
        let texto_final = std::mem::take(&mut *atual);

        ResultadoRedacao {
            texto: texto_final,
            segredos_redigidos_qtd: qtd,
            sinais_texto,
        }
    }
}

/// Gera as fatias invariantes de Base64 (padrão e URL-safe) nos 3 alinhamentos (`offset 0, 1, 2`),
/// descartando caracteres de borda dependentes do prefixo/sufixo e exigindo `>= 8` chars.
fn gerar_formas_base64_deslocadas(bytes: &[u8], saida: &mut Vec<Zeroizing<String>>) {
    for offset in 0..=2usize {
        let mut buf = Zeroizing::new(Vec::with_capacity(offset + bytes.len()));
        buf.resize(offset, 0u8);
        buf.extend_from_slice(bytes);

        let drop_inicio = match offset {
            0 => 0,
            1 => 2,
            _ => 3,
        };
        let tem_borda_final = !buf.len().is_multiple_of(3);

        for enc_bruto in [
            Zeroizing::new(STANDARD_NO_PAD.encode(buf.as_slice())),
            Zeroizing::new(URL_SAFE_NO_PAD.encode(buf.as_slice())),
        ] {
            if enc_bruto.len() <= drop_inicio {
                continue;
            }
            let fatia_fim_exato = &enc_bruto[drop_inicio..];
            if fatia_fim_exato.len() >= MIN_SEGREDO_BYTES {
                saida.push(Zeroizing::new(fatia_fim_exato.to_owned()));
            }
            if tem_borda_final && fatia_fim_exato.len() > MIN_SEGREDO_BYTES {
                let interior = &fatia_fim_exato[..fatia_fim_exato.len() - 1];
                if interior.len() >= MIN_SEGREDO_BYTES {
                    saida.push(Zeroizing::new(interior.to_owned()));
                }
            }
        }
    }
}

/// Detecta anomalias Unicode `M-73` no texto original usando os 3 rótulos canônicos
/// (`"direcao"`, `"largura_zero"`, `"controle"`), alinhado a `src/mascara.rs`.
pub fn detectar_sinais_m73(texto: &str) -> Vec<&'static str> {
    let (mut dir, mut zero, mut ctrl) = (false, false, false);
    for c in texto.chars() {
        let u = c as u32;
        match u {
            0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069 => dir = true,
            0x200B..=0x200D | 0x2060 | 0xFEFF | 0xE0000..=0xE007F => zero = true,
            0x09 | 0x0A => {}
            0x00..=0x1F | 0x7F | 0x80..=0x9F => ctrl = true,
            _ => {}
        }
    }
    let mut t = Vec::new();
    if dir {
        t.push(SINAL_M73_DIRECAO);
    }
    if zero {
        t.push(SINAL_M73_LARGURA_ZERO);
    }
    if ctrl {
        t.push(SINAL_M73_CONTROLE);
    }
    t
}

fn eh_direcao_bidi(u: u32) -> bool {
    matches!(
        u,
        0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
    )
}

fn eh_largura_zero(u: u32) -> bool {
    matches!(u, 0x200B..=0x200D | 0x2060 | 0xFEFF | 0xE0000..=0xE007F)
}

/// Remove controles C0 (exceto `\t` e `\n`), DEL (`0x7F`), controles C1 (`0x80..=0x9F`),
/// sequências de escape ANSI CSI/OSC (7-bit e 8-bit), caracteres de largura zero e caracteres
/// de controle bidirecional `M-73` (R2-5).
///
/// A limpeza ocorre em duas etapas com buffers `Zeroizing`: primeiro remove controles não-ESC,
/// largura zero e bidi (impedindo que `\x00`, `\u{200B}` ou `\u{202E}` dentro de `\x1b[31m` ou
/// de um segredo disfarce o padrão), depois remove CSI/OSC e qualquer ESC/C1 remanescente.
pub fn remover_controles_e_ansi(texto: &str) -> String {
    let mut limpo = remover_controles_e_ansi_rastreado(texto, None);
    std::mem::take(&mut *limpo)
}

fn remover_controles_e_ansi_rastreado(
    texto: &str,
    rastreador: Option<&mut RastreadorCorte>,
) -> Zeroizing<String> {
    // Etapa 1: remove C0 (exceto \t, \n, ESC), DEL, C1 (exceto 0x9B/0x9C/0x9D), largura zero
    // e bidi `M-73`, mantendo BEL (0x07) apenas enquanto pode encerrar uma sequência OSC.
    let mut etapa1 = Zeroizing::new(String::with_capacity(texto.len()));
    let tem_osc = texto.contains("\x1b]") || texto.contains('\u{009D}');
    let corte_e1 = rastreador.as_ref().map(|r| r.pos.min(texto.len()));
    let mut novo_corte_e1: Option<usize> = None;

    for (idx, c) in texto.char_indices() {
        if novo_corte_e1.is_none()
            && let Some(alvo) = corte_e1
            && idx >= alvo
        {
            novo_corte_e1 = Some(etapa1.len());
        }
        let u = c as u32;
        if eh_largura_zero(u) || eh_direcao_bidi(u) {
            continue;
        }
        match u {
            0x09 | 0x0A | 0x1B | 0x9B | 0x9C | 0x9D => etapa1.push(c),
            0x07 if tem_osc => etapa1.push(c),
            0x00..=0x1F | 0x7F | 0x80..=0x9F => {}
            _ => etapa1.push(c),
        }
    }
    let corte_e2 = corte_e1.map(|_| novo_corte_e1.unwrap_or(etapa1.len()));

    // Etapa 2: remove sequências CSI/OSC e qualquer ESC, BEL ou C1 restante.
    let mut out = Zeroizing::new(String::with_capacity(etapa1.len()));
    let bytes = etapa1.as_bytes();
    let mut i = 0usize;
    let mut novo_corte_e2: Option<usize> = None;

    while i < bytes.len() {
        if novo_corte_e2.is_none()
            && let Some(alvo) = corte_e2
            && i >= alvo
        {
            novo_corte_e2 = Some(out.len());
        }
        let b = bytes[i];
        // 7-bit ESC (`\x1b`)
        if b == 0x1B {
            if let Some(prox) = consumir_csi_7bit(bytes, i) {
                i = prox;
                continue;
            }
            if let Some(prox) = consumir_osc_7bit(bytes, i) {
                i = prox;
                continue;
            }
            i += 1;
            continue;
        }
        // 8-bit C1 em UTF-8: U+0080..=U+009F codificados como 0xC2 0x80..=0x9F
        if b == 0xC2 && i + 1 < bytes.len() && (0x80..=0x9F).contains(&bytes[i + 1]) {
            let low = bytes[i + 1];
            if low == 0x9B
                && let Some(prox) = consumir_csi_pos_prefixo(bytes, i + 2)
            {
                i = prox;
                continue;
            }
            if low == 0x9D
                && let Some(prox) = consumir_osc_pos_prefixo(bytes, i + 2)
            {
                i = prox;
                continue;
            }
            i += 2;
            continue;
        }
        // BEL remanescente fora de OSC
        if b == 0x07 {
            i += 1;
            continue;
        }

        let Some(ch) = etapa1[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }

    if let Some(r) = rastreador {
        r.pos = novo_corte_e2.unwrap_or(out.len());
    }
    out
}

fn consumir_csi_7bit(bytes: &[u8], inicio: usize) -> Option<usize> {
    if bytes.get(inicio) != Some(&0x1B) || bytes.get(inicio + 1) != Some(&b'[') {
        return None;
    }
    consumir_csi_pos_prefixo(bytes, inicio + 2)
}

fn consumir_csi_pos_prefixo(bytes: &[u8], mut j: usize) -> Option<usize> {
    let limite = bytes.len().min(j.saturating_add(MAX_CSI_BYTES));
    // Parâmetros ECMA-48: 0x30..=0x3F
    while j < limite && (0x30..=0x3F).contains(&bytes[j]) {
        j += 1;
    }
    // Intermediários ECMA-48: 0x20..=0x2F
    while j < limite && (0x20..=0x2F).contains(&bytes[j]) {
        j += 1;
    }
    // Byte final ECMA-48: 0x40..=0x7E
    if j < limite && (0x40..=0x7E).contains(&bytes[j]) {
        Some(j + 1)
    } else {
        None
    }
}

fn consumir_osc_7bit(bytes: &[u8], inicio: usize) -> Option<usize> {
    if bytes.get(inicio) != Some(&0x1B) || bytes.get(inicio + 1) != Some(&b']') {
        return None;
    }
    consumir_osc_pos_prefixo(bytes, inicio + 2)
}

fn consumir_osc_pos_prefixo(bytes: &[u8], mut j: usize) -> Option<usize> {
    let limite = bytes.len().min(j.saturating_add(MAX_OSC_BYTES));
    while j < limite {
        let b = bytes[j];
        if b == 0x07 {
            return Some(j + 1);
        }
        if b == 0x1B && bytes.get(j + 1) == Some(&b'\\') {
            return Some(j + 2);
        }
        if b == 0xC2 && bytes.get(j + 1) == Some(&0x9C) {
            return Some(j + 2);
        }
        if b == b'\n' {
            return None;
        }
        j += 1;
    }
    None
}

fn contem_controle_ou_largura_zero(s: &str) -> bool {
    s.chars().any(|c| {
        let u = c as u32;
        eh_largura_zero(u)
            || eh_direcao_bidi(u)
            || (!matches!(u, 0x09 | 0x0A) && (u <= 0x1F || u == 0x7F || (0x80..=0x9F).contains(&u)))
    })
}

fn sanitizar_nome_segredo(nome: &str) -> String {
    let mut out = String::with_capacity(nome.len().min(64));
    for c in nome.trim().chars() {
        if out.len() >= 64 {
            break;
        }
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            out.push(c);
        }
    }
    if out.is_empty() {
        "SEGREDO".to_owned()
    } else {
        out
    }
}

fn url_encode(bytes: &[u8], maiusculo: bool, espaco_como_mais: bool, manter_barra: bool) -> String {
    const HEX_UP: &[u8; 16] = b"0123456789ABCDEF";
    const HEX_LO: &[u8; 16] = b"0123456789abcdef";
    let tab = if maiusculo { HEX_UP } else { HEX_LO };
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'.' | b'_' | b'~')
            || (manter_barra && b == b'/')
        {
            out.push(b as char);
        } else if espaco_como_mais && b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(tab[(b >> 4) as usize] as char);
            out.push(tab[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn substituir_literal_rastreado(
    texto: &str,
    alvo: &str,
    troca: &str,
    rastreador: Option<&mut RastreadorCorte>,
) -> Option<(Zeroizing<String>, usize)> {
    if alvo.is_empty() {
        return None;
    }
    let primeiro = texto.find(alvo)?;
    let mut ed = EditorRastreado::novo(texto, rastreador.as_deref());
    let mut pos = primeiro;
    let mut qtd = 0usize;
    loop {
        let fim = pos + alvo.len();
        ed.substituir(pos, fim, troca);
        pos = fim;
        qtd = qtd.saturating_add(1);
        match texto[pos..].find(alvo) {
            Some(rel) => pos += rel,
            None => break,
        }
    }
    Some((ed.finalizar(rastreador), qtd))
}

fn redigir_padroes_conhecidos(
    atual: &mut Zeroizing<String>,
    mut rastreador: Option<&mut RastreadorCorte>,
) -> usize {
    let mut total = 0usize;
    if let Some((t, n)) = redigir_blocos_pem(atual.as_str(), rastreador.as_deref_mut()) {
        *atual = t;
        total = total.saturating_add(n);
    }
    if let Some((t, n)) = redigir_credenciais_url(atual.as_str(), rastreador.as_deref_mut()) {
        *atual = t;
        total = total.saturating_add(n);
    }
    if let Some((t, n)) = redigir_bearer(atual.as_str(), rastreador.as_deref_mut()) {
        *atual = t;
        total = total.saturating_add(n);
    }
    if let Some((t, n)) = redigir_jwt(atual.as_str(), rastreador.as_deref_mut()) {
        *atual = t;
        total = total.saturating_add(n);
    }
    if let Some((t, n)) = redigir_prefixos_chave(atual.as_str(), rastreador) {
        *atual = t;
        total = total.saturating_add(n);
    }
    total
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TipoTokenPem {
    Begin,
    End,
}

#[derive(Debug, Clone, Copy)]
struct TokenPem {
    tipo: TipoTokenPem,
    inicio: usize,
    fim: usize,
}

/// Valida em `O(1)` um cabeçalho `-----BEGIN [A-Z0-9 ]{0,48}PRIVATE KEY( BLOCK)?-----`
/// ou o respectivo rodapé `-----END ...`.
fn parsear_marcador_pem(texto: &str, inicio: usize, tipo: TipoTokenPem) -> Option<usize> {
    const SUFIXO_CHAVE: &str = "PRIVATE KEY-----";
    const SUFIXO_PGP: &str = "PRIVATE KEY BLOCK-----";
    const MAX_JANELA: usize = 48 + SUFIXO_PGP.len();

    let pref = match tipo {
        TipoTokenPem::Begin => "-----BEGIN ",
        TipoTokenPem::End => "-----END ",
    };
    let resto = texto.get(inicio..)?.strip_prefix(pref)?;
    let janela_lim = resto.len().min(MAX_JANELA);
    let (janela, _) = truncar_utf8_bytes(resto, janela_lim);

    let (rotulo_len, fim_rel) = if let Some(p) = janela.find(SUFIXO_PGP) {
        (p, p + SUFIXO_PGP.len())
    } else {
        let p = janela.find(SUFIXO_CHAVE)?;
        (p, p + SUFIXO_CHAVE.len())
    };

    let rotulo = &janela[..rotulo_len];
    if rotulo.len() > 48
        || !rotulo
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
    {
        return None;
    }
    Some(inicio + pref.len() + fim_rel)
}

/// Redator PEM em tempo estritamente linear `O(n)` cobrindo:
/// - blocos completos `-----BEGIN ... PRIVATE KEY( BLOCK)?----- ... -----END ...-----`;
/// - blocos truncados sem `END` (em texto plano `\n` ou JSON escapado `\\n`/`\\r\\n`);
/// - caudas órfãs terminando em `-----END ... PRIVATE KEY( BLOCK)?-----` sem `BEGIN`
///   (em texto plano `\n` ou JSON escapado `\\n`/`\\r\\n`).
fn redigir_blocos_pem(
    texto: &str,
    rastreador: Option<&mut RastreadorCorte>,
) -> Option<(Zeroizing<String>, usize)> {
    if !texto.contains("-----") {
        return None;
    }

    // Passo 1 (`O(n)`): coleta linear de todos os marcadores BEGIN e END válidos.
    let mut tokens: Vec<TokenPem> = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = texto[cursor..].find("-----") {
        let idx = cursor + rel;
        if let Some(fim) = parsear_marcador_pem(texto, idx, TipoTokenPem::Begin) {
            tokens.push(TokenPem {
                tipo: TipoTokenPem::Begin,
                inicio: idx,
                fim,
            });
            cursor = fim;
        } else if let Some(fim) = parsear_marcador_pem(texto, idx, TipoTokenPem::End) {
            tokens.push(TokenPem {
                tipo: TipoTokenPem::End,
                inicio: idx,
                fim,
            });
            cursor = fim;
        } else {
            cursor = idx + 5;
        }
    }

    if tokens.is_empty() {
        return None;
    }

    // Passo 2 (`O(n)`): pré-computa o próximo `END` a partir de cada índice do vetor de tokens.
    let mut proximo_end: Vec<Option<usize>> = vec![None; tokens.len()];
    let mut ultimo_end: Option<usize> = None;
    for i in (0..tokens.len()).rev() {
        if tokens[i].tipo == TipoTokenPem::End {
            ultimo_end = Some(i);
        }
        proximo_end[i] = ultimo_end;
    }

    // Passo 3 (`O(n)`): constrói intervalos não sobrepostos monotônicos a redigir.
    let mut intervalos: Vec<(usize, usize)> = Vec::new();
    let mut tidx = 0usize;
    let mut piso_inicio = 0usize;

    while tidx < tokens.len() {
        let tok = tokens[tidx];
        match tok.tipo {
            TipoTokenPem::End => {
                // Cauda órfã sem `BEGIN` anterior: recua sobre linhas de corpo PEM/PGP (plano ou JSON).
                let ini = recuar_corpo_pem(texto, piso_inicio, tok.inicio);
                intervalos.push((ini, tok.fim));
                piso_inicio = tok.fim;
                tidx += 1;
            }
            TipoTokenPem::Begin => {
                if let Some(end_idx) = proximo_end[tidx] {
                    let fim = tokens[end_idx].fim;
                    intervalos.push((tok.inicio, fim));
                    piso_inicio = fim;
                    tidx = end_idx + 1;
                } else {
                    // Nenhum `END` válido adiante (PEM truncado ou entrada hostil sem `END`):
                    // limita a varredura ao início do próximo token para garantir estritamente O(n).
                    let limite = tokens.get(tidx + 1).map_or(texto.len(), |prox| prox.inicio);
                    let fim = avancar_corpo_pem_truncado(texto, tok.fim, limite);
                    intervalos.push((tok.inicio, fim));
                    piso_inicio = fim;
                    tidx += 1;
                    if fim == texto.len() {
                        break;
                    }
                }
            }
        }
    }

    let mut ed = EditorRastreado::novo(texto, rastreador.as_deref());
    let qtd = intervalos.len();
    for (ini, fim) in intervalos {
        ed.substituir(ini, fim, "[SEGREDO_REDIGIDO:CHAVE_PRIVADA]");
    }
    Some((ed.finalizar(rastreador), qtd))
}

const CABECALHOS_ARMOR_PEM: &[&str] = &[
    "proc-type:",
    "dek-info:",
    "version:",
    "comment:",
    "messageid:",
    "hash:",
    "charset:",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClasseLinhaPem {
    Vazia,
    CorpoOuCabecalho,
    NaoPem,
}

/// Classifica uma linha/segmento de corpo PEM/PGP de forma seletiva (BAIXO R2-6), evitando
/// super-redigir linhas normais de log (`ok`, `done`, `status=200`, `INFO`, frases com espaço).
fn classificar_segmento_pem(
    seg: &str,
    eh_borda_truncada: bool,
    aceita_barra_json: bool,
) -> ClasseLinhaPem {
    let t = seg.trim();
    if t.is_empty() {
        return ClasseLinhaPem::Vazia;
    }
    // Marcador PEM/PGP parcial ou repetido
    if t.starts_with("-----BEGIN ") || t.starts_with("-----END ") {
        return ClasseLinhaPem::CorpoOuCabecalho;
    }
    // Cabeçalhos fechados RFC 1421 / RFC 4880
    if t.len() <= 160 {
        let lower_pref = t
            .get(..t.len().min(16))
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if CABECALHOS_ARMOR_PEM
            .iter()
            .any(|cab| lower_pref.starts_with(cab))
        {
            return ClasseLinhaPem::CorpoOuCabecalho;
        }
    }
    // Checksum PGP CRC-24 (`=xxxx`)
    if t.len() == 5
        && t.as_bytes()[0] == b'='
        && t.as_bytes()[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    {
        return ClasseLinhaPem::CorpoOuCabecalho;
    }

    // Corpo Base64 denso (sem espaços internos, `=` permitido apenas como padding final <= 2,
    // e opcionalmente `\/` quando dentro de string JSON).
    let bytes = t.as_bytes();
    let mut i = 0usize;
    let mut len_efetivo = 0usize;
    let mut tem_upper = false;
    let mut tem_lower = false;
    let mut tem_digit = false;
    let mut tem_simbolo = false;
    let mut qtd_padding = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if aceita_barra_json && b == b'\\' && bytes.get(i + 1) == Some(&b'/') {
            if qtd_padding > 0 {
                return ClasseLinhaPem::NaoPem;
            }
            tem_simbolo = true;
            len_efetivo += 1;
            i += 2;
            continue;
        }
        if b == b'=' {
            qtd_padding += 1;
            if qtd_padding > 2 {
                return ClasseLinhaPem::NaoPem;
            }
            len_efetivo += 1;
            i += 1;
            continue;
        }
        // Qualquer caractere após `=` invalida padding base64 (recusa `status=200`, `k=v`).
        if qtd_padding > 0 {
            return ClasseLinhaPem::NaoPem;
        }
        if b.is_ascii_uppercase() {
            tem_upper = true;
        } else if b.is_ascii_lowercase() {
            tem_lower = true;
        } else if b.is_ascii_digit() {
            tem_digit = true;
        } else if matches!(b, b'+' | b'/') {
            tem_simbolo = true;
        } else {
            return ClasseLinhaPem::NaoPem;
        }
        len_efetivo += 1;
        i += 1;
    }

    let classes = usize::from(tem_upper)
        + usize::from(tem_lower)
        + usize::from(tem_digit)
        + usize::from(tem_simbolo);

    // 1. Linha com padding Base64 válido (`=` ou `==` no fim) e >= 4 chars (ex.: `ABCDEF123456==`)
    if qtd_padding > 0
        && len_efetivo >= 4
        && (tem_upper || tem_digit || tem_simbolo || classes >= 2)
    {
        return ClasseLinhaPem::CorpoOuCabecalho;
    }
    // 2. Linha Base64 típica de PEM (>= 16 chars, não puramente minúsculas como palavra comum)
    if len_efetivo >= 16 && (tem_upper || tem_digit || tem_simbolo) {
        return ClasseLinhaPem::CorpoOuCabecalho;
    }
    // 3. Fragmento curto (>= 8 chars) com mistura de classes (ex.: penúltima/última linha PEM)
    if len_efetivo >= 8 && classes >= 2 {
        return ClasseLinhaPem::CorpoOuCabecalho;
    }
    // 4. Fragmento truncado na borda (ex.: `AAAA` no fim de `head -c` ou início de buffer cortado)
    if eh_borda_truncada && len_efetivo >= 4 && (tem_upper || tem_digit || tem_simbolo) {
        return ClasseLinhaPem::CorpoOuCabecalho;
    }

    ClasseLinhaPem::NaoPem
}

fn termina_com_nl_json(s: &str) -> Option<usize> {
    if s.ends_with(r"\r\n") {
        Some(4)
    } else if s.ends_with(r"\n") {
        Some(2)
    } else {
        None
    }
}

fn comeca_com_nl_json(s: &str) -> Option<usize> {
    if s.starts_with(r"\r\n") {
        Some(4)
    } else if s.starts_with(r"\n") {
        Some(2)
    } else {
        None
    }
}

fn rfind_nl_json(s: &str) -> Option<(usize, usize)> {
    let pos = s.rfind(r"\n")?;
    if s[..pos].ends_with(r"\r") {
        Some((pos - 2, 4))
    } else {
        Some((pos, 2))
    }
}

fn find_nl_json_ou_aspas(s: &str) -> (usize, usize, bool) {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\n' {
            return (i, 0, true);
        }
        if b == b'\\' {
            if bytes.get(i + 1) == Some(&b'n') {
                return (i, 2, false);
            }
            if bytes.get(i + 1..i + 4) == Some(b"r\\n") {
                return (i, 4, false);
            }
            // Mantém `\/` dentro do segmento base64 JSON; qualquer outro escape encerra.
            if bytes.get(i + 1) == Some(&b'/') {
                i += 2;
                continue;
            }
            return (i, 0, true);
        }
        i += 1;
    }
    (bytes.len(), 0, true)
}

fn recuar_corpo_pem(texto: &str, piso: usize, end_inicio: usize) -> usize {
    if end_inicio <= piso {
        return end_inicio;
    }
    let prefixo = &texto[piso..end_inicio];

    // Modo JSON escapado (`\\n` ou `\\r\\n` imediatamente antes de `-----END ...`, MÉDIO R2-3)
    if let Some(sep_len) = termina_com_nl_json(prefixo) {
        let mut inicio_melhor = end_inicio;
        let mut fim_seg = prefixo.len() - sep_len;
        let mut viu_corpo = false;

        while fim_seg > 0 {
            let fatia = &prefixo[..fim_seg];
            let (ini_seg, sep_ant_len, achou_sep) = match rfind_nl_json(fatia) {
                Some((p, slen)) => (p + slen, slen, true),
                None => (0, 0, false),
            };
            let mut seg = &fatia[ini_seg..];
            let mut corte_aspas = None;
            // Limita à última `"` ou `\n` literal dentro do segmento (início da string JSON).
            if let Some(q_rel) = seg.rfind(['"', '\n']) {
                corte_aspas = Some(ini_seg + q_rel + 1);
                seg = &seg[q_rel + 1..];
            }
            let eh_borda = !achou_sep || corte_aspas.is_some() || !viu_corpo;
            match classificar_segmento_pem(seg, eh_borda, true) {
                ClasseLinhaPem::CorpoOuCabecalho => {
                    let inicio_real = corte_aspas.unwrap_or(ini_seg);
                    inicio_melhor = piso + inicio_real;
                    viu_corpo = true;
                    if corte_aspas.is_some() || !achou_sep {
                        break;
                    }
                    fim_seg = ini_seg - sep_ant_len;
                }
                ClasseLinhaPem::Vazia if viu_corpo && achou_sep && corte_aspas.is_none() => {
                    // Permite linha vazia entre cabeçalho armor e corpo, sem atualizar `inicio_melhor`
                    // até confirmar outra linha válida acima.
                    fim_seg = ini_seg - sep_ant_len;
                }
                _ => break,
            }
        }
        return inicio_melhor;
    }

    // Modo texto plano (`\n` literal)
    let mut inicio_melhor = end_inicio;
    let mut pos_fim_linha = prefixo.len();
    let mut viu_corpo = false;

    while pos_fim_linha > 0 {
        let sem_nl = if prefixo.as_bytes()[pos_fim_linha - 1] == b'\n' {
            pos_fim_linha - 1
        } else {
            pos_fim_linha
        };
        let ini_linha = prefixo[..sem_nl].rfind('\n').map_or(0, |p| p + 1);
        let linha = &prefixo[ini_linha..sem_nl];
        let eh_borda = ini_linha == 0 || !viu_corpo;
        match classificar_segmento_pem(linha, eh_borda, false) {
            ClasseLinhaPem::CorpoOuCabecalho => {
                inicio_melhor = piso + ini_linha;
                viu_corpo = true;
                pos_fim_linha = ini_linha;
            }
            ClasseLinhaPem::Vazia if viu_corpo && ini_linha > 0 => {
                pos_fim_linha = ini_linha;
            }
            _ => break,
        }
    }
    inicio_melhor
}

fn avancar_corpo_pem_truncado(texto: &str, apos_begin: usize, limite: usize) -> usize {
    let lim = limite.min(texto.len());
    let mut pos = apos_begin.min(lim);
    let mut fim_valido = pos;

    // Modo JSON escapado (`\\n` ou `\\r\\n` imediatamente após `-----BEGIN ...`, MÉDIO R2-3)
    if let Some(sep_len) = comeca_com_nl_json(&texto[pos..lim]) {
        pos += sep_len;
        let mut viu_corpo = false;
        while pos < lim {
            let (seg_len, prox_sep_len, encerrou_string) = find_nl_json_ou_aspas(&texto[pos..lim]);
            let seg = &texto[pos..pos + seg_len];
            let eh_borda = encerrou_string || pos + seg_len == lim;
            match classificar_segmento_pem(seg, eh_borda, true) {
                ClasseLinhaPem::CorpoOuCabecalho => {
                    fim_valido = pos + seg_len;
                    viu_corpo = true;
                    if encerrou_string || prox_sep_len == 0 {
                        break;
                    }
                    pos = pos + seg_len + prox_sep_len;
                }
                ClasseLinhaPem::Vazia if !encerrou_string && prox_sep_len > 0 => {
                    // Permite linha vazia entre cabeçalho armor e corpo sem engolir vazio solto no fim.
                    if !viu_corpo || pos + seg_len + prox_sep_len < lim {
                        pos = pos + seg_len + prox_sep_len;
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
        return fim_valido;
    }

    // Modo texto plano (`\n` literal)
    let bytes = texto.as_bytes();
    if pos < lim && bytes[pos] == b'\n' {
        pos += 1;
    }
    while pos < lim {
        let prox_nl = texto[pos..lim].find('\n').map_or(lim, |p| pos + p);
        let linha = &texto[pos..prox_nl];
        let eh_borda = prox_nl == lim;
        match classificar_segmento_pem(linha, eh_borda, false) {
            ClasseLinhaPem::CorpoOuCabecalho => {
                fim_valido = prox_nl;
                pos = if prox_nl < lim { prox_nl + 1 } else { lim };
            }
            ClasseLinhaPem::Vazia if prox_nl < lim => {
                // Avança sobre linha vazia interna (ex.: entre `Version:` e corpo), mas só
                // atualiza `fim_valido` se a linha seguinte for corpo PEM de verdade.
                pos = prox_nl + 1;
            }
            _ => break,
        }
    }
    fim_valido
}

fn eh_char_esquema(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-')
}

fn redigir_credenciais_url(
    texto: &str,
    rastreador: Option<&mut RastreadorCorte>,
) -> Option<(Zeroizing<String>, usize)> {
    if !texto.contains("://") || !texto.contains('@') {
        return None;
    }
    let bytes = texto.as_bytes();
    let mut ed: Option<EditorRastreado<'_>> = None;
    let mut pos = 0usize;
    let mut qtd = 0usize;

    while let Some(rel) = texto[pos..].find("://") {
        let sep = pos + rel;
        let mut esq_ini = sep;
        while esq_ini > pos && eh_char_esquema(bytes[esq_ini - 1]) {
            esq_ini -= 1;
        }
        let esquema_valido = esq_ini < sep && bytes[esq_ini].is_ascii_alphabetic();
        let inicio_autoridade = sep + 3;
        if !esquema_valido || inicio_autoridade >= bytes.len() {
            pos = inicio_autoridade;
            continue;
        }
        let mut fim_aut = inicio_autoridade;
        while fim_aut < bytes.len() {
            let b = bytes[fim_aut];
            if matches!(b, b'/' | b'?' | b'#' | b'"' | b'\'' | b'<' | b'>')
                || b.is_ascii_whitespace()
            {
                break;
            }
            fim_aut += 1;
        }
        let autoridade = &texto[inicio_autoridade..fim_aut];
        if let Some(arroba_rel) = autoridade.rfind('@') {
            let userinfo = &autoridade[..arroba_rel];
            let host = &autoridade[arroba_rel + 1..];
            // Aceita também usuário vazio (`redis://:senha@host`, MÉDIO #4).
            if !host.is_empty()
                && let Some(colon_rel) = userinfo.find(':')
            {
                let senha = &userinfo[colon_rel + 1..];
                if !senha.is_empty() && !senha.starts_with(MARCA_PREFIXO_REDIGIDO) {
                    let fim_userinfo = inicio_autoridade + arroba_rel;
                    ed.get_or_insert_with(|| EditorRastreado::novo(texto, rastreador.as_deref()))
                        .substituir(
                            inicio_autoridade,
                            fim_userinfo,
                            "[SEGREDO_REDIGIDO:CREDENCIAIS_URL]",
                        );
                    pos = fim_aut;
                    qtd = qtd.saturating_add(1);
                    continue;
                }
            }
        }
        pos = inicio_autoridade;
    }
    ed.map(|e| (e.finalizar(rastreador), qtd))
}

fn eh_char_palavra(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn fronteira_esquerda(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !eh_char_palavra(bytes[idx - 1])
}

fn eh_char_bearer_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

fn redigir_bearer(
    texto: &str,
    rastreador: Option<&mut RastreadorCorte>,
) -> Option<(Zeroizing<String>, usize)> {
    let bytes = texto.as_bytes();
    if bytes.len() < 15 {
        return None;
    }
    let mut ed: Option<EditorRastreado<'_>> = None;
    let mut i = 0usize;
    let mut qtd = 0usize;

    while i + 6 < bytes.len() {
        if fronteira_esquerda(bytes, i) && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer") {
            let mut j = i + 6;
            let esp_ini = j;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if j > esp_ini {
                let tok_ini = j;
                while j < bytes.len() && eh_char_bearer_token(bytes[j]) {
                    j += 1;
                }
                if j - tok_ini >= 8 {
                    ed.get_or_insert_with(|| EditorRastreado::novo(texto, rastreador.as_deref()))
                        .substituir(tok_ini, j, "[SEGREDO_REDIGIDO:BEARER]");
                    i = j;
                    qtd = qtd.saturating_add(1);
                    continue;
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
    ed.map(|e| (e.finalizar(rastreador), qtd))
}

fn eh_char_b64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

/// Detector JWT em tempo estritamente linear `O(n)` (ALTO #2):
/// qualquer falha avança `pos` de forma monotônica para além do trecho já varrido.
fn redigir_jwt(
    texto: &str,
    rastreador: Option<&mut RastreadorCorte>,
) -> Option<(Zeroizing<String>, usize)> {
    if !texto.contains("eyJ") {
        return None;
    }
    let bytes = texto.as_bytes();
    let mut ed: Option<EditorRastreado<'_>> = None;
    let mut pos = 0usize;
    let mut qtd = 0usize;

    while let Some(rel) = texto[pos..].find("eyJ") {
        let inicio = pos + rel;
        if !fronteira_esquerda(bytes, inicio) {
            pos = inicio + 3;
            continue;
        }
        // Segmento 1: eyJ[A-Za-z0-9_-]{5,}
        let mut j = inicio + 3;
        while j < bytes.len() && eh_char_b64url(bytes[j]) {
            j += 1;
        }
        if j - (inicio + 3) < 5 || bytes.get(j) != Some(&b'.') {
            pos = j.max(inicio + 3);
            continue;
        }
        // Segmento 2: ey[A-Za-z0-9_-]{6,}
        let s2_ini = j + 1;
        if bytes.get(s2_ini..s2_ini + 2) != Some(b"ey") {
            pos = s2_ini;
            continue;
        }
        j = s2_ini + 2;
        while j < bytes.len() && eh_char_b64url(bytes[j]) {
            j += 1;
        }
        if j - (s2_ini + 2) < 6 || bytes.get(j) != Some(&b'.') {
            pos = j.max(s2_ini + 2);
            continue;
        }
        // Segmento 3: [A-Za-z0-9_-]{5,}
        let s3_ini = j + 1;
        j = s3_ini;
        while j < bytes.len() && eh_char_b64url(bytes[j]) {
            j += 1;
        }
        if j - s3_ini < 5 {
            pos = j.max(s3_ini);
            continue;
        }
        ed.get_or_insert_with(|| EditorRastreado::novo(texto, rastreador.as_deref()))
            .substituir(inicio, j, "[SEGREDO_REDIGIDO:JWT]");
        pos = j;
        qtd = qtd.saturating_add(1);
    }
    ed.map(|e| (e.finalizar(rastreador), qtd))
}

fn redigir_prefixos_chave(
    texto: &str,
    rastreador: Option<&mut RastreadorCorte>,
) -> Option<(Zeroizing<String>, usize)> {
    let bytes = texto.as_bytes();
    let mut ed: Option<EditorRastreado<'_>> = None;
    let mut i = 0usize;
    let mut qtd = 0usize;

    while i < bytes.len() {
        if fronteira_esquerda(bytes, i)
            && let Some((fim, tipo)) = casar_chave_conhecida(bytes, i)
        {
            let marca = format!("[SEGREDO_REDIGIDO:{tipo}]");
            ed.get_or_insert_with(|| EditorRastreado::novo(texto, rastreador.as_deref()))
                .substituir(i, fim, &marca);
            i = fim;
            qtd = qtd.saturating_add(1);
            continue;
        }
        i += 1;
    }
    ed.map(|e| (e.finalizar(rastreador), qtd))
}

fn casar_chave_conhecida(bytes: &[u8], i: usize) -> Option<(usize, &'static str)> {
    let resto = &bytes[i..];

    // sk-ant-[A-Za-z0-9_-]{10,}
    if resto.starts_with(b"sk-ant-") {
        let mut j = i + 7;
        while j < bytes.len() && eh_char_b64url(bytes[j]) {
            j += 1;
        }
        if j - (i + 7) >= 10 {
            return Some((j, "CHAVE_API"));
        }
    }

    // sk-[A-Za-z0-9_-]{16,} (cobre sk-proj-, sk-live-, sk-test-, sk-...)
    if resto.starts_with(b"sk-") {
        let mut j = i + 3;
        while j < bytes.len() && eh_char_b64url(bytes[j]) {
            j += 1;
        }
        if j - (i + 3) >= 16 {
            return Some((j, "CHAVE_API"));
        }
    }

    // github_pat_[A-Za-z0-9_]{20,}
    if resto.starts_with(b"github_pat_") {
        let mut j = i + 11;
        while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
            j += 1;
        }
        if j - (i + 11) >= 20 {
            return Some((j, "GITHUB"));
        }
    }

    // gh[pousr]_[A-Za-z0-9]{20,}
    if resto.len() >= 24
        && resto[0] == b'g'
        && resto[1] == b'h'
        && matches!(resto[2], b'p' | b'o' | b'u' | b's' | b'r')
        && resto[3] == b'_'
    {
        let mut j = i + 4;
        while j < bytes.len() && bytes[j].is_ascii_alphanumeric() {
            j += 1;
        }
        if j - (i + 4) >= 20 {
            return Some((j, "GITHUB"));
        }
    }

    // AKIA[0-9A-Z]{16} com fronteira direita de palavra
    if resto.len() >= 20 && resto.starts_with(b"AKIA") {
        let corpo_ok = resto[4..20]
            .iter()
            .all(|&b| b.is_ascii_digit() || b.is_ascii_uppercase());
        let fim = i + 20;
        let fronteira_dir = fim == bytes.len() || !eh_char_palavra(bytes[fim]);
        if corpo_ok && fronteira_dir {
            return Some((fim, "AWS"));
        }
    }

    // glpat-[A-Za-z0-9_-]{20,}
    if resto.starts_with(b"glpat-") {
        let mut j = i + 6;
        while j < bytes.len() && eh_char_b64url(bytes[j]) {
            j += 1;
        }
        if j - (i + 6) >= 20 {
            return Some((j, "GITLAB"));
        }
    }

    // xox[abprso]-[A-Za-z0-9-]{10,}
    if resto.len() >= 15
        && resto[0] == b'x'
        && resto[1] == b'o'
        && resto[2] == b'x'
        && matches!(resto[3], b'a' | b'b' | b'p' | b'r' | b's' | b'o')
        && resto[4] == b'-'
    {
        let mut j = i + 5;
        while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-') {
            j += 1;
        }
        if j - (i + 5) >= 10 {
            return Some((j, "SLACK"));
        }
    }

    // AIza[0-9A-Za-z_-]{35}
    if resto.len() >= 39 && resto.starts_with(b"AIza") {
        let mut j = i + 4;
        while j < bytes.len() && eh_char_b64url(bytes[j]) {
            j += 1;
        }
        if j - (i + 4) >= 35 {
            return Some((j, "GOOGLE_API"));
        }
    }

    None
}

/// Trunca `s` para no máximo `max_bytes` bytes preservando fronteira UTF-8 válida.
/// Retorna `(fatia, foi_truncado)`.
pub fn truncar_utf8_bytes(s: &str, max_bytes: usize) -> (&str, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut fim = max_bytes;
    while fim > 0 && !s.is_char_boundary(fim) {
        fim -= 1;
    }
    (&s[..fim], true)
}

/// Trunca `s` para no máximo `max_chars` escalares Unicode (`char`).
pub fn truncar_utf8_chars(s: &str, max_chars: usize) -> (&str, bool) {
    for (idx_char, (byte_idx, _)) in s.char_indices().enumerate() {
        if idx_char == max_chars {
            return (&s[..byte_idx], true);
        }
    }
    (s, false)
}

/// Buffer de captura em streaming com teto de saída `256 KiB` (`16 KiB` prefixo + `240 KiB` cauda
/// circular) e margem de sobreposição (`8 KiB` por borda) para redigir segredos e blocos PEM que
/// cruzem os pontos de corte sem jamais vazar bytes crus (`C6-10.3`, ALTO #1, BAIXO #5).
#[derive(Clone)]
pub struct BufferSaidaLimitado {
    teto_prefixo: usize,
    teto_cauda: usize,
    margem_borda: usize,
    /// Captura até `teto_prefixo + margem_borda` bytes iniciais.
    prefixo: Zeroizing<Vec<u8>>,
    /// Buffer circular que recebe bytes a partir de `teto_prefixo`, com capacidade `teto_cauda + margem_borda`.
    cauda: Zeroizing<Vec<u8>>,
    cauda_pos: usize,
    cauda_cheia: bool,
    bytes_totais: u64,
    bytes_descartados_ring: u64,
}

impl fmt::Debug for BufferSaidaLimitado {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BufferSaidaLimitado")
            .field("bytes_recebidos", &self.bytes_totais)
            .field("truncado", &self.truncado())
            .field("teto_saida_bytes", &self.teto_total_bytes())
            .field("margem_borda_bytes", &self.margem_borda)
            .field("memoria_alocada_bytes", &self.memoria_alocada_bytes())
            .finish()
    }
}

impl Default for BufferSaidaLimitado {
    fn default() -> Self {
        Self::novo()
    }
}

impl BufferSaidaLimitado {
    /// Cria buffer com teto de saída canônico `256 KiB` (`16 KiB` prefixo + `240 KiB` cauda)
    /// e margem de borda `8 KiB` (`<= 272 KiB` de memória interna).
    pub fn novo() -> Self {
        Self::com_limites_e_margem(
            TETO_PREFIXO_SAIDA_BYTES,
            TETO_CAUDA_SAIDA_BYTES,
            MARGEM_BORDA_SAIDA_BYTES,
        )
    }

    /// Cria buffer com limites explícitos de prefixo e cauda e margem padrão (`8 KiB`).
    pub fn com_limites(teto_prefixo: usize, teto_cauda: usize) -> Self {
        Self::com_limites_e_margem(teto_prefixo, teto_cauda, MARGEM_BORDA_SAIDA_BYTES)
    }

    /// Cria buffer com limites de saída e margem de borda explícitos.
    pub fn com_limites_e_margem(
        teto_prefixo: usize,
        teto_cauda: usize,
        margem_borda: usize,
    ) -> Self {
        Self {
            teto_prefixo,
            teto_cauda,
            margem_borda,
            prefixo: Zeroizing::new(Vec::new()),
            cauda: Zeroizing::new(Vec::new()),
            cauda_pos: 0,
            cauda_cheia: false,
            bytes_totais: 0,
            bytes_descartados_ring: 0,
        }
    }

    /// Teto total da saída finalizada em bytes (`teto_prefixo + teto_cauda`).
    pub fn teto_total_bytes(&self) -> usize {
        self.teto_prefixo.saturating_add(self.teto_cauda)
    }

    /// Teto máximo de memória interna do buffer (`teto_total + 2 * margem_borda`).
    pub fn teto_memoria_interna_bytes(&self) -> usize {
        self.cap_prefixo().saturating_add(self.cap_cauda())
    }

    fn cap_prefixo(&self) -> usize {
        self.teto_prefixo.saturating_add(self.margem_borda)
    }

    fn cap_cauda(&self) -> usize {
        if self.teto_cauda == 0 {
            0
        } else {
            self.teto_cauda.saturating_add(self.margem_borda)
        }
    }

    /// Quantidade total de bytes recebidos desde a criação.
    pub fn bytes_totais(&self) -> u64 {
        self.bytes_totais
    }

    /// Indica se a entrada excedeu o teto de saída configurado (`> teto_total_bytes()`).
    pub fn truncado(&self) -> bool {
        self.bytes_totais > self.teto_total_bytes() as u64
    }

    /// Memória heap atualmente alocada pelos vetores internos (nunca excede `teto_memoria_interna_bytes()`).
    pub fn memoria_alocada_bytes(&self) -> usize {
        self.prefixo
            .capacity()
            .saturating_add(self.cauda.capacity())
    }

    /// Escreve uma fatia de bytes no buffer limitado em tempo `O(min(len, cap_cauda))` sem
    /// jamais alocar acima de `teto_memoria_interna_bytes()`.
    pub fn escrever(&mut self, dados: &[u8]) {
        if dados.is_empty() {
            return;
        }
        let inicio_stream = self.bytes_totais;
        self.bytes_totais = self.bytes_totais.saturating_add(dados.len() as u64);

        // 1. Preenche `prefixo` com bytes do intervalo `[0 .. cap_prefixo)` (`16 KiB + 8 KiB`).
        let cap_pref = self.cap_prefixo();
        if self.prefixo.len() < cap_pref {
            let falta = cap_pref - self.prefixo.len();
            let copiar = dados.len().min(falta);
            if self.prefixo.capacity() < self.prefixo.len() + copiar {
                let necessario = self.prefixo.len() + copiar;
                let cap_final = if dados.len() >= falta {
                    cap_pref
                } else {
                    necessario
                        .checked_next_power_of_two()
                        .unwrap_or(cap_pref)
                        .min(cap_pref)
                };
                let atual_len = self.prefixo.len();
                self.prefixo
                    .reserve_exact(cap_final.saturating_sub(atual_len));
            }
            self.prefixo.extend_from_slice(&dados[..copiar]);
        }

        // 2. Alimenta `cauda` com todos os bytes a partir de `teto_prefixo` (`16 KiB`),
        //    garantindo continuidade total até `teto_prefixo + cap_cauda` e margem `8 KiB`
        //    antes dos `240 KiB` finais quando o ring gira.
        let teto_pref_u64 = self.teto_prefixo as u64;
        let offset_cauda = if inicio_stream >= teto_pref_u64 {
            0usize
        } else {
            let distancia = (teto_pref_u64 - inicio_stream) as usize;
            if distancia >= dados.len() {
                return;
            }
            distancia
        };
        let mut resto = &dados[offset_cauda..];
        if resto.is_empty() {
            return;
        }

        let cap_cauda = self.cap_cauda();
        if cap_cauda == 0 {
            self.bytes_descartados_ring = self
                .bytes_descartados_ring
                .saturating_add(resto.len() as u64);
            return;
        }

        // Caminho rápido para pedaços >= cap_cauda: descarta o anterior e copia os últimos `cap_cauda`.
        if resto.len() >= cap_cauda {
            let descartar_antigo = self.cauda.len() as u64;
            let descartar_novo = (resto.len() - cap_cauda) as u64;
            self.bytes_descartados_ring = self
                .bytes_descartados_ring
                .saturating_add(descartar_antigo)
                .saturating_add(descartar_novo);
            if self.cauda.capacity() < cap_cauda {
                self.cauda = Zeroizing::new(Vec::with_capacity(cap_cauda));
            } else {
                self.cauda.clear();
            }
            self.cauda
                .extend_from_slice(&resto[resto.len() - cap_cauda..]);
            self.cauda_pos = 0;
            self.cauda_cheia = true;
            return;
        }

        if !self.cauda_cheia {
            let espaco = cap_cauda - self.cauda.len();
            if resto.len() <= espaco {
                if self.cauda.capacity() < self.cauda.len() + resto.len() {
                    let necessario = self.cauda.len() + resto.len();
                    let cap_alvo = necessario
                        .checked_next_power_of_two()
                        .unwrap_or(cap_cauda)
                        .min(cap_cauda);
                    let atual_len = self.cauda.len();
                    self.cauda.reserve_exact(cap_alvo.saturating_sub(atual_len));
                }
                self.cauda.extend_from_slice(resto);
                if self.cauda.len() == cap_cauda {
                    self.cauda_cheia = true;
                    self.cauda_pos = 0;
                }
                return;
            }
            if self.cauda.capacity() < cap_cauda {
                let atual_len = self.cauda.len();
                self.cauda
                    .reserve_exact(cap_cauda.saturating_sub(atual_len));
            }
            self.cauda.extend_from_slice(&resto[..espaco]);
            self.cauda_cheia = true;
            self.cauda_pos = 0;
            resto = &resto[espaco..];
        }

        // Ring cheio: sobrescreve a partir de `cauda_pos` com wrap-around.
        self.bytes_descartados_ring = self
            .bytes_descartados_ring
            .saturating_add(resto.len() as u64);
        let primeira = resto.len().min(cap_cauda - self.cauda_pos);
        self.cauda[self.cauda_pos..self.cauda_pos + primeira].copy_from_slice(&resto[..primeira]);
        let sobra = resto.len() - primeira;
        if sobra > 0 {
            self.cauda[..sobra].copy_from_slice(&resto[primeira..]);
            self.cauda_pos = sobra;
        } else {
            self.cauda_pos = (self.cauda_pos + primeira) % cap_cauda;
        }
    }

    fn cauda_ordenada(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.cauda.len()));
        if self.cauda_cheia && self.cauda_pos > 0 {
            out.extend_from_slice(&self.cauda[self.cauda_pos..]);
            out.extend_from_slice(&self.cauda[..self.cauda_pos]);
        } else {
            out.extend_from_slice(&self.cauda);
        }
        out
    }

    /// Finaliza aplicando obrigatoriamente o [`RedatorSegredos`] + detecção `M-73` ANTES dos
    /// cortes de fronteira (ALTO #1), garantindo:
    /// - `texto_redigido.len() <= teto_total_bytes()` em UTF-8 válido;
    /// - zero vazamento de segredos ou blocos PEM que cruzem as fronteiras de `16 KiB` ou `240 KiB`;
    /// - marcadores `[SEGREDO_REDIGIDO:...]` nunca partidos no corte.
    pub fn finalizar_redigido(&self, redator: &RedatorSegredos) -> SaidaCapturadaRedigida {
        let teto_total = self.teto_total_bytes();

        // Caso 1: nenhum byte foi descartado do ring (`bytes_totais <= teto_prefixo + cap_cauda`,
        // ex.: até `264 KiB`). Temos 100% do fluxo contíguo — redigimos tudo de uma vez antes
        // de eventual corte para `<= 256 KiB`!
        if self.bytes_descartados_ring == 0 {
            let pref_len = self.prefixo.len().min(self.teto_prefixo);
            let mut bruto = Zeroizing::new(Vec::with_capacity(pref_len + self.cauda.len()));
            bruto.extend_from_slice(&self.prefixo[..pref_len]);
            bruto.extend_from_slice(&self.cauda);
            let (texto_lossy, ponto_pref_utf8) = lossy_com_ponto(&bruto, pref_len);

            let mut rast_pref = RastreadorCorte {
                pos: ponto_pref_utf8,
                lado: LadoCorte::FimPrefixo,
            };
            let red = redator.redigir_interno(texto_lossy.as_str(), Some(&mut rast_pref));
            let sinais_ordenados = ordenar_sinais_m73(red.sinais_texto);

            if red.texto.len() <= teto_total {
                return SaidaCapturadaRedigida {
                    texto_redigido: red.texto,
                    bytes_totais: self.bytes_totais,
                    bytes_omitidos: 0,
                    truncado: false,
                    segredos_redigidos_qtd: red.segredos_redigidos_qtd,
                    sinais_texto: sinais_ordenados,
                };
            }

            let limite_pref = rast_pref
                .pos
                .min(red.texto.len())
                .min(teto_total.saturating_sub(1).max(1));
            let fim_pref = ajustar_fim_fora_de_marcador(&red.texto, limite_pref);
            let pref_fatia = &red.texto[..fim_pref];
            let resto_cauda = &red.texto[fim_pref..];
            let (combinado, omitidos) =
                montar_prefixo_marcador_cauda(pref_fatia, resto_cauda, 0, teto_total);
            return SaidaCapturadaRedigida {
                texto_redigido: combinado,
                bytes_totais: self.bytes_totais,
                bytes_omitidos: omitidos,
                truncado: true,
                segredos_redigidos_qtd: red.segredos_redigidos_qtd,
                sinais_texto: sinais_ordenados,
            };
        }

        // Caso 2: o ring girou (`bytes_descartados_ring > 0`):
        // - `prefixo` tem `[0 .. teto_prefixo + margem_borda)` (`16 KiB + 8 KiB`);
        // - `cauda` tem `[total - (teto_cauda + margem_borda) .. total)` (`8 KiB + 240 KiB`).
        // Redigimos ambas as janelas COMPLETAS com rastreamento exato do corte antes de descartar
        // as margens de 8 KiB!
        let pref_cortado = aparar_fim_utf8_incompleto(&self.prefixo);
        let pref_alvo_bruto = self.teto_prefixo.min(pref_cortado.len());
        let (pref_str, ponto_pref_utf8) = lossy_com_ponto(pref_cortado, pref_alvo_bruto);
        let mut rast_pref = RastreadorCorte {
            pos: ponto_pref_utf8,
            lado: LadoCorte::FimPrefixo,
        };
        let red_pref = redator.redigir_interno(pref_str.as_str(), Some(&mut rast_pref));

        let cauda_ord = self.cauda_ordenada();
        let mut skip_utf8_cauda = 0usize;
        while skip_utf8_cauda < cauda_ord.len() && (cauda_ord[skip_utf8_cauda] & 0xC0) == 0x80 {
            skip_utf8_cauda += 1;
        }
        let cauda_valida = &cauda_ord[skip_utf8_cauda..];
        let margem_cauda_bruta = cauda_valida.len().saturating_sub(self.teto_cauda);
        let (cauda_str, ponto_cauda_utf8) = lossy_com_ponto(cauda_valida, margem_cauda_bruta);
        let mut rast_cauda = RastreadorCorte {
            pos: ponto_cauda_utf8,
            lado: LadoCorte::InicioCauda,
        };
        let red_cauda = redator.redigir_interno(cauda_str.as_str(), Some(&mut rast_cauda));

        let mut sinais_todos = red_pref.sinais_texto;
        sinais_todos.extend(red_cauda.sinais_texto);
        let sinais_ordenados = ordenar_sinais_m73(sinais_todos);
        let segredos_qtd = red_pref
            .segredos_redigidos_qtd
            .saturating_add(red_cauda.segredos_redigidos_qtd);

        // Descarta a margem direita do prefixo já redigido sem partir `[SEGREDO_REDIGIDO:...]`.
        let teto_pref_efetivo = rast_pref
            .pos
            .min(red_pref.texto.len())
            .min(self.teto_prefixo.saturating_add(MAX_MARCA_REDIGIDO_BYTES))
            .min(teto_total / 2);
        let fim_pref = ajustar_fim_fora_de_marcador(&red_pref.texto, teto_pref_efetivo);
        let pref_final = &red_pref.texto[..fim_pref];

        // Descarta integralmente a margem esquerda da cauda já redigida sem partir `[SEGREDO_REDIGIDO:...]`.
        let ini_cauda_raw = rast_cauda.pos.min(red_cauda.texto.len());
        let ini_cauda = ajustar_inicio_fora_de_marcador(&red_cauda.texto, ini_cauda_raw);
        let cauda_pos_margem = &red_cauda.texto[ini_cauda..];

        // Bytes crus omitidos entre o fim do prefixo (`teto_prefixo`) e o início da cauda (`total - teto_cauda`).
        let omitidos_base = self
            .bytes_totais
            .saturating_sub(self.teto_prefixo as u64)
            .saturating_sub(self.teto_cauda as u64);

        let (combinado, omitidos_totais) =
            montar_prefixo_marcador_cauda(pref_final, cauda_pos_margem, omitidos_base, teto_total);

        SaidaCapturadaRedigida {
            texto_redigido: combinado,
            bytes_totais: self.bytes_totais,
            bytes_omitidos: omitidos_totais,
            truncado: true,
            segredos_redigidos_qtd: segredos_qtd,
            sinais_texto: sinais_ordenados,
        }
    }
}

/// Escreve bytes em `dst` decodificando UTF-8 com substituição `U+FFFD` diretamente em
/// `Zeroizing<String>`, sem criar `Cow::Owned(String)` não-zeroizado (BAIXO R2-7).
fn push_utf8_lossy(dst: &mut String, bytes: &[u8]) {
    for chunk in bytes.utf8_chunks() {
        dst.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            dst.push('\u{FFFD}');
        }
    }
}

/// Converte `bytes` para UTF-8 diretamente em `Zeroizing<String>` devolvendo também a posição
/// equivalente no texto UTF-8 correspondente ao índice `ponto_bruto` (sem partir UTF-8 válido).
fn lossy_com_ponto(bytes: &[u8], ponto_bruto: usize) -> (Zeroizing<String>, usize) {
    let mut p = ponto_bruto.min(bytes.len());
    while p < bytes.len() && (bytes[p] & 0xC0) == 0x80 {
        p += 1;
    }
    let mut out = Zeroizing::new(String::with_capacity(bytes.len()));
    push_utf8_lossy(&mut out, &bytes[..p]);
    let ponto_utf8 = out.len();
    push_utf8_lossy(&mut out, &bytes[p..]);
    (out, ponto_utf8)
}

/// Se `corte` cair estritamente dentro de qualquer posição de um marcador `[SEGREDO_REDIGIDO:...]`
/// (inclusive nos primeiros 17 bytes `[S`..`[SEGREDO_REDIGIDO`, MÉDIO R2-2), devolve `(inicio, fim)`
/// completo desse marcador.
fn encontrar_marcador_envolvendo(s: &str, corte: usize) -> Option<(usize, usize)> {
    if corte == 0 || corte >= s.len() {
        return None;
    }
    let mut busca_ini = corte.saturating_sub(MAX_MARCA_REDIGIDO_BYTES);
    while busca_ini < corte && !s.is_char_boundary(busca_ini) {
        busca_ini += 1;
    }
    let rel = s[busca_ini..corte].rfind('[')?;
    let marca_ini = busca_ini + rel;
    if !s[marca_ini..].starts_with(MARCA_PREFIXO_REDIGIDO) {
        return None;
    }
    let fecha_rel = s[marca_ini..].find(']')?;
    if fecha_rel >= MAX_MARCA_REDIGIDO_BYTES {
        return None;
    }
    let marca_fim = marca_ini + fecha_rel + 1;
    if marca_ini < corte && corte < marca_fim {
        Some((marca_ini, marca_fim))
    } else {
        None
    }
}

fn ajustar_fim_fora_de_marcador(s: &str, limite: usize) -> usize {
    let mut fim = limite.min(s.len());
    while fim > 0 && !s.is_char_boundary(fim) {
        fim -= 1;
    }
    if let Some((marca_ini, _)) = encontrar_marcador_envolvendo(s, fim) {
        return marca_ini;
    }
    fim
}

fn ajustar_inicio_fora_de_marcador(s: &str, inicio: usize) -> usize {
    let mut ini = inicio.min(s.len());
    while ini < s.len() && !s.is_char_boundary(ini) {
        ini += 1;
    }
    if let Some((_, marca_fim)) = encontrar_marcador_envolvendo(s, ini) {
        return marca_fim;
    }
    ini
}

fn ordenar_sinais_m73(sinais: Vec<String>) -> Vec<String> {
    let mut sinais_set: BTreeSet<String> = sinais.into_iter().collect();
    let mut ordenados = Vec::with_capacity(sinais_set.len());
    for canon in [
        SINAL_M73_DIRECAO,
        SINAL_M73_LARGURA_ZERO,
        SINAL_M73_CONTROLE,
    ] {
        if sinais_set.remove(canon) {
            ordenados.push(canon.to_owned());
        }
    }
    ordenados
}

fn montar_prefixo_marcador_cauda(
    prefixo: &str,
    cauda: &str,
    omitidos_base: u64,
    teto_total: usize,
) -> (String, u64) {
    let mut omitidos = omitidos_base;
    let mut marcador = format!("\n[... {omitidos} bytes omitidos ...]\n");

    for _ in 0..3 {
        let usado_sem_cauda = prefixo.len().saturating_add(marcador.len());
        let disp_cauda = teto_total.saturating_sub(usado_sem_cauda);
        let corte_bruto = cauda.len().saturating_sub(disp_cauda);
        let corte = ajustar_inicio_fora_de_marcador(cauda, corte_bruto);
        omitidos = omitidos_base.saturating_add(corte as u64);
        marcador = format!("\n[... {omitidos} bytes omitidos ...]\n");
    }

    if prefixo.len().saturating_add(marcador.len()) >= teto_total {
        let (m, _) = truncar_utf8_bytes(&marcador, teto_total);
        return (m.to_owned(), omitidos);
    }

    let restante = teto_total.saturating_sub(prefixo.len() + marcador.len());
    let corte_bruto = cauda.len().saturating_sub(restante);
    let corte_final = ajustar_inicio_fora_de_marcador(cauda, corte_bruto);
    let cauda_final = &cauda[corte_final..];
    let mut combinado = String::with_capacity(prefixo.len() + marcador.len() + cauda_final.len());
    combinado.push_str(prefixo);
    combinado.push_str(&marcador);
    combinado.push_str(cauda_final);
    (combinado, omitidos)
}

/// Remove até 3 bytes finais se formarem início de sequência UTF-8 truncada no corte do prefixo.
fn aparar_fim_utf8_incompleto(bytes: &[u8]) -> &[u8] {
    if bytes.is_empty() {
        return bytes;
    }
    let olhar = bytes.len().min(4);
    let inicio = bytes.len() - olhar;
    for i in (inicio..bytes.len()).rev() {
        let b = bytes[i];
        if (b & 0x80) == 0 {
            return bytes;
        }
        if (b & 0xC0) != 0x80 {
            let esperado = if (b & 0xE0) == 0xC0 {
                2
            } else if (b & 0xF0) == 0xE0 {
                3
            } else if (b & 0xF8) == 0xF0 {
                4
            } else {
                return bytes;
            };
            let disponivel = bytes.len() - i;
            if disponivel < esperado {
                return &bytes[..i];
            }
            return bytes;
        }
    }
    bytes
}
