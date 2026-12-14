//! Extração e validação do pedido voltado à pessoa no fim de uma conversa (porte puro em `std`
//! de `pedido.mjs`, sem regex vulnerável) + **R06** (resolução estruturada de `@slug` secundário
//! mantendo compatibilidade com `colega_do_motivo`).

use std::collections::HashSet;

use nucleo_arquivos_eventos::texto::sem_acento_minusculo;
use serde::{Deserialize, Serialize};

fn corta(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let total = s.chars().count();
    if total <= max_chars {
        return s.to_owned();
    }
    if max_chars == 1 {
        return "…".to_owned();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

/// Remove links markdown `[texto](url) -> texto`, remove `**` e `` ` ``, colapsa espaços.
/// Complexidade estritamente linear `O(N)` mesmo em entradas adversariais.
pub fn sem_marca(t: &str) -> String {
    // 1. Links markdown [label](dest) -> label em complexidade estritamente O(N)
    let mut sem_links = String::with_capacity(t.len());
    let bytes = t.as_bytes();
    let mut sem_fpar = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            // Procura `]` parando em `[` ou `\n` (nenhum byte entre i..j será re-escaneado)
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] != b']' && bytes[j] != b'[' && bytes[j] != b'\n' {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b']' {
                if !sem_fpar && j + 1 < bytes.len() && bytes[j + 1] == b'(' {
                    if let Some(rel_fpar) = t[j + 2..].find(')') {
                        sem_links.push_str(&t[i + 1..j]);
                        i = j + 2 + rel_fpar + 1;
                        continue;
                    }
                    // Não existe nenhum `)` restante na string inteira
                    sem_fpar = true;
                }
                sem_links.push_str(&t[i..=j]);
                i = j + 1;
                continue;
            }
            // Não fechou `]`: emite até `j` (sem incluir um possível `[` em `j`) e avança em O(1) amortizado
            if j < bytes.len() && bytes[j] == b'[' {
                sem_links.push_str(&t[i..j]);
                i = j;
            } else if j < bytes.len() {
                sem_links.push_str(&t[i..=j]);
                i = j + 1;
            } else {
                sem_links.push_str(&t[i..]);
                break;
            }
            continue;
        }
        if let Some(ch) = t[i..].chars().next() {
            sem_links.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    // 2. Remove ** e `
    let sem_bold = sem_links.replace("**", "").replace('`', "");
    sem_bold.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Verifica se a linha começa com marcador de lista (`- `, `* `, `• `, `1. `, `2) `) e devolve o
/// restante após o marcador.
pub fn retirar_marcador_item(linha: &str) -> Option<&str> {
    let mut chars = linha.chars();
    let primeiro = chars.next()?;
    if matches!(primeiro, '-' | '*' | '•') {
        let resto = chars.as_str();
        let sem_esp = resto.trim_start_matches(|c: char| c.is_whitespace());
        if sem_esp.len() < resto.len() {
            return Some(sem_esp);
        }
        return None;
    }
    if primeiro.is_ascii_digit() {
        let mut idx = 1usize;
        let b = linha.as_bytes();
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx < b.len() && matches!(b[idx], b'.' | b')') {
            let apos = &linha[idx + 1..];
            let sem_esp = apos.trim_start_matches(|c: char| c.is_whitespace());
            if sem_esp.len() < apos.len() {
                return Some(sem_esp);
            }
        }
    }
    None
}

pub fn eh_item_lista(linha: &str) -> bool {
    retirar_marcador_item(linha).is_some()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotuloLinha {
    pub rotulo: String,
    pub resto: String,
}

/// Detecta título/rótulo: `## X`, `**X**`, `**X:** resto`, ou frase curta terminada em `:`.
pub fn rotulo_de(l: &str) -> Option<RotuloLinha> {
    // 1. Heading markdown ^#{1,6}\s+(.+)$
    let hashes = l.bytes().take_while(|&b| b == b'#').count();
    if (1..=6).contains(&hashes) {
        let apos = &l[hashes..];
        let trimmed = apos.trim_start();
        if trimmed.len() < apos.len() && !trimmed.is_empty() {
            return Some(RotuloLinha {
                rotulo: trimmed.to_owned(),
                resto: String::new(),
            });
        }
    }
    // 2. **rotulo**:? resto (2..=110 chars sem '*')
    if let Some(apos_ini) = l.strip_prefix("**")
        && let Some(fim) = apos_ini.find("**")
    {
        let rot = &apos_ini[..fim];
        let rot_chars = rot.chars().count();
        if (2..=110).contains(&rot_chars) && !rot.contains('*') {
            let cauda = &apos_ini[fim + 2..];
            let cauda = cauda.strip_prefix(':').unwrap_or(cauda).trim_start();
            return Some(RotuloLinha {
                rotulo: rot.to_owned(),
                resto: cauda.to_owned(),
            });
        }
    }
    // 3. Frase curta (<= 160 chars) não-item terminada em ':'
    if !eh_item_lista(l) && l.chars().count() <= 160 && l.ends_with(':') {
        return Some(RotuloLinha {
            rotulo: l.to_owned(),
            resto: String::new(),
        });
    }
    None
}

/// Coleta os itens ou parágrafos imediatamente abaixo de um título/rótulo na linha `i`.
pub fn abaixo_de(linhas: &[&str], i: usize) -> Vec<String> {
    let mut partes: Vec<String> = Vec::new();
    let mut lista = false;
    let mut cerca = false;
    for &m in linhas.get(i + 1..).unwrap_or(&[]) {
        let t = m.trim();
        if t.starts_with("```") {
            cerca = !cerca;
            continue;
        }
        if t.is_empty() || cerca {
            continue;
        }
        let h = t.bytes().take_while(|&b| b == b'#').count();
        if (1..=6).contains(&h) && t[h..].starts_with(char::is_whitespace) {
            break;
        }
        let item_resto = retirar_marcador_item(t);
        let item = item_resto.is_some();
        if lista && !item {
            break;
        }
        lista |= item;
        partes.push(sem_marca(item_resto.unwrap_or(t)));
        if partes.join(" · ").chars().count() > 320 {
            break;
        }
    }
    partes
}

// ── Helpers de detecção léxica O(N) sem regex ───────────────────────────────────────────────

fn eh_char_palavra(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Verifica se `frase` contém `agulha` respeitando fronteiras de palavra nas extremidades
/// alfanuméricas de `agulha` (ambas já normalizadas em minúsculas sem acento).
fn contem_expressao(frase: &str, agulha: &str) -> bool {
    if agulha.is_empty() {
        return false;
    }
    let ini_palavra = agulha.chars().next().is_some_and(eh_char_palavra);
    let fim_palavra = agulha.chars().last().is_some_and(eh_char_palavra);
    let mut offset = 0usize;
    while let Some(rel) = frase[offset..].find(agulha) {
        let pos = offset + rel;
        let fim = pos + agulha.len();
        let ok_esq = !ini_palavra
            || pos == 0
            || !frase[..pos]
                .chars()
                .next_back()
                .is_some_and(eh_char_palavra);
        let ok_dir = !fim_palavra
            || fim == frase.len()
            || !frase[fim..].chars().next().is_some_and(eh_char_palavra);
        if ok_esq && ok_dir {
            return true;
        }
        if let Some(ch) = frase[pos..].chars().next() {
            offset = pos + ch.len_utf8();
        } else {
            break;
        }
    }
    false
}

fn contem_alguma(frase: &str, lista: &[&str]) -> bool {
    lista.iter().any(|p| contem_expressao(frase, p))
}

fn eh_rotulo_pede(rotulo: &str) -> bool {
    let norm = sem_acento_minusculo(rotulo);
    const TERMOS: &[&str] = &[
        "preciso de ti",
        "precisa de ti",
        "preciso de tu",
        "precisa de tu",
        "preciso de voce",
        "precisa de voce",
        "preciso de voces",
        "precisa de voces",
        "preciso que ti",
        "precisa que ti",
        "preciso que tu",
        "precisa que tu",
        "preciso que voce",
        "precisa que voce",
        "precisa do teu",
        "precisa do seu",
        "precisa da tua",
        "precisa da sua",
        "precisa de teu",
        "precisa de seu",
        "precisa de tua",
        "precisa de sua",
        "falta de ti",
        "falta de voce",
        "depende de ti",
        "depende de voce",
        "tua decisao",
        "sua decisao",
        "tua vez",
        "sua vez",
        "tua resposta",
        "sua resposta",
        "decisao tua",
        "decisao sua",
        "decisoes tuas",
        "decisoes suas",
        "decisao pendente",
        "decisoes pendentes",
        "decisao que",
        "decisoes que",
        "decisao pra",
        "decisao para",
        "decisoes pra",
        "decisoes para",
        "pra decidir",
        "para decidir",
        "pra tu decidir",
        "para tu decidir",
        "pra voce decidir",
        "para voce decidir",
        "falta decidir",
        "falta tu decidir",
        "falta voce decidir",
        "pra seguir",
        "para seguir",
        "pra eu seguir",
        "para eu seguir",
        "o que decid",
        "o que tu decid",
        "falta tu ",
        "falta voce ",
        "contigo",
        "com voce",
        "pendencia tua",
        "pendencia sua",
        "pendencias tuas",
        "pendencias suas",
        "aguardo o teu",
        "aguardo o seu",
        "aguardo a tua",
        "aguardo a sua",
        "aguardo teu",
        "aguardo seu",
        "aguardo tua",
        "aguardo sua",
        "aguardando o teu",
        "aguardando o seu",
        "aguardando a tua",
        "aguardando a sua",
        "aguardando teu",
        "aguardando seu",
        "aguardando tua",
        "aguardando sua",
        "esperando ti",
        "esperando tu",
        "esperando voce",
        "esperando teu",
        "esperando seu",
        "esperando tua",
        "esperando sua",
        "esperando por ti",
        "esperando por tu",
        "esperando por voce",
        "esperando pelo teu",
        "esperando pelo seu",
        "esperando pela tua",
        "esperando pela sua",
        "pede resposta",
        "pedem resposta",
        "pede a resposta",
        "pede tua resposta",
        "pede sua resposta",
        "pede a tua resposta",
        "pede a sua resposta",
    ];
    if contem_alguma(&norm, TERMOS) {
        return true;
    }
    // PEDE_NOME: "Esperando o Leo" / "fica com a Ana" / "ficam com o Leo"
    eh_pede_nome(rotulo)
}

fn eh_pede_nome(rotulo: &str) -> bool {
    let tokens: Vec<&str> = rotulo.split_whitespace().collect();
    for w in tokens.windows(3) {
        let a = sem_acento_minusculo(w[0]);
        let b = sem_acento_minusculo(w[1]);
        let c_limpo = w[2].trim_matches(|ch: char| !ch.is_alphabetic());
        let comeca_maiuscula =
            c_limpo.chars().next().is_some_and(char::is_uppercase) && c_limpo.chars().count() >= 2;
        if comeca_maiuscula {
            if a == "esperando" && (b == "o" || b == "a") {
                return true;
            }
            if (a == "fica" || a == "ficam") && b == "com" {
                // precisa do artigo "o"/"a" antes do nome: checamos janela de 4 abaixo
            }
        }
    }
    for w in tokens.windows(4) {
        let a = sem_acento_minusculo(w[0]);
        let b = sem_acento_minusculo(w[1]);
        let c = sem_acento_minusculo(w[2]);
        let d_limpo = w[3].trim_matches(|ch: char| !ch.is_alphabetic());
        let comeca_maiuscula =
            d_limpo.chars().next().is_some_and(char::is_uppercase) && d_limpo.chars().count() >= 2;
        if comeca_maiuscula && (a == "fica" || a == "ficam") && b == "com" && (c == "o" || c == "a")
        {
            return true;
        }
    }
    false
}

fn eh_nada(junto: &str) -> bool {
    let norm = sem_acento_minusculo(junto.trim());
    let prefixos = [
        "nada",
        "nenhum",
        "nenhuma",
        "nao ha nada",
        "sem pendencia",
        "sem pendencias",
    ];
    for p in prefixos {
        if let Some(resto) = norm.strip_prefix(p) {
            let ok_front = resto.is_empty() || !resto.chars().next().is_some_and(eh_char_palavra);
            let resto_sem_ponto = resto.strip_suffix('.').unwrap_or(resto);
            if ok_front
                && resto_sem_ponto.chars().count() <= 60
                && !resto_sem_ponto.contains('.')
                && !resto_sem_ponto.contains('·')
            {
                return true;
            }
        }
    }
    false
}

fn sem_url(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let lower = s.to_ascii_lowercase();
    let mut i = 0usize;
    while i < s.len() {
        if lower[i..].starts_with("http://") || lower[i..].starts_with("https://") {
            while i < s.len() && !s[i..].chars().next().is_some_and(char::is_whitespace) {
                i += s[i..].chars().next().map_or(1, char::len_utf8);
            }
            out.push(' ');
            continue;
        }
        if let Some(ch) = s[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn sem_codigo_url_citacao(s: &str) -> String {
    // 1. Remove inline code `...`
    let mut sem_code = String::with_capacity(s.len());
    let mut em_code = false;
    for ch in s.chars() {
        if ch == '`' {
            em_code = !em_code;
            sem_code.push(' ');
        } else if !em_code {
            sem_code.push(ch);
        }
    }
    // 2. Remove URLs
    let sem_u = sem_url(&sem_code);
    // 3. Remove citações "Posso apagar?": / “...” ; / «...»,
    let chars: Vec<char> = sem_u.chars().collect();
    let mut out = String::with_capacity(sem_u.len());
    let mut i = 0usize;
    while i < chars.len() {
        if matches!(chars[i], '"' | '“' | '«') {
            let mut j = i + 1;
            let mut achou = None;
            while j < chars.len() && j - i <= 202 && chars[j] != '\n' {
                if matches!(chars[j], '"' | '”' | '»') {
                    if j > i + 1 && chars[j - 1] == '?' {
                        let mut k = j + 1;
                        while k < chars.len() && chars[k].is_whitespace() {
                            k += 1;
                        }
                        if k < chars.len() && matches!(chars[k], ':' | ';' | ',' | ')') {
                            achou = Some(j + 1);
                        }
                    }
                    break;
                }
                j += 1;
            }
            if let Some(novo_i) = achou {
                out.push(' ');
                i = novo_i;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn tem_pergunta(s: &str) -> bool {
    let limpo = sem_codigo_url_citacao(s);
    let chars: Vec<char> = limpo.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if ch == '?' {
            let prox = chars.get(idx + 1).copied();
            if prox.is_none()
                || prox.is_some_and(|c| {
                    c.is_whitespace() || matches!(c, ')' | '"' | '\'' | '”' | '’' | ']')
                })
            {
                return true;
            }
        }
    }
    false
}

fn quebrar_frases(p: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut inicio = 0usize;
    let chars: Vec<(usize, char)> = p.char_indices().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let (pos, ch) = chars[i];
        if matches!(ch, '.' | '!' | '?')
            && let Some(&(prox_pos, prox_ch)) = chars.get(i + 1)
            && prox_ch.is_whitespace()
        {
            let fim_frase = pos + ch.len_utf8();
            let seg = p[inicio..fim_frase].trim();
            if !seg.is_empty() {
                out.push(seg.to_owned());
            }
            let mut k = i + 1;
            while k < chars.len() && chars[k].1.is_whitespace() {
                k += 1;
            }
            inicio = if k < chars.len() { chars[k].0 } else { p.len() };
            i = k;
            let _ = prox_pos;
            continue;
        }
        i += 1;
    }
    if inicio < p.len() {
        let resto = p[inicio..].trim();
        if !resto.is_empty() {
            out.push(resto.to_owned());
        }
    }
    out
}

fn eh_condicional_se(f: &str) -> bool {
    let norm = sem_acento_minusculo(f.trim());
    let sem_e = norm
        .strip_prefix("e ")
        .map(str::trim_start)
        .unwrap_or(&norm);
    contem_prefixo_palavra(sem_e, "se") || contem_prefixo_palavra(sem_e, "caso")
}

fn contem_prefixo_palavra(s: &str, palavra: &str) -> bool {
    s.strip_prefix(palavra)
        .is_some_and(|r| r.is_empty() || !r.chars().next().is_some_and(eh_char_palavra))
}

fn tem_me_diz(f: &str) -> bool {
    let norm = sem_acento_minusculo(f);
    contem_alguma(
        &norm,
        &[
            "me diz",
            "me diga",
            "me avisa",
            "me avise",
            "me responde",
            "me responda",
            "me confirma",
            "me confirme",
        ],
    )
}

fn eh_direto_forte(f: &str) -> bool {
    let norm = sem_acento_minusculo(f);
    if contem_alguma(
        &norm,
        &[
            "depende de ti",
            "depende de voce",
            "fica contigo",
            "ficam contigo",
            "fica pendente contigo",
            "ficam pendentes contigo",
            "fica com voce",
            "ficam com voce",
            "fica pendente com voce",
            "ficam pendentes com voce",
            "salvo se tu",
            "salvo se voce",
            "se concordar",
            "se tu concordar",
            "se voce concordar",
            "se concordares",
            "se tu concordares",
        ],
    ) {
        return true;
    }
    // (sem|espera|esperando|aguarda|aguardando|aguardo) (a|o)? (tua|sua|teu|seu) (decisao|resposta|aprovacao|autorizacao|confirmacao|liberacao|ok)
    const VERBOS_ESP: &[&str] = &[
        "sem",
        "espera",
        "esperando",
        "aguarda",
        "aguardando",
        "aguardo",
    ];
    const POSS: &[&str] = &["tua", "sua", "teu", "seu"];
    const SUBS: &[&str] = &[
        "decisao",
        "resposta",
        "aprovacao",
        "autorizacao",
        "confirmacao",
        "liberacao",
        "ok",
    ];
    for v in VERBOS_ESP {
        for p in POSS {
            for s in SUBS {
                if contem_expressao(&norm, &format!("{v} {p} {s}"))
                    || contem_expressao(&norm, &format!("{v} a {p} {s}"))
                    || contem_expressao(&norm, &format!("{v} o {p} {s}"))
                {
                    return true;
                }
            }
        }
    }
    // (decisao|liberacao|autorizacao|aprovacao) (e|fica|depende) (do|da|com|contigo)
    for sub in ["decisao", "liberacao", "autorizacao", "aprovacao"] {
        for v in ["e", "fica", "depende"] {
            for prep in ["do", "da", "com", "contigo"] {
                if contem_expressao(&norm, &format!("{sub} {v} {prep}")) {
                    return true;
                }
            }
        }
    }
    // (tu|voce) (pode|podes|precisa|precisas|tem que|tens que) (liberar|autorizar|aprovar|rodar|decidir|escolher|responder|colar|gerar|guardar|testar)
    for pron in ["tu", "voce"] {
        for modv in [
            "pode", "podes", "precisa", "precisas", "tem que", "tens que",
        ] {
            for acao in [
                "liberar",
                "autorizar",
                "aprovar",
                "rodar",
                "decidir",
                "escolher",
                "responder",
                "colar",
                "gerar",
                "guardar",
                "testar",
            ] {
                if contem_expressao(&norm, &format!("{pron} {modv} {acao}")) {
                    return true;
                }
            }
        }
    }
    false
}

fn frase_eh_pedido_direto(f: &str) -> bool {
    eh_direto_forte(f) || (tem_me_diz(f) && !eh_condicional_se(f))
}

fn eh_inicio_espera(norm: &str) -> Vec<usize> {
    let mut posicoes = Vec::new();
    for termo in [
        "aguarda",
        "aguardando",
        "aguardo",
        "espera",
        "esperando",
        "pendente",
    ] {
        let mut off = 0usize;
        while let Some(rel) = norm[off..].find(termo) {
            let p = off + rel;
            let fim = p + termo.len();
            let ok_e = p == 0 || !norm[..p].chars().next_back().is_some_and(eh_char_palavra);
            let ok_d =
                fim == norm.len() || !norm[fim..].chars().next().is_some_and(eh_char_palavra);
            if ok_e && ok_d {
                posicoes.push(fim);
            }
            off = fim;
        }
    }
    posicoes
}

fn trecho_ate_pontuacao_max(s: &str, ini: usize, max_chars: usize) -> &str {
    let resto = &s[ini..];
    let mut fim = resto.len();
    for (i, (byte_idx, ch)) in resto.char_indices().enumerate() {
        if i >= max_chars || matches!(ch, '.' | '!' | '?' | '\n') {
            fim = byte_idx;
            break;
        }
    }
    &resto[..fim]
}

/// Verifica se a frase de `espera` está aguardando outro funcionário, sub chat ou revisão
/// cross-model em vez da pessoa (só considera `@slug` presente em `slugs_funcionarios`).
pub fn espera_eh_colega(espera: &str, slugs_funcionarios: Option<&HashSet<String>>) -> bool {
    let txt = espera.trim();
    if txt.is_empty() {
        return false;
    }
    let norm = sem_acento_minusculo(txt);
    let posicoes = eh_inicio_espera(&norm);
    for pos in posicoes {
        let janela = trecho_ate_pontuacao_max(&norm, pos, 140);
        if contem_alguma(
            janela,
            &[
                "revisao cross-model",
                "revisor",
                "colega",
                "subchat",
                "sub chat",
            ],
        ) {
            return true;
        }
        if let Some(slugs) = slugs_funcionarios
            && !slugs.is_empty()
        {
            let bytes = janela.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'@' {
                    let ini = i + 1;
                    let mut fim = ini;
                    while fim < bytes.len()
                        && (bytes[fim].is_ascii_lowercase()
                            || bytes[fim].is_ascii_digit()
                            || bytes[fim] == b'_'
                            || bytes[fim] == b'-')
                    {
                        fim += 1;
                    }
                    let len = fim - ini;
                    if (2..=31).contains(&len)
                        && (bytes[ini].is_ascii_lowercase() || bytes[ini].is_ascii_digit())
                        && let Ok(slug) = std::str::from_utf8(&bytes[ini..fim])
                        && slugs.contains(slug)
                    {
                        return true;
                    }
                    i = fim;
                    continue;
                }
                i += 1;
            }
        }
    }
    false
}

// ── Pendência de aprovação ──────────────────────────────────────────────────

fn tem_acao_aprovacao(norm: &str) -> bool {
    contem_alguma(
        norm,
        &[
            "subir",
            "suba",
            "subida",
            "deploy",
            "agendar",
            "agende",
            "agendamento",
            "publicar",
            "publique",
            "publicacao",
            "postar",
            "poste",
            "postagem",
        ],
    )
}

fn tem_nao_executado_ainda(norm: &str) -> bool {
    const PREFIXOS: &[&str] = &[
        "nada agendad",
        "nada foi agendad",
        "nada esta agendad",
        "nada publicad",
        "nada foi publicad",
        "nada esta publicad",
        "nada postad",
        "nada foi postad",
        "nada esta postad",
        "nada subid",
        "nada foi subid",
        "nada esta subid",
        "ainda nao agend",
        "ainda nao public",
        "ainda nao post",
        "ainda nao subi",
        "ainda nao foi agend",
        "ainda nao foi public",
        "ainda nao foi post",
        "ainda nao foi subid",
        "nao agendei",
        "nao publiquei",
        "nao postei",
        "nao subi",
        "nao foi agendad",
        "nao foi publicad",
        "nao foi postad",
        "nao foi subid",
        "nao foram agendad",
        "nao foram publicad",
        "nao foram postad",
        "nao foram subid",
        "sem deploy",
        "sem agendar",
        "sem publicar",
        "sem postar",
        "sem subir",
    ];
    PREFIXOS.iter().any(|p| norm.contains(p))
}

fn eh_nao_pendencia_aprovacao(norm: &str) -> bool {
    const EXCLUIR: &[&str] = &[
        "nada a declarar",
        "nada a subir",
        "nada a agendar",
        "nada a publicar",
        "nada a postar",
        "nada pra declarar",
        "nada pra subir",
        "nada pra agendar",
        "nada pra publicar",
        "nada pra postar",
        "nada para declarar",
        "nada para subir",
        "nada para agendar",
        "nada para publicar",
        "nada para postar",
        "quis dizer outr",
        "quiser dizer outr",
        "era pra outr",
        "era para outr",
        "se e outra entrega",
        "se e outro branch",
        "se e outro ramo",
        "se e outro app",
        "se e outra coisa",
        "se e outro produto",
        "se for outra entrega",
        "se for outro branch",
        "se for outro ramo",
        "se for outro app",
        "se for outra coisa",
        "se for outro produto",
        "de outra conversa",
        "em outra conversa",
        "na outra conversa",
        "da outra conversa",
        "daquela conversa",
        "na aba subir",
        "antes de subir",
        "antes de agendar",
        "antes de publicar",
        "antes de postar",
        "no proximo deploy",
        "no proximo build",
        "ja subiu",
        "ja subi",
        "ja esta no ar",
        "ja estao no ar",
        "ja foi publicad",
        "ja foi agendad",
        "ja foi postad",
        "ja foi subid",
        "ja foram publicad",
        "ja foram agendad",
        "ja foram postad",
        "ja foram subid",
        "ja publiquei",
        "ja agendei",
        "ja postei",
        "aguardando retorno dele",
        "aguardando retorno dela",
        "aguardando o retorno dele",
        "aguardando o retorno dela",
        "aguardando retorno do",
        "aguardando retorno da",
        "esperando retorno dele",
        "esperando retorno dela",
        "esperando retorno do",
        "esperando retorno da",
    ];
    if EXCLUIR.iter().any(|p| norm.contains(p)) {
        return true;
    }
    // "nao (declarei|tenho|ha|existe|resta|sobrou|ficou|tem) (nenhum|nenhuma|nada|outro|outra|branch|ramo|entrega|post|video)"
    for v in [
        "declarei", "tenho", "ha", "existe", "resta", "sobrou", "ficou", "tem",
    ] {
        for obj in [
            "nenhum", "nenhuma", "nada", "outro", "outra", "branch", "ramo", "entrega", "post",
            "video",
        ] {
            if contem_expressao(norm, &format!("nao {v} {obj}")) {
                return true;
            }
        }
    }
    // "entrega "
    if let Some(pos) = norm.find("entrega") {
        let apos = norm[pos + "entrega".len()..].trim_start();
        if let Some(apos_hash) = apos.strip_prefix('#')
            && apos_hash.bytes().next().is_some_and(|b| b.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

fn bate_espera_aprovacao(clausula_orig: &str) -> bool {
    let norm = sem_acento_minusculo(clausula_orig);
    let gatilhos = [
        "aguarda",
        "aguardando",
        "aguardo",
        "espera",
        "esperando",
        "pendente",
        "falta",
        "faltando",
        "precisa",
        "preciso",
        "precisando",
        "depende",
        "dependendo",
    ];
    let alvos_aprov = [
        "autoriz",
        "aprov",
        "confirm",
        "sinal verde",
        "ordem",
        "decisao",
        "liberacao do",
        "liberacao da",
        "liberacao tua",
        "liberacao sua",
        "liberacao para",
        "liberacao pra",
        "teu ok",
        "seu ok",
        "teu subir",
        "seu subir",
        "teu \"subir",
        "seu \"subir",
    ];
    let acoes_diretas = [
        "subir",
        "agendar",
        "agendamento",
        "publicar",
        "publicacao",
        "postar",
        "postagem",
    ];

    for g in gatilhos {
        let mut off = 0usize;
        while let Some(rel) = norm[off..].find(g) {
            let ini = off + rel;
            let fim = ini + g.len();
            let ok_e = ini == 0 || !norm[..ini].chars().next_back().is_some_and(eh_char_palavra);
            if ok_e {
                let janela = trecho_ate_pontuacao_max(&norm, fim, 160);
                if alvos_aprov.iter().any(|a| janela.contains(a)) || contem_expressao(janela, "ok")
                {
                    return true;
                }
                // Gatilho seguido quase diretamente de acao (com opcionais "so/apenas/pelo/teu/seu/aspas")
                let limpa_dir = janela
                    .trim_start()
                    .trim_start_matches(['"', '\'', '“', '”', '‘', '’']);
                let palavras: Vec<&str> = limpa_dir.split_whitespace().take(6).collect();
                if palavras.iter().any(|w| {
                    let wl = w.trim_matches(|c: char| !c.is_alphanumeric());
                    acoes_diretas.contains(&wl)
                }) {
                    // Checa que antes da ação só houve conectores curtos (não texto arbitrário como "o término para publicar")
                    let prefixo_ok = palavras
                        .iter()
                        .take_while(|w| {
                            let wl = w.trim_matches(|c: char| !c.is_alphanumeric());
                            !acoes_diretas.contains(&wl)
                        })
                        .all(|w| {
                            let wl = w.trim_matches(|c: char| !c.is_alphanumeric());
                            matches!(
                                wl,
                                "de" | "do"
                                    | "da"
                                    | "so"
                                    | "apenas"
                                    | "pelo"
                                    | "pela"
                                    | "o"
                                    | "a"
                                    | "teu"
                                    | "tua"
                                    | "seu"
                                    | "sua"
                                    | "contigo"
                                    | "com"
                                    | "voce"
                                    | "se"
                                    | "tu"
                                    | "quiser"
                                    | "quiseres"
                                    | "ajustar"
                                    | "algo"
                                    | "ou"
                                    | "autorizar"
                                    | "aprovar"
                            )
                        });
                    if prefixo_ok {
                        return true;
                    }
                }
            }
            off = fim;
        }
    }

    // Caso específico: "aguardando apenas se o Leo quiser ... autorizar/agendar/subir/publicar"
    if (norm.contains("aguardando") || norm.contains("aguarda") || norm.contains("esperando"))
        && norm.contains(" quiser")
        && (norm.contains("autoriz") || norm.contains("aprov") || tem_acao_aprovacao(&norm))
    {
        return true;
    }
    false
}

fn bate_convite_aprovacao(norm: &str) -> bool {
    let conds = [
        "se quiser",
        "se tu quiser",
        "se voce quiser",
        "se preferir",
        "se tu preferir",
        "se voce preferir",
        "se topar",
        "se concordar",
        "caso queira",
        "caso prefira",
        "caso aprove",
        "quando quiser",
        "quando aprovar",
    ];
    let avisos = [
        "so avisar",
        "so dizer",
        "so falar",
        "so mandar",
        "so confirmar",
        "me avisa",
        "me avise",
        "me diz",
        "me diga",
        "me fala",
        "me fale",
        "me manda",
        "me mande",
        "me confirma",
        "me confirme",
        "pode avisar",
        "pode dizer",
        "pode mandar",
        "pode agendar",
        "pode publicar",
        "pode postar",
        "pode subir",
        "manda subir",
        "manda agendar",
        "manda publicar",
        "manda postar",
        "diz subir",
        "diz agendar",
    ];
    let acoes = [
        "autoriz",
        "aprov",
        "confirm",
        "que eu suba",
        "que eu agende",
        "que eu publique",
        "que eu poste",
        "suba",
        "agende",
        "publique",
        "poste",
        "subir",
        "agendar",
        "agendamento",
        "publicar",
        "publicacao",
        "postar",
        "postagem",
    ];
    for c in conds {
        if let Some(pos_c) = norm.find(c) {
            let apos_c = &norm[pos_c + c.len()..];
            for a in acoes {
                if let Some(pos_a) = apos_c.find(a) {
                    let apos_a = &apos_c[pos_a + a.len()..];
                    if avisos.iter().any(|av| apos_a.contains(av)) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn bate_comando_aprovacao(norm: &str) -> bool {
    let norm_sem_aspas = norm.replace(['"', '\'', '“', '”', '‘', '’'], "");
    const PADROES: &[&str] = &[
        "basta dizer pode subir",
        "basta dizer pode agendar",
        "basta dizer pode publicar",
        "basta dizer pode postar",
        "basta dizer subir",
        "basta dizer agendar",
        "basta dizer agende",
        "basta dizer publicar",
        "basta dizer publique",
        "basta dizer postar",
        "basta dizer poste",
        "basta mandar subir",
        "basta mandar agendar",
        "basta mandar publicar",
        "basta mandar postar",
        "basta autorizar",
        "basta aprovar",
        "diz subir",
        "diga subir",
        "manda subir",
        "mande subir",
        "diz agendar",
        "manda agendar",
        "diz publicar",
        "manda publicar",
        "so avisar se pode agendar",
        "so avisar se pode publicar",
        "so avisar se pode postar",
        "so avisar se pode subir",
        "so avisar para agendar",
        "so avisar pra agendar",
        "so confirmar para agendar",
        "so confirmar para publicar",
        "so confirmar para subir",
    ];
    PADROES.iter().any(|p| contem_expressao(&norm_sem_aspas, p))
}

fn bate_pergunta_aprovacao(norm: &str) -> bool {
    const INICIOS: &[&str] = &[
        "posso",
        "quer que eu",
        "queres que eu",
        "devo",
        "autoriza",
        "aprova",
        "libera",
        "pode",
        "podemos",
    ];
    const ACOES: &[&str] = &[
        "subir", "suba", "agendar", "agende", "publicar", "publique", "postar", "poste",
    ];
    for ini in INICIOS {
        for ac in ACOES {
            if contem_expressao(norm, &format!("{ini} {ac}"))
                || contem_expressao(norm, &format!("{ini} ja {ac}"))
                || contem_expressao(norm, &format!("{ini} agora {ac}"))
            {
                return true;
            }
        }
    }
    false
}

fn remover_blocos_codigo_cercados(texto: &str) -> String {
    let mut out = String::with_capacity(texto.len());
    let mut rest = texto;
    while let Some(ini) = rest.find("```") {
        out.push_str(&rest[..ini]);
        out.push(' ');
        let apos = &rest[ini + 3..];
        if let Some(fim) = apos.find("```") {
            rest = &apos[fim + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn dividir_paragrafos(texto: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut atual = Vec::new();
    for linha in texto.lines() {
        if linha.trim().is_empty() {
            if !atual.is_empty() {
                out.push(atual.join("\n"));
                atual.clear();
            }
        } else {
            atual.push(linha);
        }
    }
    if !atual.is_empty() {
        out.push(atual.join("\n"));
    }
    out
}

/// Extrai a frase que indica pendência de aprovação da pessoa para subir, agendar ou publicar/postar.
pub fn extrair_pendencia_aprovacao(
    texto: &str,
    slugs_funcionarios: Option<&HashSet<String>>,
) -> Option<String> {
    let bruto = remover_blocos_codigo_cercados(texto);
    let parags = dividir_paragrafos(&bruto);
    let inicio = parags.len().saturating_sub(4);
    for raw in parags[inicio..].iter().rev() {
        let limpo = sem_marca(&sem_url(raw));
        if limpo.is_empty() {
            continue;
        }
        let frases = quebrar_frases(&limpo);
        for i in (0..frases.len()).rev() {
            let f = &frases[i];
            let norm = sem_acento_minusculo(f);
            if eh_nao_pendencia_aprovacao(&norm) || espera_eh_colega(f, slugs_funcionarios) {
                continue;
            }
            let tem_acao = tem_acao_aprovacao(&norm);
            let tem_nao_exec = tem_nao_executado_ainda(&norm);
            if tem_acao || tem_nao_exec {
                let clausulas: Vec<&str> = f
                    .split(';')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                let bate_esp = clausulas.iter().any(|cl| {
                    let cl_n = sem_acento_minusculo(cl);
                    bate_espera_aprovacao(cl) && (tem_acao_aprovacao(&cl_n) || tem_nao_exec)
                });
                let bate = bate_esp
                    || (tem_acao
                        && (bate_convite_aprovacao(&norm)
                            || bate_comando_aprovacao(&norm)
                            || (tem_pergunta(f) && bate_pergunta_aprovacao(&norm))));
                if bate {
                    return Some(corta(f, 300));
                }
            } else if i > 0 && bate_espera_aprovacao(f) {
                let ant = &frases[i - 1];
                let ant_n = sem_acento_minusculo(ant);
                if tem_nao_executado_ainda(&ant_n)
                    && !eh_nao_pendencia_aprovacao(&ant_n)
                    && !espera_eh_colega(ant, slugs_funcionarios)
                {
                    return Some(corta(&format!("{ant} {f}"), 300));
                }
            }
        }
    }
    None
}

/// Extrai numa linha o que o agente pediu à pessoa no fim da resposta (paridade `pedido.mjs`).
pub fn extrair_pedido(texto: &str) -> Option<String> {
    let linhas: Vec<&str> = texto.split('\n').collect();
    for i in (0..linhas.len()).rev() {
        let Some(r) = rotulo_de(linhas[i].trim()) else {
            continue;
        };
        if !eh_rotulo_pede(&r.rotulo) {
            continue;
        }
        let mut partes = Vec::new();
        if !r.resto.is_empty() {
            partes.push(sem_marca(&r.resto));
        }
        partes.extend(abaixo_de(&linhas, i));
        let junto = partes.join(" · ");
        if eh_nada(&junto) {
            return None;
        }
        if !partes.is_empty() {
            return Some(corta(&junto, 300));
        }
    }

    let parags: Vec<String> = dividir_paragrafos(texto)
        .into_iter()
        .filter(|x| !x.trim_start().starts_with("```"))
        .map(|x| x.trim().to_owned())
        .filter(|x| !x.is_empty())
        .collect();
    let ultimos4: Vec<&String> = parags.iter().rev().take(4).collect();

    for raw in ultimos4.iter().take(3) {
        if !tem_pergunta(raw) {
            continue;
        }
        let limpo = sem_marca(raw);
        if limpo.chars().count() <= 300 {
            return Some(limpo);
        }
        let frases = quebrar_frases(&limpo);
        for i in (0..frases.len()).rev() {
            if tem_pergunta(&frases[i]) {
                return Some(corta(&frases[i..].join(" "), 300));
            }
        }
    }

    for raw in &ultimos4 {
        let limpo = sem_marca(raw);
        let frases = quebrar_frases(&limpo);
        for i in (0..frases.len()).rev() {
            if frase_eh_pedido_direto(&frases[i]) {
                return Some(if limpo.chars().count() <= 300 {
                    limpo
                } else {
                    corta(&frases[i..].join(" "), 300)
                });
            }
        }
    }

    extrair_pendencia_aprovacao(texto, None)
}

/// Identifica textos legados que eram apenas fechamento condicional de cortesia
/// ("Se quiser..., me avisa"), sem pergunta nem pedido direto nem pendência de aprovação.
pub fn eh_cortesia_condicional(pede: &str) -> bool {
    let t = sem_marca(pede);
    if t.is_empty() || tem_pergunta(&t) {
        return false;
    }
    if extrair_pendencia_aprovacao(&t, None).is_some() {
        return false;
    }
    let frases = quebrar_frases(&t);
    let tem_cond_me_diz = frases.iter().any(|f| eh_condicional_se(f) && tem_me_diz(f));
    if !tem_cond_me_diz {
        return false;
    }
    !frases.iter().any(|f| frase_eh_pedido_direto(f))
}

// ── R06: colega secundário estruturado + compatibilidade com colegaDoMotivo ─────────────────

fn slug_colega_valido(s: &str) -> Option<String> {
    let limpo = s.trim().trim_start_matches('@').to_ascii_lowercase();
    let b = limpo.as_bytes();
    if !(2..=49).contains(&b.len()) {
        return None;
    }
    if !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) {
        return None;
    }
    if !b[1..]
        .iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
    {
        return None;
    }
    Some(limpo)
}

/// Extrai `@slug` legado da frase `@<slug> é o outro candidato` (compatibilidade com `regras.ts`).
pub fn colega_do_motivo(motivo: &str) -> Option<String> {
    const SUFIXO: &str = " é o outro candidato";
    let pos_suf = motivo.find(SUFIXO)?;
    let antes = &motivo[..pos_suf];
    let pos_at = antes.rfind('@')?;
    let candidato = &antes[pos_at + 1..];
    slug_colega_valido(candidato)
}

/// **R06:** Prioriza o campo estruturado `colega_estruturado` (evitando depender de regex sobre
/// texto livre), caindo para [`colega_do_motivo`] somente em registros legados sem o campo.
pub fn resolver_colega_secundario(
    colega_estruturado: Option<&str>,
    motivo_legado: Option<&str>,
) -> Option<String> {
    if let Some(estr) = colega_estruturado
        && let Some(valido) = slug_colega_valido(estr)
    {
        return Some(valido);
    }
    motivo_legado.and_then(colega_do_motivo)
}
