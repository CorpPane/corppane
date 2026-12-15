//! Formatação, limpeza ANSI, compactação de logs, corte UTF-8 fence-safe (CommonMark),
//! mascaramento de segredos e spill privado (`0700`/`0600`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cerca::gravar_arquivo_privado;

static SEQ_SPILL: AtomicU64 = AtomicU64::new(1);

/// Idade máxima de uma saída guardada (por área).
pub const IDADE_MAX_SAIDAS: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);
/// Tamanho total máximo das saídas guardadas de uma área.
pub const TOTAL_MAX_SAIDAS_BYTES: u64 = 64 * 1024 * 1024;

/// Poda a pasta de saídas guardadas de uma área: apaga as mais velhas que `idade_max` e,
/// se o total ainda passar de `total_max`, as mais antigas até caber. Só toca arquivo comum
/// com nome de saída guardada (`saida-<32 hex>.txt`), sem seguir link; `manter` (a que
/// acabou de ser gravada) nunca sai. Devolve quantas apagou.
pub fn podar_saidas(
    pasta: &Path,
    idade_max: std::time::Duration,
    total_max: u64,
    manter: Option<&Path>,
) -> usize {
    let Ok(entradas) = std::fs::read_dir(pasta) else {
        return 0;
    };
    let agora = SystemTime::now();
    let mut vivas: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
    let mut apagadas = 0usize;
    for e in entradas.flatten() {
        let nome = e.file_name();
        if !nome.to_str().is_some_and(crate::cerca::nome_saida_valido) {
            continue;
        }
        let caminho = e.path();
        let Ok(meta) = std::fs::symlink_metadata(&caminho) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let quando = meta.modified().unwrap_or(agora);
        let velha = agora.duration_since(quando).is_ok_and(|d| d > idade_max);
        if velha && Some(caminho.as_path()) != manter {
            if std::fs::remove_file(&caminho).is_ok() {
                apagadas += 1;
            }
            continue;
        }
        vivas.push((quando, meta.len(), caminho));
    }
    let mut total: u64 = vivas.iter().map(|(_, t, _)| *t).sum();
    vivas.sort_by_key(|(quando, _, _)| *quando);
    for (_, tamanho, caminho) in vivas {
        if total <= total_max {
            break;
        }
        if Some(caminho.as_path()) == manter {
            continue;
        }
        if std::fs::remove_file(&caminho).is_ok() {
            total = total.saturating_sub(tamanho);
            apagadas += 1;
        }
    }
    apagadas
}

/// Nome imprevisível de saída guardada: `saida-<32 hex>.txt`. Vem de `/dev/urandom`; sem ele
/// (Windows), de um SHA-256 de hora, contador e pid.
fn nome_saida_aleatorio() -> String {
    use std::io::Read;
    let mut b = [0u8; 16];
    let lido = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok();
    if !lido {
        use sha2::{Digest, Sha256};
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SEQ_SPILL.fetch_add(1, Ordering::Relaxed);
        let h = Sha256::digest(format!("{ns}-{seq}-{}", std::process::id()).as_bytes());
        b.copy_from_slice(&h[..16]);
    }
    let mut s = String::from("saida-");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s.push_str(".txt");
    s
}

/// Resultado do orçamento de saída aplicado a um texto.
#[derive(Debug, Clone)]
pub struct SaidaOrcada {
    pub texto: String,
    pub bytes_brutos: usize,
    pub bytes_entregues: usize,
    pub truncada: bool,
    pub arquivo_spill: Option<PathBuf>,
}

/// Remove sequências de escape ANSI (CSI `ESC[...m`, OSC `ESC]...BEL/ST`) e `\r` sobressalentes.
pub fn limpar_ansi(entrada: &str) -> String {
    let bytes = entrada.as_bytes();
    let mut out = String::with_capacity(entrada.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B {
            if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                // CSI: ESC [ ... byte final 0x40..=0x7E
                i += 2;
                while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b']' {
                // OSC: ESC ] ... BEL (0x07) ou ST (ESC \)
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            // Outro escape de 2 bytes: ESC e o caractere seguinte inteiro, que pode ter vários
            // bytes (caça Lyber 1214: `i += 2` caía no meio dele e o fatiamento entrava em
            // pânico).
            i += 1;
            if let Some(ch) = entrada[i..].chars().next() {
                i += ch.len_utf8();
            }
            continue;
        }
        let Some(ch) = entrada[i..].chars().next() else {
            break;
        };
        if ch != '\r' {
            out.push(ch);
        }
        i += ch.len_utf8();
    }
    out
}

/// Mascara tokens/segredos óbvios em texto livre antes de devolver ao agente ou gravar spill.
pub fn mascarar_segredos_basico(texto: &str) -> String {
    let mut out = texto.to_owned();
    for prefixo in [
        "sk-ant-",
        "sk-proj-",
        "sk-live-",
        "sk_live_",
        "rk_live_",
        "ghp_",
        "gho_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "AIzaSy",
        "AKIA",
    ] {
        out = mascarar_prefixo(&out, prefixo);
    }
    out = mascarar_bearer(&out);
    out
}

fn eh_char_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b'+' | b'=')
}

fn mascarar_prefixo(texto: &str, prefixo: &str) -> String {
    let mut res = String::with_capacity(texto.len());
    let mut pos = 0usize;
    while let Some(rel) = texto[pos..].find(prefixo) {
        let ini = pos + rel;
        res.push_str(&texto[pos..ini]);
        let mut fim = ini + prefixo.len();
        let bytes = texto.as_bytes();
        while fim < bytes.len() && eh_char_token(bytes[fim]) {
            fim += 1;
        }
        if fim - ini >= prefixo.len() + 8 {
            res.push_str("[SEGREDO_MASCARADO]");
        } else {
            res.push_str(&texto[ini..fim]);
        }
        pos = fim;
    }
    res.push_str(&texto[pos..]);
    res
}

fn mascarar_bearer(texto: &str) -> String {
    let lower = texto.to_ascii_lowercase();
    let mut res = String::with_capacity(texto.len());
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("bearer ") {
        let ini = pos + rel;
        res.push_str(&texto[pos..ini + 7]);
        let mut fim = ini + 7;
        let bytes = texto.as_bytes();
        while fim < bytes.len() && eh_char_token(bytes[fim]) {
            fim += 1;
        }
        if fim - (ini + 7) >= 12 {
            res.push_str("[SEGREDO_MASCARADO]");
        } else {
            res.push_str(&texto[ini + 7..fim]);
        }
        pos = fim;
    }
    res.push_str(&texto[pos..]);
    res
}

/// Detecta abertura/fechamento de cerca CommonMark (```` ``` ```` ou `~~~`).
pub fn marcador_cerca(linha: &str) -> Option<(u8, usize)> {
    let sem_esp = linha.trim_start_matches(' ');
    let indent = linha.len() - sem_esp.len();
    if indent > 3 {
        return None;
    }
    let primeiro = *sem_esp.as_bytes().first()?;
    if primeiro != b'`' && primeiro != b'~' {
        return None;
    }
    let qtd = sem_esp.bytes().take_while(|&b| b == primeiro).count();
    if qtd >= 3 {
        Some((primeiro, qtd))
    } else {
        None
    }
}

/// Rastreador de cerca CommonMark para nunca deixar bloco de código aberto após corte.
#[derive(Debug, Default, Clone)]
pub struct RastreadorCerca {
    ativa: Option<(u8, usize)>,
}

impl RastreadorCerca {
    pub fn alimentar_linha(&mut self, linha: &str) -> bool {
        let limpa = linha.trim_end_matches('\r');
        if let Some((fc, flen)) = self.ativa {
            if let Some((c, len)) = marcador_cerca(limpa) {
                let resto = limpa.trim_start_matches(' ')[len..].trim();
                if c == fc && len >= flen && resto.is_empty() {
                    self.ativa = None;
                }
            }
            return true;
        }
        if let Some((c, len)) = marcador_cerca(limpa) {
            if c == b'`' {
                let info = &limpa.trim_start_matches(' ')[len..];
                if info.contains('`') {
                    return false;
                }
            }
            self.ativa = Some((c, len));
            return true;
        }
        false
    }

    pub fn fechamento(&self) -> Option<String> {
        self.ativa
            .map(|(c, len)| std::iter::repeat_n(c as char, len).collect())
    }
}

/// Corta texto em limite estrito de bytes UTF-8 sem quebrar caractere nem deixar cerca aberta.
pub fn cortar_utf8_cerca_segura(texto: &str, max_bytes: usize) -> String {
    if texto.len() <= max_bytes {
        return texto.to_owned();
    }
    if max_bytes == 0 {
        return String::new();
    }
    // Reserva margem para eventual fechamento de cerca (`\n```\n`).
    let reserva_cerca = 8usize.min(max_bytes / 4);
    let alvo = max_bytes.saturating_sub(reserva_cerca);

    let mut fim = alvo.min(texto.len());
    while fim > 0 && !texto.is_char_boundary(fim) {
        fim -= 1;
    }
    // Prefere quebrar em fim de linha se estiver perto (até 256 bytes antes).
    if let Some(nl) = texto[..fim].rfind('\n')
        && fim.saturating_sub(nl) <= 256
        && nl > 0
    {
        fim = nl;
    }

    let mut fatia = texto[..fim].to_owned();
    let mut rast = RastreadorCerca::default();
    for linha in fatia.lines() {
        rast.alimentar_linha(linha);
    }
    if let Some(fecha) = rast.fechamento() {
        let sufixo = format!("\n{fecha}");
        if fatia.len() + sufixo.len() <= max_bytes {
            fatia.push_str(&sufixo);
        } else {
            let mut novo_fim = max_bytes.saturating_sub(sufixo.len()).min(fatia.len());
            while novo_fim > 0 && !fatia.is_char_boundary(novo_fim) {
                novo_fim -= 1;
            }
            fatia.truncate(novo_fim);
            fatia.push_str(&sufixo);
        }
    }
    fatia
}

/// Compactação inteligente de logs de build/teste: dobra linhas repetitivas de sucesso
/// (`test ... ok`, `Compiling`, `PASS`, `✓`) e preserva blocos de erro com contexto.
pub fn compactar_log(texto: &str) -> String {
    let limpo = limpar_ansi(texto);
    let linhas: Vec<&str> = limpo.lines().collect();
    if linhas.len() <= 24 {
        return limpo;
    }

    let mut out: Vec<String> = Vec::new();
    let mut dobradas_ok = 0usize;
    let mut dobradas_build = 0usize;
    let mut erros_detectados = 0usize;

    let flush_dobradas = |out: &mut Vec<String>, ok: &mut usize, build: &mut usize| {
        if *ok > 0 {
            out.push(format!("[... {} linhas de teste ok omitidas ...]", *ok));
            *ok = 0;
        }
        if *build > 0 {
            out.push(format!(
                "[... {} linhas de compilação/download omitidas ...]",
                *build
            ));
            *build = 0;
        }
    };

    for (idx, linha) in linhas.iter().enumerate() {
        let trim = linha.trim();
        let low = trim.to_ascii_lowercase();
        let eh_erro = low.contains("error[")
            || low.starts_with("error:")
            || low.contains("failed")
            || low.contains("panicked at")
            || low.contains("assertion failed")
            || low.starts_with("fail ")
            || low.starts_with("✖");
        if eh_erro {
            erros_detectados += 1;
        }

        let eh_pass = (low.starts_with("test ") && low.ends_with("... ok"))
            || low.starts_with("ok ")
            || low.starts_with("pass ")
            || low.starts_with("passed ")
            || trim.starts_with('✓')
            || (low.contains(" passed") && !eh_erro && !low.contains("test result:"));
        let eh_build = low.starts_with("compiling ")
            || low.starts_with("downloading ")
            || low.starts_with("downloaded ")
            || low.starts_with("checking ")
            || low.starts_with("fresh ");

        if eh_pass {
            if dobradas_build > 0 {
                flush_dobradas(&mut out, &mut dobradas_ok, &mut dobradas_build);
            }
            dobradas_ok += 1;
            continue;
        }
        if eh_build {
            if dobradas_ok > 0 {
                flush_dobradas(&mut out, &mut dobradas_ok, &mut dobradas_build);
            }
            dobradas_build += 1;
            continue;
        }

        // Mantém linha relevante; se for repetição idêntica à anterior, ignora excesso.
        flush_dobradas(&mut out, &mut dobradas_ok, &mut dobradas_build);
        let repetida = out.last().is_some_and(|ant| ant == trim);
        if !repetida || eh_erro || idx + 3 >= linhas.len() {
            out.push((*linha).to_owned());
        }
    }
    flush_dobradas(&mut out, &mut dobradas_ok, &mut dobradas_build);

    if erros_detectados > 0 {
        out.push(format!(
            "[compact: {} linhas brutas -> {} linhas ({} ocorrências de erro preservadas)]",
            linhas.len(),
            out.len(),
            erros_detectados
        ));
    }
    out.join("\n")
}

/// Aplica limpeza ANSI, mascaramento de segredos e orçamento de bytes.
/// Se exceder `max_bytes`, grava a versão completa (já mascarada) em pasta privada `0700`/`0600`
/// e devolve a versão cortada + instrução de leitura por fatia (`slice`).
pub fn aplicar_orcamento_saida(
    texto_bruto: &str,
    max_bytes: usize,
    pasta_spill: &Path,
) -> SaidaOrcada {
    let limpo = limpar_ansi(texto_bruto);
    let mascarado = mascarar_segredos_basico(&limpo);
    let bytes_brutos = mascarado.len();

    if bytes_brutos <= max_bytes {
        return SaidaOrcada {
            texto: mascarado,
            bytes_brutos,
            bytes_entregues: bytes_brutos,
            truncada: false,
            arquivo_spill: None,
        };
    }

    let nome = nome_saida_aleatorio();
    let caminho = pasta_spill.join(&nome);
    let spill_ok = gravar_arquivo_privado(&caminho, mascarado.as_bytes()).is_ok();
    if spill_ok {
        podar_saidas(
            pasta_spill,
            IDADE_MAX_SAIDAS,
            TOTAL_MAX_SAIDAS_BYTES,
            Some(&caminho),
        );
    }

    // Só o identificador vai para o agente (nunca o caminho real da pasta do serviço), e o
    // jeito de ler é o `slice`, que aceita `spill:<nome>` da própria área.
    let rodape = if spill_ok {
        format!(
            "\n\n[saida truncada: {bytes_brutos} B -> teto {max_bytes} B | completo guardado como \
             spill:{nome} (leia por fatia: slice spill:{nome}:1-200)]"
        )
    } else {
        format!(
            "\n\n[saida truncada: {} B -> teto {} B]",
            bytes_brutos, max_bytes
        )
    };

    let corpo_orcamento = max_bytes.saturating_sub(rodape.len());
    let mut cortado = cortar_utf8_cerca_segura(&mascarado, corpo_orcamento);
    if cortado.len() + rodape.len() <= max_bytes {
        cortado.push_str(&rodape);
    }
    let bytes_entregues = cortado.len();

    SaidaOrcada {
        texto: cortado,
        bytes_brutos,
        bytes_entregues,
        truncada: true,
        arquivo_spill: spill_ok.then_some(caminho),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_antes_de_caractere_de_varios_bytes_6339() {
        assert_eq!(limpar_ansi("x\u{1b}é"), "x");
        assert_eq!(limpar_ansi("x\u{1b}éa"), "xa");
        assert_eq!(limpar_ansi("a\u{1b}"), "a");
        assert_eq!(limpar_ansi("\u{1b}[31mvermelho\u{1b}[0m\r\n"), "vermelho\n");
        assert_eq!(limpar_ansi("\u{1b}]0;título\u{7}ok"), "ok");
    }

    #[test]
    fn corta_utf8_fechando_cerca_de_codigo_dentro_do_teto() {
        let mut s = String::from("```rust\n");
        for i in 0..80 {
            s.push_str(&format!("let café_{i} = \"ação\";\n"));
        }
        s.push_str("```\n");
        let cortado = cortar_utf8_cerca_segura(&s, 180);
        assert!(cortado.len() <= 180);
        assert!(cortado.ends_with("```"));
    }

    #[test]
    fn compacta_log_dobrando_pass_e_preservando_erro() {
        let mut log = String::new();
        for i in 0..40 {
            log.push_str(&format!("test modulo::teste_{i} ... ok\n"));
        }
        log.push_str("error[E0308]: mismatched types\n  --> src/lib.rs:10:5\n");
        log.push_str("test result: FAILED. 40 passed; 1 failed\n");
        let comp = compactar_log(&log);
        assert!(comp.contains("40 linhas de teste ok omitidas"));
        assert!(comp.contains("error[E0308]"));
        assert!(comp.len() < log.len());
    }

    #[test]
    fn spill_privado_mascara_segredo_antes_de_gravar() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };
        let texto = format!(
            "Authorization: Bearer tok_super_secreto_1234567890\n{}",
            "linha de log normal\n".repeat(400)
        );
        let r = aplicar_orcamento_saida(&texto, 512, &dir.path().join("spill"));
        assert!(r.truncada);
        assert!(r.bytes_entregues <= 512);
        assert!(!r.texto.contains("tok_super_secreto_1234567890"));
        assert!(r.texto.contains("[SEGREDO_MASCARADO]"));
        if let Some(arq) = r.arquivo_spill {
            let disco = std::fs::read_to_string(&arq).unwrap_or_default();
            assert!(!disco.contains("tok_super_secreto_1234567890"));
        }
    }

    /// Ajuste do parecer: a pasta de saídas guardadas não acumula. Sai o que passou da idade
    /// e, depois, o mais antigo até o total caber; a recém-gravada fica; arquivo com outro
    /// nome e link não são tocados.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn poda_por_idade_e_por_tamanho_total() {
        use std::time::Duration;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        let nome = |i: u8| format!("saida-{i:032x}.txt");
        let gravar = |i: u8, bytes: usize, idade_s: u64| {
            let c = p.join(nome(i));
            std::fs::write(&c, vec![b'x'; bytes]).unwrap();
            let f = std::fs::File::options().write(true).open(&c).unwrap();
            f.set_modified(SystemTime::now() - Duration::from_secs(idade_s))
                .unwrap();
            c
        };
        let velha = gravar(1, 10, 3 * 24 * 3600);
        let antiga = gravar(2, 600, 300);
        let media = gravar(3, 600, 200);
        let nova = gravar(4, 600, 0);
        std::fs::write(p.join("outro.txt"), "fica").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&media, p.join(nome(5))).unwrap();

        // Teto de 1300 B: a velha sai pela idade; das 1800 B restantes sai só a mais antiga.
        let n = podar_saidas(p, Duration::from_secs(24 * 3600), 1300, Some(&nova));
        assert_eq!(n, 2);
        assert!(!velha.exists());
        assert!(!antiga.exists());
        assert!(media.exists());
        assert!(nova.exists());
        assert!(p.join("outro.txt").exists());

        // A recém-gravada nunca sai, nem sozinha acima do teto.
        let n = podar_saidas(p, Duration::from_secs(24 * 3600), 100, Some(&nova));
        assert_eq!(n, 1);
        assert!(!media.exists());
        assert!(nova.exists());
    }

    /// Ajuste do parecer: o rodapé dá só o identificador (`spill:saida-<hex>.txt`), nunca o
    /// caminho real da pasta do serviço.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn rodape_nao_vaza_caminho_e_da_identificador() {
        let dir = tempfile::tempdir().unwrap();
        let pasta = dir.path().join("pasta-secreta-do-servico");
        let r = aplicar_orcamento_saida(&"linha\n".repeat(2000), 512, &pasta);
        assert!(r.truncada);
        assert!(!r.texto.contains("pasta-secreta-do-servico"), "{}", r.texto);
        let arq = r.arquivo_spill.unwrap();
        let nome = arq.file_name().unwrap().to_str().unwrap().to_owned();
        assert!(crate::cerca::nome_saida_valido(&nome), "{nome}");
        assert!(
            r.texto.contains(&format!("slice spill:{nome}:1-200")),
            "{}",
            r.texto
        );
        assert_ne!(nome_saida_aleatorio(), nome_saida_aleatorio());
    }
}
