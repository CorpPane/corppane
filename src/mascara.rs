//! Máscara de segredos (M-38) e sinais de texto (M-73).
//!
//! Antes de gravar ou mandar qualquer texto, o motor troca por
//! `[mascarado:<tipo>]` (contrato, seção 10):
//! 1. os valores exatos das credenciais que ele mesmo entregou a algum
//!    processo (chave de API, credencial de servidor de ferramentas):
//!    `credencial`;
//! 2. o que tem forma de segredo: `forma_de_segredo`.
//!
//! Limite conhecido: um segredo partido entre dois pedaços de texto do
//! agente (`mensagem.pedaco`) não é reconhecido em nenhum dos dois pela
//! forma; o valor exato também não. Está em `entrega-2.md`.

use std::sync::RwLock;

use regex::{Captures, Regex};
use serde_json::Value;

use crate::armazenamento::agora_ms;

pub const MARCA_CREDENCIAL: &str = "[mascarado:credencial]";
pub const MARCA_FORMA: &str = "[mascarado:forma_de_segredo]";

/// Tamanho mínimo de um valor exato a mascarar (evita mascarar palavras).
const MINIMO_VALOR: usize = 8;

/// Quanto uma credencial com validade segue mascarada depois de vencer: cobre relógio fora de hora
/// e texto que chega atrasado.
const FOLGA_VENCIDA_MS: u64 = 10 * 60 * 1000;

/// Um valor exato a mascarar.
struct Valor {
    texto: String,
    /// Hora em que sai da lista; `None` fica até o motor sair.
    ate_ms: Option<u64>,
}

struct Forma {
    re: Regex,
    troca: &'static str,
    /// Se verdadeiro, só mascara o trecho casado se houver ao menos um dígito ASCII
    /// nos primeiros 256 bytes após o prefixo (evita falso positivo em `sk-palavras-...`).
    exige_digito: bool,
}

pub struct Mascara {
    valores: RwLock<Vec<Valor>>,
    formas: Vec<Forma>,
}

impl Default for Mascara {
    fn default() -> Self {
        Self::nova()
    }
}

impl Mascara {
    pub fn nova() -> Self {
        let f_opt = |re: &str, troca: &'static str, exige_digito: bool| Forma {
            re: Regex::new(re).expect("expressão fixa"),
            troca,
            exige_digito,
        };
        let f = |re: &str, troca: &'static str| f_opt(re, troca, false);
        let f_dig = |re: &str, troca: &'static str| f_opt(re, troca, true);
        let formas = vec![
            // Chave privada em PEM (antes de tudo, pode conter qualquer coisa).
            f(
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
                MARCA_FORMA,
            ),
            // Senha em endereço: esquema://usuario:senha@
            f(
                r"(?i)\b([a-z][a-z0-9+.\-]*://[^/\s:@]+):[^@\s/]+@",
                "${1}:[mascarado:forma_de_segredo]@",
            ),
            // Cabeçalho de portador.
            f(
                r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=\-]{8,}",
                "${1} [mascarado:forma_de_segredo]",
            ),
            // JWT.
            f(
                r"\beyJ[A-Za-z0-9_\-]{5,}\.eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}",
                MARCA_FORMA,
            ),
            // Chaves de API de modelos e serviços com prefixo conhecido.
            f(r"\bsk-ant-[A-Za-z0-9_\-]{10,}", MARCA_FORMA),
            f(r"\bsk-or-v1-[A-Za-z0-9]{32,}", MARCA_FORMA),
            f(r"\bsk-(?:proj-|svcacct-)[A-Za-z0-9_\-]{20,}", MARCA_FORMA),
            f_dig(r"\bsk-[A-Za-z0-9_\-]{20,}", MARCA_FORMA),
            // Hospedagem de código, registros de pacote e modelos.
            f(r"\bgh[pousr]_[A-Za-z0-9]{20,}", MARCA_FORMA),
            f(r"\bgithub_pat_[A-Za-z0-9_]{20,}", MARCA_FORMA),
            f(r"\bglpat-[A-Za-z0-9_\-]{20,}", MARCA_FORMA),
            f(r"\bnpm_[A-Za-z0-9]{36,}", MARCA_FORMA),
            f(r"\bhf_[A-Za-z0-9]{30,}", MARCA_FORMA),
            // Nuvem (AWS, Alibaba, Tencent, Google, Cloudflare).
            f(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", MARCA_FORMA),
            f(r"\bLTAI[A-Za-z0-9]{12,20}\b", MARCA_FORMA),
            f(r"\bAKID[A-Za-z0-9]{28,36}\b", MARCA_FORMA),
            f(r"\bAIza[0-9A-Za-z_\-]{35}", MARCA_FORMA),
            f(r"\bcfut_[A-Za-z0-9]{30,}", MARCA_FORMA),
            // Credencial de ferramentas do próprio CorpPane: pela forma também, para a que sair da
            // lista antes de vencer no servidor (relógio do nó adiantado).
            f(r"\bmcf_[A-Za-z0-9_\-]{20,}", MARCA_FORMA),
            // Colaboração, pagamentos, e-mail, IA e bots.
            f(r"\bxox[abprso]-[A-Za-z0-9\-]{10,}", MARCA_FORMA),
            f(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}", MARCA_FORMA),
            f(r"\bwhsec_[0-9A-Za-z]{24,}", MARCA_FORMA),
            f(r"\bgsk_[A-Za-z0-9]{40,}", MARCA_FORMA),
            f(r"\bxai-[A-Za-z0-9]{40,}", MARCA_FORMA),
            f(
                r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}",
                MARCA_FORMA,
            ),
            f(
                r"(^|[^0-9])[0-9]{8,10}:[A-Za-z0-9_\-]{35,}",
                "${1}[mascarado:forma_de_segredo]",
            ),
        ];
        Mascara {
            valores: RwLock::new(Vec::new()),
            formas,
        }
    }

    /// Passa a mascarar o valor exato de uma credencial que o motor entregou.
    pub fn registrar(&self, valor: &str) {
        self.guardar(valor, None, agora_ms());
    }

    /// Como [`Mascara::registrar`], para credencial com validade: vencida, ela não abre mais nada e
    /// sai da lista. Cada texto é procurado uma vez por valor guardado, e a credencial de
    /// ferramentas troca a cada poucos minutos em cada sessão (M-80): sem sair, a lista crescia
    /// com o tempo de vida do motor e encarecia todo evento.
    pub fn registrar_ate(&self, valor: &str, expira_ms: u64) {
        let ate_ms = expira_ms.saturating_add(FOLGA_VENCIDA_MS);
        self.guardar(valor, Some(ate_ms), agora_ms());
    }

    fn guardar(&self, valor: &str, ate_ms: Option<u64>, agora: u64) {
        if valor.len() < MINIMO_VALOR {
            return;
        }
        let mut v = self.valores.write().expect("trava da máscara");
        v.retain(|x| x.ate_ms.is_none_or(|t| t > agora));
        if let Some(x) = v.iter_mut().find(|x| x.texto == valor) {
            // Fica o prazo mais longo; sem prazo ganha.
            x.ate_ms = x.ate_ms.zip(ate_ms).map(|(a, b)| a.max(b));
            return;
        }
        v.push(Valor {
            texto: valor.to_owned(),
            ate_ms,
        });
        // Mais longos primeiro: um valor que contém outro é trocado inteiro.
        v.sort_by_key(|x| std::cmp::Reverse(x.texto.len()));
    }

    /// Mascara um texto. Devolve `None` se nada mudou.
    pub fn texto(&self, s: &str) -> Option<String> {
        let mut atual: Option<String> = None;
        {
            let valores = self.valores.read().expect("trava da máscara");
            for v in valores.iter() {
                let base = atual.as_deref().unwrap_or(s);
                if base.contains(v.texto.as_str()) {
                    atual = Some(base.replace(v.texto.as_str(), MARCA_CREDENCIAL));
                }
            }
        }
        for f in &self.formas {
            let base = atual.as_deref().unwrap_or(s);
            if !f.re.is_match(base) {
                continue;
            }
            if f.exige_digito {
                let mut trocou = false;
                let novo = f.re.replace_all(base, |caps: &Captures| {
                    let m = caps.get(0).map(|x| x.as_str()).unwrap_or_default();
                    if m.as_bytes().iter().take(256).any(u8::is_ascii_digit) {
                        trocou = true;
                        f.troca.to_owned()
                    } else {
                        m.to_owned()
                    }
                });
                if trocou {
                    atual = Some(novo.into_owned());
                }
            } else {
                atual = Some(f.re.replace_all(base, f.troca).into_owned());
            }
        }
        atual
    }

    /// Mascara, no lugar, todo texto de um valor JSON (chaves e valores).
    /// Devolve `true` se algo foi mascarado.
    pub fn valor(&self, v: &mut Value) -> bool {
        match v {
            Value::String(s) => match self.texto(s) {
                Some(n) => {
                    *s = n;
                    true
                }
                None => false,
            },
            Value::Array(a) => a.iter_mut().fold(false, |m, x| self.valor(x) | m),
            Value::Object(o) => {
                let mut mudou = false;
                let chaves: Vec<String> = o.keys().cloned().collect();
                for k in chaves {
                    let mut x = o.remove(&k).expect("chave existe");
                    mudou |= self.valor(&mut x);
                    let k2 = match self.texto(&k) {
                        Some(n) => {
                            mudou = true;
                            n
                        }
                        None => k,
                    };
                    o.insert(k2, x);
                }
                mudou
            }
            _ => false,
        }
    }
}

/// M-73: tipos de caractere sinalizados num texto.
pub fn tipos_de_sinal(s: &str) -> Vec<&'static str> {
    let (mut dir, mut zero, mut ctrl) = (false, false, false);
    for c in s.chars() {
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
        t.push("direcao");
    }
    if zero {
        t.push("largura_zero");
    }
    if ctrl {
        t.push("controle");
    }
    t
}

/// M-73 em texto de terminal (Leo): CRLF, o `\r` sozinho da barra de progresso e um
/// único BOM UTF-8 (`U+FEFF`) no início do texto ou de uma linha não se sinalizam;
/// `U+FEFF` no meio da linha, repetido (`\u{FEFF}\u{FEFF}`) ou outros controles seguem marcados.
pub fn tipos_de_sinal_terminal(s: &str) -> Vec<&'static str> {
    if !s.contains('\r') && !s.contains('\u{FEFF}') {
        return tipos_de_sinal(s);
    }
    let norm = if s.contains('\r') {
        s.replace('\r', "\n")
    } else {
        s.to_owned()
    };
    if !norm.contains('\u{FEFF}') {
        return tipos_de_sinal(&norm);
    }
    let mut limpo = String::with_capacity(norm.len());
    let mut inicio_linha = true;
    for ch in norm.chars() {
        if ch == '\u{FEFF}' && inicio_linha {
            inicio_linha = false;
            continue;
        }
        inicio_linha = ch == '\n';
        limpo.push(ch);
    }
    tipos_de_sinal(&limpo)
}

/// Campo de texto de terminal: `cauda`/`prefixo` de um bloco `saida_comando`.
fn campo_de_terminal(obj: &serde_json::Map<String, Value>, chave: &str) -> bool {
    matches!(chave, "cauda" | "prefixo")
        && obj.get("tipo").and_then(Value::as_str) == Some("saida_comando")
}

fn escapar_ponteiro(k: &str) -> String {
    k.replace('~', "~0").replace('/', "~1")
}

/// M-73: lista `{campo, tipos}` para todo texto de `dados` que tem
/// caracteres de direção, de largura zero ou de controle. Não altera nada.
/// Na saída de comando (`saida_comando`), CRLF conta como quebra de linha.
pub fn sinais(dados: &Value) -> Vec<Value> {
    fn andar(v: &Value, terminal: bool, ponteiro: &mut String, saida: &mut Vec<Value>) {
        match v {
            Value::String(s) => {
                let t = if terminal {
                    tipos_de_sinal_terminal(s)
                } else {
                    tipos_de_sinal(s)
                };
                if !t.is_empty() {
                    saida.push(serde_json::json!({ "campo": ponteiro.clone(), "tipos": t }));
                }
            }
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    let n = ponteiro.len();
                    ponteiro.push_str(&format!("/{i}"));
                    andar(x, false, ponteiro, saida);
                    ponteiro.truncate(n);
                }
            }
            Value::Object(o) => {
                for (k, x) in o {
                    let n = ponteiro.len();
                    ponteiro.push('/');
                    ponteiro.push_str(&escapar_ponteiro(k));
                    andar(x, campo_de_terminal(o, k), ponteiro, saida);
                    ponteiro.truncate(n);
                }
            }
            _ => {}
        }
    }
    let mut saida = Vec::new();
    andar(dados, false, &mut String::new(), &mut saida);
    saida
}

#[cfg(test)]
mod testes {
    use super::*;
    use serde_json::json;

    #[test]
    fn valor_exato_e_formas() {
        let m = Mascara::nova();
        m.registrar("valor-muito-secreto-123");
        assert_eq!(
            m.texto("a valor-muito-secreto-123 b").unwrap(),
            "a [mascarado:credencial] b"
        );
        assert_eq!(m.texto("nada aqui"), None);
        assert_eq!(
            m.texto("chave sk-ant-api03-abcdefghijklmnopqrstuvwxyz")
                .unwrap(),
            "chave [mascarado:forma_de_segredo]"
        );
        // A forma do token de assinatura também (o motor não aceita esse
        // tipo de perfil, P-26, mas um token que apareça no texto é mascarado).
        assert_eq!(
            m.texto("token sk-ant-oat01-abcdefghijklmnopqrstuvwxyz")
                .unwrap(),
            "token [mascarado:forma_de_segredo]"
        );
        assert_eq!(
            m.texto("Authorization: Bearer abcdefgh12345678").unwrap(),
            "Authorization: Bearer [mascarado:forma_de_segredo]"
        );
        assert_eq!(
            m.texto("git clone https://ana:s3nh4@exemplo.com/r.git")
                .unwrap(),
            "git clone https://ana:[mascarado:forma_de_segredo]@exemplo.com/r.git"
        );
        let pem = "x -----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY----- y";
        assert_eq!(m.texto(pem).unwrap(), "x [mascarado:forma_de_segredo] y");
        // Valor curto não é registrado.
        m.registrar("abc");
        assert_eq!(m.texto("abc"), None);
    }

    /// Credencial vencida sai da lista na próxima que entra; a sem prazo e a que ainda vale ficam.
    #[test]
    fn credencial_vencida_sai_da_lista() {
        let m = Mascara::nova();
        let mascara = |t: &str| m.texto(t).as_deref() == Some(MARCA_CREDENCIAL);
        m.guardar("chave-do-perfil", None, 0);
        m.guardar("credencial-velha", Some(1_000), 0);
        m.guardar("credencial-atual", Some(5_000), 0);
        assert!(mascara("credencial-velha"));
        m.guardar("credencial-outra", Some(9_000), 1_000);
        assert!(!mascara("credencial-velha"));
        assert!(mascara("chave-do-perfil") && mascara("credencial-atual"));
        // Registrada de novo: vale o prazo mais longo, e sem prazo fica de vez.
        m.guardar("credencial-atual", Some(2_000), 1_500);
        m.guardar("credencial-extra", Some(9_000), 4_000);
        assert!(mascara("credencial-atual"));
        m.guardar("credencial-atual", None, 4_000);
        m.guardar("credencial-final", Some(99_000), 50_000);
        assert!(mascara("credencial-atual") && !mascara("credencial-extra"));
        // Um dia de trocas numa sessão: a lista não cresce com o tempo.
        for i in 0..288u64 {
            let agora = 100_000 + i * 300_000;
            m.guardar(
                &format!("mcf_credencial-{i}"),
                Some(agora + 1_200_000),
                agora,
            );
        }
        assert!(m.valores.read().unwrap().len() <= 6);
        // Recém-vencida segue mascarada pela folga.
        m.registrar_ate("credencial-recem-vencida", agora_ms() - 1_000);
        m.registrar("outra-chave-de-perfil");
        assert!(mascara("credencial-recem-vencida"));
    }

    #[test]
    fn novas_formas_e_anti_falso_positivo_sk() {
        let m = Mascara::nova();
        // `sk-` sem dígito (identificador comum hifenizado) não é mascarado.
        assert_eq!(
            m.texto("chave sk-identificador-sem-nenhum-digito-aqui"),
            None
        );
        // `sk-` com dígito (ex.: DeepSeek / OpenAI) é mascarado.
        assert_eq!(
            m.texto("chave sk-0123456789abcdef0123456789abcdef")
                .unwrap(),
            "chave [mascarado:forma_de_segredo]"
        );
        // Formatos novos: npm, hf, Stripe, whsec, ASIA, LTAI, AKID, Telegram, SendGrid, CorpPane.
        for caso in [
            format!("npm_{}", "a1B2".repeat(9)),
            format!("hf_{}", "c3D4".repeat(8)),
            format!("sk_live_{}", "9zY8".repeat(5)),
            format!("rk_test_{}", "7xW6".repeat(5)),
            format!("whsec_{}", "5vU4".repeat(7)),
            "ASIA0123456789ABCDEF".to_owned(),
            "LTAI5tAbCdEfGh1234".to_owned(),
            format!("AKID{}", "1a2B".repeat(8)),
            format!("123456789:AAH{}", "x".repeat(32)),
            format!("SG.{}.{}", "a1".repeat(9), "b2".repeat(9)),
            format!("mcf_{}", "a1_-".repeat(10)),
        ] {
            let saida = m.texto(&format!("antes {caso} depois")).expect(&caso);
            assert_eq!(saida, "antes [mascarado:forma_de_segredo] depois", "{caso}");
        }
    }

    #[test]
    fn mascara_em_json() {
        let m = Mascara::nova();
        m.registrar("credencial-exata-xyz");
        let mut v =
            json!({"a": ["ok", "tem credencial-exata-xyz"], "credencial-exata-xyz": 1, "n": 3});
        assert!(m.valor(&mut v));
        assert_eq!(
            v,
            json!({"a": ["ok", "tem [mascarado:credencial]"], "[mascarado:credencial]": 1, "n": 3})
        );
        let mut w = json!({"a": "limpo"});
        assert!(!m.valor(&mut w));
    }

    #[test]
    fn sinais_de_texto() {
        let v = json!({"caminho": "a\u{202E}b", "x": ["ok", "z\u{200B}"], "c": "linha\nnova\ttab", "d": "sino\u{7}"});
        let s = sinais(&v);
        assert!(s.contains(&json!({"campo": "/caminho", "tipos": ["direcao"]})));
        assert!(s.contains(&json!({"campo": "/x/1", "tipos": ["largura_zero"]})));
        assert!(s.contains(&json!({"campo": "/d", "tipos": ["controle"]})));
        assert_eq!(s.len(), 3);
    }

    /// Leo: `printf 'a\r\nb\r\n'` são 2 linhas e a barra de progresso
    /// (`10%\r20%`) também, sem alerta; sino e direção seguem marcados, e CR fora da saída
    /// de comando também.
    #[test]
    fn sinais_crlf_na_saida_de_comando() {
        let bloco = |cauda: &str| json!({"conteudo": [{"tipo": "saida_comando", "cauda": cauda, "total_bytes": 6}]});
        assert!(sinais(&bloco("a\r\nb\r\n")).is_empty());
        assert!(
            sinais(&json!({"conteudo": [{"tipo": "saida_comando", "prefixo": "x\r\ny"}]}))
                .is_empty()
        );
        assert!(sinais(&bloco("10%\r20%\r\n")).is_empty());
        assert_eq!(
            sinais(&bloco("a\u{202E}b\r\n")),
            vec![json!({"campo": "/conteudo/0/cauda", "tipos": ["direcao"]})]
        );
        assert_eq!(
            sinais(&bloco("sino\u{7}\r\n")),
            vec![json!({"campo": "/conteudo/0/cauda", "tipos": ["controle"]})]
        );
        // Outro tipo de bloco, outro campo do bloco e campo fora do conteúdo seguem marcando.
        let v = json!({
            "titulo": "a\r\nb",
            "conteudo": [
                {"tipo": "texto", "cauda": "a\r\nb"},
                {"tipo": "saida_comando", "cauda": "ok\r\n", "rotulo": "a\r\nb"}
            ]
        });
        let s = sinais(&v);
        assert!(s.contains(&json!({"campo": "/titulo", "tipos": ["controle"]})));
        assert!(s.contains(&json!({"campo": "/conteudo/0/cauda", "tipos": ["controle"]})));
        assert!(s.contains(&json!({"campo": "/conteudo/1/rotulo", "tipos": ["controle"]})));
        assert_eq!(s.len(), 3);
        assert_eq!(tipos_de_sinal_terminal("a\r\nb"), Vec::<&str>::new());
        assert_eq!(tipos_de_sinal_terminal("a\rb"), Vec::<&str>::new());
        assert_eq!(tipos_de_sinal_terminal("a\r\u{1b}[2Kb"), vec!["controle"]);
        assert_eq!(
            tipos_de_sinal_terminal("\u{FEFF}# Muse PRO"),
            Vec::<&str>::new()
        );
        assert_eq!(
            tipos_de_sinal_terminal("desc```console\n\u{FEFF}# Muse PRO\n"),
            Vec::<&str>::new()
        );
        assert_eq!(tipos_de_sinal_terminal("a\u{FEFF}b"), vec!["largura_zero"]);
        assert_eq!(
            tipos_de_sinal_terminal("\u{FEFF}\u{FEFF}x"),
            vec!["largura_zero"]
        );
    }
}
