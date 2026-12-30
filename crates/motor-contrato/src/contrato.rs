//! Contrato de fio entre o motor e o servidor (versão 1).
//!
//! A fonte de verdade é `docs/contrato.schema.json`; o texto está em
//! `docs/contrato.md`. Este módulo traz as listas fechadas (comandos,
//! eventos, códigos de erro) e o envelope das mensagens. Os testes em
//! `tests/contrato_esquema.rs` conferem que as listas daqui e as do esquema
//! são as mesmas.
//!
//! Requisitos: M-7, M-15, M-16, M-30, M-31, M-32.
//! Nesta entrega não há tratamento de comando nem emissão de evento.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Versões do contrato que este motor fala (M-7).
pub const VERSOES_CONTRATO: &[u32] = &[1];
/// Revisão dentro da versão 1 (mudanças compatíveis, seção 11 do contrato).
/// 9 = carga do nó (distribuição), 10 = reservada à multi-instalação, 11 = repasse de chave de API
/// compartilhada (F8).
pub const REVISAO_CONTRATO: u32 = 11;

/// Anexo gravado pelo servidor na pasta da sessão (`sessao.anexo_gravar`, revisão 8). Os tetos
/// valem dos dois lados: o servidor confere antes de mandar e o nó confere ao receber.
/// Pasta, dentro da pasta da sessão, onde o nó guarda os anexos: `<pasta>/.orq-anexos/<sessao>/`.
pub const ANEXO_PASTA: &str = ".orq-anexos";
/// Teto de um arquivo anexado (`100 MiB`).
pub const ANEXO_MAX_ARQUIVO_BYTES: u64 = 100 * 1024 * 1024;
/// Teto de arquivos anexados num pedido.
pub const ANEXO_MAX_POR_PEDIDO: usize = 10;
/// Teto da soma dos arquivos de um pedido (`200 MiB`).
pub const ANEXO_MAX_PEDIDO_BYTES: u64 = 200 * 1024 * 1024;
/// Teto do que uma sessão guarda em anexos (`1 GiB`).
pub const ANEXO_MAX_SESSAO_BYTES: u64 = 1024 * 1024 * 1024;
/// Teto somado dos anexos de todas as sessões abertas de um nó (`10 GiB`), contando o que
/// está gravado e o que está reservado por transferência em andamento.
pub const ANEXO_MAX_NO_BYTES: u64 = 10 * 1024 * 1024 * 1024;
/// Disco livre que tem de sobrar na pasta de trabalho depois do anexo (`1 GiB`): abaixo
/// disso o nó recusa o `inicio`.
pub const ANEXO_RESERVA_LIVRE_BYTES: u64 = 1024 * 1024 * 1024;
/// Teto de uma fatia, em bytes crus (`4 MiB`; em base64 cabe com folga no teto da mensagem).
pub const ANEXO_MAX_FATIA_BYTES: usize = 4 * 1024 * 1024;
/// Teto do nome do arquivo, em caracteres.
pub const ANEXO_MAX_NOME: usize = 120;
/// Transferência parada há mais que isto é apagada (segundos).
pub const ANEXO_PRAZO_PARADA_S: u64 = 600;
/// Anexo mais velho que isto é apagado na varredura (dias).
pub const ANEXO_DIAS: u64 = 30;
/// Teto do nome em bytes: sobra para o prefixo, o sufixo do parcial e o limite de 255 do disco.
pub const ANEXO_MAX_NOME_BYTES: usize = 200;

/// Caractere invisível ou de direção de texto: não entra em nome de anexo.
pub fn anexo_caractere_invisivel(c: char) -> bool {
    matches!(
        c,
        '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// Nome de anexo aceito pelo nó (o servidor saneia com a mesma regra antes de mandar): um
/// componente só, sem barra, sem controle, sem caractere invisível ou de direção, sem ponto na
/// frente, sem espaço nas pontas e dentro do tamanho.
pub fn anexo_nome_valido(nome: &str) -> bool {
    let caracteres = nome.chars().count();
    (1..=ANEXO_MAX_NOME).contains(&caracteres)
        && nome.len() <= ANEXO_MAX_NOME_BYTES
        && !nome.starts_with('.')
        && nome.trim() == nome
        && !nome
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control() || anexo_caractere_invisivel(c))
}

/// Converte um caminho de arquivo em uma URI `file://` válida (RFC 8089 / RFC 3986),
/// aplicando percent-encoding UTF-8 por segmento e preservando `/`.
///
/// Mantém apenas caracteres `unreserved` da RFC 3986 (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`)
/// e o separador `/`; espaços (`%20`), `%` (`%25`), `#` (`%23`), `?` (`%3F`), parênteses
/// (`%28`/`%29`), não-ASCII/acentos em UTF-8 e demais caracteres fora desse conjunto são
/// codificados em `%XX` maiúsculo.
pub fn caminho_para_file_uri(caminho: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity("file://".len() + caminho.len());
    out.push_str("file://");
    for (i, segmento) in caminho.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        for &b in segmento.as_bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                out.push(b as char);
            } else {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0F) as usize] as char);
            }
        }
    }
    out
}

/// Nome do recurso em `no.estado.recursos` de quem aceita `sessao.anexo_gravar`.
pub const RECURSO_ANEXO_GRAVAR: &str = "sessao.anexo_gravar";
/// Nome do recurso em `no.estado.recursos` de quem aceita perfil de repasse e fala `repasse.*`
/// (revisão 11, `docs/contas-compartilhadas.md` §2.9).
pub const RECURSO_REPASSE: &str = "repasse";
/// Nome do recurso em `no.estado.recursos` de quem aceita processamento local de voz no nó
/// (`voz.transcrever`, `voz.falar`, `voz.conferir`).
pub const RECURSO_VOZ_NO: &str = "voz.no";
/// Nome do recurso em `no.estado.recursos` de quem aceita leitura confinada de arquivo da área
/// (`area.arquivo_ler`).
pub const RECURSO_ARQUIVO_LER: &str = "area.arquivo_ler";

/// Teto de bytes crus por fatia em `area.arquivo_ler` (`1 MiB` -> ~`1,33 MiB` base64url).
pub const ARQUIVO_LER_MAX_FATIA_BYTES: usize = 1024 * 1024;
/// Teto do tamanho total de arquivo servido a partir de nó remoto (`100 MiB`).
pub const ARQUIVO_LER_MAX_TOTAL_BYTES: u64 = 100 * 1024 * 1024;
/// Teto de comprimento do caminho relativo em `area.arquivo_ler`.
pub const ARQUIVO_LER_MAX_CAMINHO_BYTES: usize = 1024;

/// Limites do repasse de conta compartilhada de chave de API (revisão 11, §2.9).
/// Teto do corpo do pedido enviado ao fornecedor (`4 MiB`).
pub const REPASSE_MAX_CORPO_PEDIDO_BYTES: usize = 4 * 1024 * 1024;
/// Teto da resposta inteira do fornecedor (`64 MiB`).
pub const REPASSE_MAX_RESPOSTA_BYTES: usize = 64 * 1024 * 1024;
/// Teto de cada parte entregue em `repasse.abrir` ou `repasse.ler` (`256 KiB`).
pub const REPASSE_MAX_PARTE_BYTES: usize = 256 * 1024;
/// Prazo do long-poll de `repasse.ler` (segundos).
pub const REPASSE_LONG_POLL_S: u64 = 25;
/// Prazo de conexão TCP + TLS no fornecedor (segundos).
pub const REPASSE_CONECTAR_S: u64 = 10;
/// Prazo até o primeiro byte da resposta do fornecedor (segundos).
pub const REPASSE_PRIMEIRO_BYTE_S: u64 = 120;
/// Prazo máximo sem dados entre partes (segundos).
pub const REPASSE_ENTRE_PARTES_S: u64 = 120;
/// Prazo máximo de uma chamada de repasse inteira (segundos: 15 min).
pub const REPASSE_CHAMADA_INTEIRA_S: u64 = 15 * 60;
/// Máximo de repasses simultâneos por sessão.
pub const REPASSE_MAX_POR_SESSAO: usize = 4;
/// Máximo de repasses simultâneos por concessão.
pub const REPASSE_MAX_POR_CONCESSAO: usize = 16;
/// Taxa máxima por pessoa e conta (chamadas por minuto).
pub const REPASSE_TAXA_POR_MINUTO: u32 = 120;
/// Chave fictícia fixa gravada na variável de ambiente do agente num perfil de repasse.
pub const REPASSE_CHAVE_FICTICIA: &str = "repasse";

/// Valida `id_repasse` (revisão 11): 16 a 32 caracteres em `[A-Za-z0-9_-]`.
pub fn id_repasse_valido(id: &str) -> bool {
    (16..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Prazo mínimo e máximo (em segundos) de um fluxo de login conduzido (`EP10-02`, `C10-13.1`).
pub const PRAZO_LOGIN_MIN_S: u64 = 120;
pub const PRAZO_LOGIN_MAX_S: u64 = 900;
/// Máximo de tentativas de código colado por fluxo de login (`EP10-02`, `C10-13.4`).
pub const MAX_TENTATIVAS_CODIGO_LOGIN: u8 = 3;
/// Teto de bytes de um código colado em trânsito (`EP10-02`, `C10-26.2`).
pub const TETO_CODIGO_LOGIN_BYTES: usize = 2048;
/// Teto de bytes de uma chave de API em trânsito (`EP10-05`, `C10-10.1`).
pub const TETO_SEGREDO_AGENTE_BYTES: usize = 8192;
/// Máximo de interfaces de rede relatadas em `no.estado.rede` (`EP11-06`, `C11-35.1`).
pub const TETO_INTERFACES_REDE: usize = 16;

/// Tetos e validação de imagens em `revisor.perguntar` (e `POST /api/v1/script/texto`).
/// Os mesmos tetos valem dos dois lados: o serviço confere antes de mandar e o nó confere ao receber.
/// Máximo de imagens por pedido.
pub const REVISOR_MAX_IMAGENS: usize = 5;
/// Teto de bytes crus por imagem (`3 MiB`: em base64 vira `4 MiB`, dentro do limite de `5 MiB`
/// das APIs de visão e com folga no quadro de `16 MiB` do canal).
pub const REVISOR_MAX_IMAGEM_BYTES: usize = 3 * 1024 * 1024;
/// Teto da soma dos bytes crus das imagens de um pedido (`8 MiB`: ~`10,67 MiB` em base64,
/// cabe no quadro de `16 MiB` do canal mesmo com o texto máximo).
pub const REVISOR_MAX_IMAGENS_TOTAL_BYTES: usize = 8 * 1024 * 1024;
/// Teto da string base64 padrão de uma imagem (para recusar antes de decodificar).
pub const REVISOR_MAX_IMAGEM_B64_BYTES: usize = REVISOR_MAX_IMAGEM_BYTES.div_ceil(3) * 4;
/// Lista fechada dos tipos MIME de imagem aceitos em `revisor.perguntar`.
pub const REVISOR_MIMES_IMAGEM: &[&str] = &["image/png", "image/jpeg", "image/webp", "image/gif"];

/// Uma imagem conferida para `revisor.perguntar`: nunca caminho de arquivo; sempre tipo
/// confirmado pelos primeiros bytes + bytes em base64 padrão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImagemRevisor {
    pub mime: String,
    pub dados_b64: String,
}

/// Erro de validação das imagens de `revisor.perguntar` / `POST /api/v1/script/texto`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErroImagemRevisor {
    QuantidadeExcedida {
        max: usize,
    },
    Base64Vazio {
        indice: usize,
    },
    Base64Invalido {
        indice: usize,
    },
    ImagemGrandeDemais {
        indice: usize,
        max_bytes: usize,
    },
    TotalGrandeDemais {
        max_bytes: usize,
    },
    TipoNaoAceito {
        indice: usize,
    },
    TipoDivergente {
        indice: usize,
        declarado: String,
        detectado: &'static str,
    },
}

impl std::fmt::Display for ErroImagemRevisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::QuantidadeExcedida { max } => {
                write!(f, "imagens aceita no máximo {max} itens por pedido.")
            }
            Self::Base64Vazio { indice } => {
                write!(f, "imagem #{}: dados_b64 não pode ser vazio.", indice + 1)
            }
            Self::Base64Invalido { indice } => write!(
                f,
                "imagem #{}: dados_b64 deve ser base64 padrão válido (sem prefixo data:).",
                indice + 1
            ),
            Self::ImagemGrandeDemais { indice, max_bytes } => write!(
                f,
                "imagem #{}: passa do teto de {max_bytes} bytes.",
                indice + 1
            ),
            Self::TotalGrandeDemais { max_bytes } => {
                write!(f, "soma das imagens passa do teto de {max_bytes} bytes.")
            }
            Self::TipoNaoAceito { indice } => write!(
                f,
                "imagem #{}: tipo não aceito pelos primeiros bytes (aceitos: PNG, JPEG, WebP ou GIF).",
                indice + 1
            ),
            Self::TipoDivergente {
                indice,
                declarado,
                detectado,
            } => write!(
                f,
                "imagem #{}: mime declarado '{declarado}' não confere com os primeiros bytes ({detectado}).",
                indice + 1
            ),
        }
    }
}

impl std::error::Error for ErroImagemRevisor {}

/// Detecta o tipo MIME real pelos primeiros bytes (lista fechada: PNG, JPEG, WebP, GIF).
pub fn detectar_mime_imagem(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        Some("image/png")
    } else if bytes.len() >= 3 && &bytes[..3] == b"\xFF\xD8\xFF" {
        Some("image/jpeg")
    } else if bytes.len() >= 6 && (&bytes[..6] == b"GIF87a" || &bytes[..6] == b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

/// Confere lista de `(mime_opcional, dados_b64)` contra os tetos e primeiros bytes, devolvendo
/// as imagens normalizadas com o MIME real detectado.
pub fn validar_imagens_revisor<'a>(
    itens: impl IntoIterator<Item = (Option<&'a str>, &'a str)>,
) -> Result<Vec<ImagemRevisor>, ErroImagemRevisor> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    let mut saida = Vec::new();
    let mut total_bytes: usize = 0;

    for (indice, (mime_decl, dados_b64)) in itens.into_iter().enumerate() {
        if indice >= REVISOR_MAX_IMAGENS {
            return Err(ErroImagemRevisor::QuantidadeExcedida {
                max: REVISOR_MAX_IMAGENS,
            });
        }
        if dados_b64.is_empty() {
            return Err(ErroImagemRevisor::Base64Vazio { indice });
        }
        if dados_b64.len() > REVISOR_MAX_IMAGEM_B64_BYTES {
            return Err(ErroImagemRevisor::ImagemGrandeDemais {
                indice,
                max_bytes: REVISOR_MAX_IMAGEM_BYTES,
            });
        }
        let bytes = STANDARD
            .decode(dados_b64)
            .map_err(|_| ErroImagemRevisor::Base64Invalido { indice })?;
        if bytes.is_empty() {
            return Err(ErroImagemRevisor::Base64Vazio { indice });
        }
        if bytes.len() > REVISOR_MAX_IMAGEM_BYTES {
            return Err(ErroImagemRevisor::ImagemGrandeDemais {
                indice,
                max_bytes: REVISOR_MAX_IMAGEM_BYTES,
            });
        }
        total_bytes = total_bytes.saturating_add(bytes.len());
        if total_bytes > REVISOR_MAX_IMAGENS_TOTAL_BYTES {
            return Err(ErroImagemRevisor::TotalGrandeDemais {
                max_bytes: REVISOR_MAX_IMAGENS_TOTAL_BYTES,
            });
        }
        let Some(detectado) = detectar_mime_imagem(&bytes) else {
            return Err(ErroImagemRevisor::TipoNaoAceito { indice });
        };
        if let Some(decl) = mime_decl {
            let norm = decl.trim().to_ascii_lowercase();
            let seguro = !norm.is_empty()
                && !norm.chars().any(|c| c.is_control() || c == ';')
                && REVISOR_MIMES_IMAGEM.contains(&norm.as_str());
            if !seguro || norm != detectado {
                let limpo: String = decl.chars().filter(|c| !c.is_control()).take(64).collect();
                return Err(ErroImagemRevisor::TipoDivergente {
                    indice,
                    declarado: limpo,
                    detectado,
                });
            }
        }
        saida.push(ImagemRevisor {
            mime: detectado.to_owned(),
            dados_b64: dados_b64.to_owned(),
        });
    }
    Ok(saida)
}

/// Tipo de perfil de credencial (`M-40`, `EP10-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoCredencial {
    ChaveApi,
    LoginNoAgente,
    SemCredencial,
}

impl TipoCredencial {
    pub fn nome(self) -> &'static str {
        match self {
            TipoCredencial::ChaveApi => "chave_api",
            TipoCredencial::LoginNoAgente => "login_no_agente",
            TipoCredencial::SemCredencial => "sem_credencial",
        }
    }

    pub fn de_str(s: &str) -> Option<Self> {
        match s {
            "chave_api" => Some(TipoCredencial::ChaveApi),
            "login_no_agente" => Some(TipoCredencial::LoginNoAgente),
            "sem_credencial" => Some(TipoCredencial::SemCredencial),
            _ => None,
        }
    }
}

/// Lista fechada dos nomes de `TipoCredencial` (`EP10-01`).
pub const TIPOS_CREDENCIAL: &[&str] = &["chave_api", "login_no_agente", "sem_credencial"];

/// Forma de login oficial do fornecedor conduzida pelo nó (`EP10-02`, `C10-12.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormaLogin {
    LinkCodigoColado,
    CodigoDispositivo,
    TerminalDaPessoa,
}

impl FormaLogin {
    pub fn nome(self) -> &'static str {
        match self {
            FormaLogin::LinkCodigoColado => "link_codigo_colado",
            FormaLogin::CodigoDispositivo => "codigo_dispositivo",
            FormaLogin::TerminalDaPessoa => "terminal_da_pessoa",
        }
    }

    pub fn de_str(s: &str) -> Option<Self> {
        match s {
            "link_codigo_colado" => Some(FormaLogin::LinkCodigoColado),
            "codigo_dispositivo" => Some(FormaLogin::CodigoDispositivo),
            "terminal_da_pessoa" => Some(FormaLogin::TerminalDaPessoa),
            _ => None,
        }
    }
}

/// Lista fechada das formas de login no contrato (`EP10-02`).
pub const FORMAS_LOGIN: &[&str] = &[
    "link_codigo_colado",
    "codigo_dispositivo",
    "terminal_da_pessoa",
];

/// Estados emitidos pelo nó no evento `perfil.login` (`EP10-02`, `C10-26.2`).
pub const ESTADOS_EVENTO_PERFIL_LOGIN: &[&str] = &[
    "aguardando_pessoa",
    "verificando",
    "conferindo",
    "terminou_ok",
    "terminou_erro",
];

/// Estados devolvidos por `perfil.login_ver` (`EP10-02`, `C10-26.2`).
pub const ESTADOS_PERFIL_LOGIN_VER: &[&str] = &[
    "preparando",
    "aguardando_pessoa",
    "verificando",
    "conferindo",
    "terminou_ok",
    "terminou_erro",
];

/// Finalidade do pedido `credencial_agente.obter` (`EP10-05`, `C10-26.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalidadeCredencialAgente {
    Sessao,
    Conferir,
}

/// Contadores de uma interface de rede relatados em `no.estado.rede` (`EP11-06`, `C11-35.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceRede {
    pub nome: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rota_padrao: bool,
}

/// Bloco opcional `rede` de `no.estado` (`EP11-06`, `C11-35.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedeNo {
    pub lido_em: String,
    pub interfaces: Vec<InterfaceRede>,
}

/// Revisão 9: motivos fechados de `no.estado.carga.motivo` (vazio = não saturado).
pub const MOTIVOS_CARGA: &[&str] = &[
    "",
    "teto_sessoes",
    "teto_memoria",
    "memoria_host",
    "disco",
    "fila",
];

/// Tetos da política repetidos em `no.estado.carga.tetos` (revisão 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TetosCarga {
    pub sessoes_acordadas: u32,
    pub memoria_no_mb: u64,
}

/// Bloco opcional `carga` de `no.estado` (revisão 9, `docs/distribuicao-entre-nos.md`).
/// Campo que o nó não leu fica ausente (`None`), nunca zero.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct CargaNo {
    pub lido_em: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carga_1m: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_disponivel_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ram_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psi_cpu_some10: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psi_mem_some10: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disco_total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disco_livre_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disco_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rede_rx_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rede_tx_bps: Option<u64>,
    pub fila_local: u32,
    pub tetos: TetosCarga,
    pub saturado: bool,
    #[serde(default)]
    pub motivo: String,
}

/// Normaliza o rótulo de identidade informado pelo agente antes de calcular a impressão (`C10-05.5`).
pub fn normalizar_rotulo_identidade(rotulo: &str) -> String {
    rotulo.trim().to_lowercase()
}

/// `EP10-18`: descarta de `conta.estado.plano` qualquer valor vazio ou que contenha `@`.
pub fn sanitizar_plano_conta(plano: &str) -> Option<&str> {
    let limpo = plano.trim();
    if limpo.is_empty() || limpo.contains('@') {
        None
    } else {
        Some(limpo)
    }
}

/// Teto duro do lease de trabalho em 2º plano (CONV-88): 6 horas = 21.600 s.
pub const TETO_SEGUNDO_PLANO_SEGS: u64 = 6 * 3600;

/// Teto padrão de caracteres de resposta em texto livre de formulário (CONV-50).
pub const TETO_TEXTO_PERGUNTA_CHARS: usize = 4096;

/// CONV-50: tetos da definição de uma pergunta estruturada (em caracteres,
/// salvo o identificador, em bytes ASCII). O que passa deles é recusado.
pub const TETO_ID_PERGUNTA_BYTES: usize = 128;
pub const TETO_TITULO_PERGUNTA_CHARS: usize = 512;
pub const TETO_DESCRICAO_PERGUNTA_CHARS: usize = 4096;
pub const TETO_OPCOES_PERGUNTA: usize = 64;
pub const TETO_ID_OPCAO_BYTES: usize = 128;
pub const TETO_ROTULO_OPCAO_CHARS: usize = 256;
pub const TETO_DESCRICAO_OPCAO_CHARS: usize = 1024;

/// Prioridade de envio de um pedido em `sessao.enviar` (CONV-16, 17).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrioridadeEnvio {
    /// Entra no fim da fila (padrão, compatível com rev 4).
    #[default]
    Normal,
    /// Entra na frente dos pendentes sem interromper o turno atual.
    FurarFila,
    /// Injeta no turno ativo sem cancelar (fallback limpo para `furar_fila` se o agente não suportar).
    EntrarJa,
}

impl PrioridadeEnvio {
    pub fn nome(self) -> &'static str {
        match self {
            PrioridadeEnvio::Normal => "normal",
            PrioridadeEnvio::FurarFila => "furar_fila",
            PrioridadeEnvio::EntrarJa => "entrar_ja",
        }
    }

    pub fn de_str(s: &str) -> Option<Self> {
        match s {
            "normal" => Some(PrioridadeEnvio::Normal),
            "furar_fila" => Some(PrioridadeEnvio::FurarFila),
            "entrar_ja" => Some(PrioridadeEnvio::EntrarJa),
            _ => None,
        }
    }

    pub fn eh_prioritaria(self) -> bool {
        matches!(self, PrioridadeEnvio::FurarFila | PrioridadeEnvio::EntrarJa)
    }
}

/// Tipo de pergunta estruturada de formulário (CONV-50, distinta de `permissao.pedida`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoPergunta {
    EscolhaUnica,
    EscolhaMultipla,
    TextoLivre,
}

/// Opção de uma pergunta estruturada de formulário (CONV-50).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpcaoPergunta {
    pub id: String,
    pub rotulo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descricao: Option<String>,
}

/// Definição de pergunta estruturada de formulário (`pergunta.pedida`, CONV-50).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerguntaFormulario {
    pub pergunta: String,
    pub titulo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descricao: Option<String>,
    pub tipo: TipoPergunta,
    #[serde(default)]
    pub opcoes: Vec<OpcaoPergunta>,
    #[serde(default = "verdade_padrao")]
    pub obrigatoria: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub texto_livre_max_chars: Option<usize>,
}

fn verdade_padrao() -> bool {
    true
}

impl PerguntaFormulario {
    /// Valida estruturalmente a definição antes de publicar `pergunta.pedida`.
    ///
    /// Tetos: identificador, título, descrição, número de opções e, em cada
    /// opção, identificador, rótulo e descrição. Texto livre não leva opções
    /// (senão elas passariam sem conferência nenhuma).
    pub fn validar_definicao(&self) -> Result<(), String> {
        if self.pergunta.is_empty()
            || self.pergunta.len() > TETO_ID_PERGUNTA_BYTES
            || !self
                .pergunta
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        {
            return Err("identificador da pergunta inválido".into());
        }
        if self.titulo.trim().is_empty() || self.titulo.chars().count() > TETO_TITULO_PERGUNTA_CHARS
        {
            return Err("título da pergunta inválido".into());
        }
        if self
            .descricao
            .as_ref()
            .is_some_and(|d| d.chars().count() > TETO_DESCRICAO_PERGUNTA_CHARS)
        {
            return Err(format!(
                "descrição da pergunta acima de {TETO_DESCRICAO_PERGUNTA_CHARS} caracteres"
            ));
        }
        match self.tipo {
            TipoPergunta::EscolhaUnica | TipoPergunta::EscolhaMultipla => {
                if self.opcoes.is_empty() || self.opcoes.len() > TETO_OPCOES_PERGUNTA {
                    return Err(format!(
                        "pergunta de escolha exige entre 1 e {TETO_OPCOES_PERGUNTA} opções"
                    ));
                }
                let mut vistos = std::collections::HashSet::with_capacity(self.opcoes.len());
                for o in &self.opcoes {
                    if o.id.trim().is_empty()
                        || o.id.len() > TETO_ID_OPCAO_BYTES
                        || o.rotulo.trim().is_empty()
                    {
                        return Err("opção com id ou rótulo inválido".into());
                    }
                    if o.rotulo.chars().count() > TETO_ROTULO_OPCAO_CHARS {
                        return Err(format!(
                            "rótulo de opção acima de {TETO_ROTULO_OPCAO_CHARS} caracteres"
                        ));
                    }
                    if o.descricao
                        .as_ref()
                        .is_some_and(|d| d.chars().count() > TETO_DESCRICAO_OPCAO_CHARS)
                    {
                        return Err(format!(
                            "descrição de opção acima de {TETO_DESCRICAO_OPCAO_CHARS} caracteres"
                        ));
                    }
                    if !vistos.insert(o.id.as_str()) {
                        return Err(format!("opção duplicada: {}", o.id));
                    }
                }
            }
            TipoPergunta::TextoLivre => {
                if !self.opcoes.is_empty() {
                    return Err("pergunta de texto livre não leva opções".into());
                }
                if let Some(m) = self.texto_livre_max_chars
                    && (m == 0 || m > 65_536)
                {
                    return Err("limite de caracteres do texto livre fora de 1..=65536".into());
                }
            }
        }
        Ok(())
    }
}

/// Resposta submetida em `pergunta.responder` (CONV-50).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RespostaPergunta {
    #[serde(default)]
    pub opcoes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub texto: Option<String>,
}

impl RespostaPergunta {
    /// Validação estrita da resposta contra a definição da pergunta.
    pub fn validar(&self, def: &PerguntaFormulario) -> Result<(), String> {
        match def.tipo {
            TipoPergunta::EscolhaUnica => {
                if self.texto.as_ref().is_some_and(|t| !t.is_empty()) {
                    return Err("escolha única não aceita texto livre".into());
                }
                if self.opcoes.is_empty() {
                    if def.obrigatoria {
                        return Err("escolha única obrigatória exige 1 opção".into());
                    }
                    return Ok(());
                }
                if self.opcoes.len() != 1 {
                    return Err("escolha única aceita exatamente 1 opção".into());
                }
                let esc = &self.opcoes[0];
                if !def.opcoes.iter().any(|o| o.id == *esc) {
                    return Err(format!("opção desconhecida: {esc}"));
                }
                Ok(())
            }
            TipoPergunta::EscolhaMultipla => {
                if self.texto.as_ref().is_some_and(|t| !t.is_empty()) {
                    return Err("escolha múltipla não aceita texto livre".into());
                }
                if self.opcoes.is_empty() {
                    if def.obrigatoria {
                        return Err("escolha múltipla obrigatória exige ao menos 1 opção".into());
                    }
                    return Ok(());
                }
                let mut vistos = std::collections::HashSet::with_capacity(self.opcoes.len());
                for esc in &self.opcoes {
                    if !vistos.insert(esc.as_str()) {
                        return Err(format!("opção repetida na resposta: {esc}"));
                    }
                    if !def.opcoes.iter().any(|o| o.id == *esc) {
                        return Err(format!("opção desconhecida: {esc}"));
                    }
                }
                Ok(())
            }
            TipoPergunta::TextoLivre => {
                if !self.opcoes.is_empty() {
                    return Err("texto livre não aceita lista de opções".into());
                }
                let t = self.texto.as_deref().unwrap_or_default();
                if def.obrigatoria && t.trim().is_empty() {
                    return Err("texto livre obrigatório não pode estar vazio".into());
                }
                let max = def
                    .texto_livre_max_chars
                    .unwrap_or(TETO_TEXTO_PERGUNTA_CHARS);
                if t.chars().count() > max {
                    return Err(format!("texto livre excede o teto de {max} caracteres"));
                }
                Ok(())
            }
        }
    }
}

/// Lease de trabalho em 2º plano de uma sessão (CONV-88, teto duro 6 h).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EstadoSegundoPlano {
    #[serde(default)]
    pub ativo: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iniciado_em: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expira_em: Option<String>,
    #[serde(default)]
    pub iniciado_ms: u64,
    #[serde(default)]
    pub expira_ms: u64,
    #[serde(default)]
    pub teto_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motivo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origem: Option<String>,
}

/// Um comando do servidor (seção 5 da especificação).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Comando {
    pub nome: &'static str,
    /// M-15: comando que muda estado exige chave de idempotência.
    pub muda_estado: bool,
}

pub const COMANDOS: &[Comando] = &[
    Comando {
        nome: "sessao.abrir",
        muda_estado: true,
    },
    Comando {
        nome: "sessao.enviar",
        muda_estado: true,
    },
    Comando {
        nome: "sessao.parar",
        muda_estado: true,
    },
    Comando {
        nome: "sessao.definir",
        muda_estado: true,
    },
    Comando {
        nome: "sessao.trocar_perfil",
        muda_estado: true,
    },
    Comando {
        nome: "sessao.segundo_plano",
        muda_estado: true,
    },
    Comando {
        nome: "sessao.presenca",
        muda_estado: false,
    },
    Comando {
        nome: "sessao.fechar",
        muda_estado: true,
    },
    // Revisão 8. Sem chave de idempotência: a transferência é ordenada pelo deslocamento e
    // fatia repetida é recusada, então repetir o comando nunca grava duas vezes.
    Comando {
        nome: "sessao.anexo_gravar",
        muda_estado: false,
    },
    Comando {
        nome: "sessao.listar",
        muda_estado: false,
    },
    Comando {
        nome: "sessao.historico",
        muda_estado: false,
    },
    Comando {
        nome: "fila.listar",
        muda_estado: false,
    },
    Comando {
        nome: "fila.editar",
        muda_estado: true,
    },
    Comando {
        nome: "fila.tirar",
        muda_estado: true,
    },
    Comando {
        nome: "fila.soltar",
        muda_estado: true,
    },
    Comando {
        nome: "fila.promover",
        muda_estado: true,
    },
    Comando {
        nome: "permissao.responder",
        muda_estado: true,
    },
    Comando {
        nome: "pergunta.responder",
        muda_estado: true,
    },
    Comando {
        nome: "no.estado",
        muda_estado: false,
    },
    Comando {
        nome: "agente.sondar",
        muda_estado: false,
    },
    Comando {
        nome: "perfil.criar",
        muda_estado: true,
    },
    Comando {
        nome: "perfil.gerir",
        muda_estado: true,
    },
    Comando {
        nome: "perfil.remover",
        muda_estado: true,
    },
    Comando {
        nome: "perfil.login_iniciar",
        muda_estado: true,
    },
    Comando {
        nome: "perfil.login_ver",
        muda_estado: false,
    },
    Comando {
        nome: "perfil.login_entrada",
        muda_estado: true,
    },
    Comando {
        nome: "perfil.login_conferir",
        muda_estado: true,
    },
    Comando {
        nome: "perfil.login_cancelar",
        muda_estado: true,
    },
    Comando {
        nome: "perfil.conferir",
        muda_estado: false,
    },
    Comando {
        nome: "perfil.importar",
        muda_estado: true,
    },
    // Plugins §1.13: pergunta sem ferramenta ao revisor; só leitura (nada gravado no M-17).
    Comando {
        nome: "revisor.perguntar",
        muda_estado: false,
    },
    // Leo: login de CLI do nó com o token do cofre. Não muda estado do contrato (nada no
    // M-17): o token não vem no comando, o nó o puxa por `credencial_cli.obter`.
    Comando {
        nome: "cli.login",
        muda_estado: false,
    },
    Comando {
        nome: "cli.conferir",
        muda_estado: false,
    },
    // Leo: processamento de voz (STT/TTS) no próprio nó (motor local em loopback, GPU/CPU).
    Comando {
        nome: "voz.transcrever",
        muda_estado: false,
    },
    Comando {
        nome: "voz.falar",
        muda_estado: false,
    },
    Comando {
        nome: "voz.conferir",
        muda_estado: false,
    },
    // Leitura confinada de arquivo regular dentro de uma raiz permitida no nó (somente leitura).
    Comando {
        nome: "area.arquivo_ler",
        muda_estado: false,
    },
];

/// Pedidos que o nó faz ao servidor (seção 7 da especificação, revisão 7 e revisão 11).
pub const PEDIDOS_DO_NO: &[&str] = &[
    "credencial.emitir",
    "credencial.revogar",
    "perfil.login_codigo",
    "credencial_agente.obter",
    "chave.resolver",
    "repasse.abrir",
    "repasse.ler",
    "repasse.cancelar",
    "credencial_cli.obter",
];

/// Um evento do nó (seção 6 da especificação).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Evento {
    pub nome: &'static str,
    /// M-72: evento de estado nunca é descartado.
    pub estado: bool,
}

pub const EVENTOS: &[Evento] = &[
    Evento {
        nome: "sessao.aberta",
        estado: true,
    },
    Evento {
        nome: "sessao.estado",
        estado: true,
    },
    Evento {
        nome: "sessao.info",
        estado: true,
    },
    Evento {
        nome: "sessao.perfil_trocado",
        estado: true,
    },
    Evento {
        nome: "sessao.segundo_plano",
        estado: true,
    },
    Evento {
        nome: "turno.inicio",
        estado: true,
    },
    Evento {
        nome: "mensagem.pedaco",
        estado: false,
    },
    Evento {
        nome: "ferramenta",
        estado: false,
    },
    Evento {
        nome: "plano",
        estado: false,
    },
    Evento {
        nome: "permissao.pedida",
        estado: true,
    },
    Evento {
        nome: "permissao.encerrada",
        estado: true,
    },
    Evento {
        nome: "pergunta.pedida",
        estado: true,
    },
    Evento {
        nome: "pergunta.respondida",
        estado: true,
    },
    Evento {
        nome: "uso",
        estado: false,
    },
    Evento {
        nome: "turno.fim",
        estado: true,
    },
    Evento {
        nome: "limite",
        estado: true,
    },
    Evento {
        nome: "conta.estado",
        estado: true,
    },
    Evento {
        nome: "perfil.login",
        estado: true,
    },
    Evento {
        nome: "troca",
        estado: true,
    },
    Evento {
        nome: "fila.mudou",
        estado: true,
    },
    Evento {
        nome: "aviso",
        estado: true,
    },
    Evento {
        nome: "lacuna",
        estado: true,
    },
    Evento {
        nome: "erro",
        estado: true,
    },
    Evento {
        nome: "no.estado",
        estado: false,
    },
];

/// Código de erro estável (M-16) e se, por padrão, dá para tentar de novo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodigoErro {
    pub codigo: &'static str,
    pub pode_repetir: bool,
}

macro_rules! codigos {
    ($( $nome:ident = $codigo:literal, $rep:literal; )*) => {
        $( pub const $nome: CodigoErro = CodigoErro { codigo: $codigo, pode_repetir: $rep }; )*
        /// Todos os códigos de erro do contrato, em ordem.
        pub const CODIGOS_ERRO: &[CodigoErro] = &[ $( $nome ),* ];
    };
}

codigos! {
    VERSAO_INCOMPATIVEL = "contrato.versao_incompativel", false;
    MENSAGEM_INVALIDA = "contrato.mensagem_invalida", false;
    MENSAGEM_GRANDE_DEMAIS = "contrato.mensagem_grande_demais", false;
    COMANDO_DESCONHECIDO = "contrato.comando_desconhecido", false;
    CAMPO_INVALIDO = "contrato.campo_invalido", false;
    CHAVE_AUSENTE = "contrato.chave_ausente", false;
    CONFLITO_IDEMPOTENCIA = "contrato.conflito_idempotencia", false;
    COMANDO_INTERROMPIDO = "comando.interrompido", false;
    IDENTIDADE_SERVIDOR_INVALIDA = "conexao.identidade_servidor_invalida", true;
    DESAFIO_INVALIDO = "conexao.desafio_invalido", true;
    IDENTIDADE_RECUSADA = "conexao.identidade_recusada", false;
    IDENTIDADE_REVOGADA = "conexao.identidade_revogada", false;
    CREDENCIAL_VENCIDA = "conexao.credencial_vencida", true;
    NO_DESPARELHADO = "no.desparelhado", false;
    ARMAZENAMENTO_CHEIO = "no.armazenamento_cheio", true;
    ARMAZENAMENTO_FALHOU = "no.armazenamento_falhou", true;
    EVENTOS_RETIDOS = "no.eventos_retidos", true;
    INTERNO = "no.interno", true;
    POLITICA_AUSENTE = "politica.ausente", false;
    POLITICA_PASTA = "politica.pasta_nao_permitida", false;
    POLITICA_AGENTE = "politica.agente_nao_permitido", false;
    POLITICA_MODO = "politica.modo_nao_permitido", false;
    POLITICA_MODO_SEM_PERMISSAO = "politica.modo_sem_permissao_nao_liberado", false;
    POLITICA_TETO_SESSOES = "politica.teto_sessoes", true;
    POLITICA_TETO_MEMORIA = "politica.teto_memoria", true;
    POLITICA_LIMITES_NAO_IMPOSTOS = "politica.limites_nao_impostos", false;
    POLITICA_PERMITIR_SEMPRE = "politica.permitir_sempre_proibido", false;
    POLITICA_PERFIS_GERIDOS = "politica.perfis_geridos_nao_liberado", false;
    POLITICA_LOGIN_CONDUZIDO = "politica.login_conduzido_nao_liberado", false;
    POLITICA_IMPORTAR_PERFIL = "politica.importar_perfil_nao_liberado", false;
    SESSAO_NAO_ENCONTRADA = "sessao.nao_encontrada", false;
    SESSAO_FECHADA = "sessao.fechada", false;
    SESSAO_EM_TURNO = "sessao.em_turno", true;
    SESSAO_PASTA_INEXISTENTE = "sessao.pasta_inexistente", false;
    SESSAO_RESERVA_INVALIDA = "sessao.reserva_invalida", false;
    SESSAO_INTERROMPIDA = "sessao.interrompida_por_reinicio", true;
    SESSAO_MEMORIA_ESTOURADA = "sessao.memoria_estourada", true;
    SESSAO_CHAMADA_NEGADA_AVANCOU = "sessao.chamada_negada_avancou", false;
    SESSAO_CANCELAMENTO_SEM_RESPOSTA = "sessao.cancelamento_sem_resposta", true;
    SESSAO_MODO_NAO_REVERTIDO = "sessao.modo_nao_revertido", true;
    AGENTE_DESCONHECIDO = "agente.desconhecido", false;
    AGENTE_NAO_INSTALADO = "agente.nao_instalado", false;
    AGENTE_VERSAO_DESCONHECIDA = "agente.versao_desconhecida", false;
    AGENTE_PROTOCOLO = "agente.protocolo_incompativel", false;
    AGENTE_PROIBIDO = "agente.proibido", false;
    AGENTE_FALHOU_AO_INICIAR = "agente.falhou_ao_iniciar", true;
    AGENTE_MORREU = "agente.morreu", true;
    AGENTE_MODO_INDISPONIVEL = "agente.modo_indisponivel", false;
    AGENTE_MODO_NAO_FIXADO = "agente.modo_nao_fixado", true;
    AGENTE_RECURSO_NAO_SUPORTADO = "agente.recurso_nao_suportado", false;
    AGENTE_OPCAO_INDISPONIVEL = "agente.opcao_indisponivel", false;
    AGENTE_OPCAO_NAO_FIXADA = "agente.opcao_nao_fixada", true;
    PERFIL_NAO_ENCONTRADO = "perfil.nao_encontrado", false;
    PERFIL_JA_EXISTE = "perfil.ja_existe", false;
    PERFIL_TIPO_NAO_ACEITO = "perfil.tipo_nao_aceito", false;
    PERFIL_SEM_LOGIN = "perfil.sem_login", true;
    PERFIL_EM_USO = "perfil.em_uso", true;
    PERFIL_EM_MANUTENCAO = "perfil.em_manutencao", true;
    PERFIL_PARTIDA_OCUPADA = "perfil.partida_ocupada", true;
    PERFIL_PERMISSOES_INSEGURAS = "perfil.permissoes_inseguras", false;
    PERFIL_LOGIN_EM_ANDAMENTO = "perfil.login_em_andamento", true;
    PERFIL_LOGIN_NAO_ENCONTRADO = "perfil.login_nao_encontrado", false;
    PERFIL_IMPORTACAO_RECUSADA = "perfil.importacao_recusada", false;
    PERFIL_CREDENCIAL_INDISPONIVEL = "perfil.credencial_indisponivel", true;
    PERFIL_SONDA_FREQUENTE = "perfil.sonda_frequente", true;
    CLI_INTEGRIDADE_VIOLADA = "cli.integridade_violada", false;
    FERRAMENTAS_ENDERECO_INVALIDO = "ferramentas.endereco_invalido", false;
    FERRAMENTAS_CREDENCIAL_INDISPONIVEL = "ferramentas.credencial_indisponivel", true;
    FILA_ITEM_NAO_ENCONTRADO = "fila.item_nao_encontrado", false;
    FILA_CHEIA = "fila.cheia", true;
    PERGUNTA_NAO_ENCONTRADA = "pergunta.nao_encontrada", false;
    PERGUNTA_INVALIDA = "pergunta.invalida", false;
    SEGUNDO_PLANO_TETO = "sessao.segundo_plano_teto", false;
    ANEXO_GRANDE_DEMAIS = "anexo.grande_demais", false;
    ANEXO_SEM_ESPACO = "anexo.sem_espaco", false;
    ANEXO_PASTA_INDISPONIVEL = "anexo.pasta_indisponivel", false;
    ANEXO_NOME_INVALIDO = "anexo.nome_invalido", false;
    ANEXO_FATIA_INVALIDA = "anexo.fatia_invalida", false;
    ANEXO_RESUMO_NAO_CONFERE = "anexo.resumo_nao_confere", false;
    ANEXO_TRANSFERENCIA_DESCONHECIDA = "anexo.transferencia_desconhecida", false;
    REPASSE_SEM_ALCANCE = "repasse.sem_alcance", false;
    REPASSE_DESTINO_PROIBIDO = "repasse.destino_proibido", false;
    REPASSE_GRANDE_DEMAIS = "repasse.grande_demais", false;
    REPASSE_TEMPO_ESGOTADO = "repasse.tempo_esgotado", true;
    REPASSE_FORNECEDOR_INDISPONIVEL = "repasse.fornecedor_indisponivel", true;
    REPASSE_LIMITE = "repasse.limite", true;
    CONTA_TETO_PESSOA_ATINGIDO = "conta.teto_pessoa_atingido", false;
    NO_ARQUIVO_NAO_ENCONTRADO = "no_arquivo.nao_encontrado", false;
    NO_ARQUIVO_FORA_DA_AREA = "no_arquivo.fora_da_area", false;
    NO_ARQUIVO_LINK_NAO_SEGUIDO = "no_arquivo.link_nao_seguido", false;
    NO_ARQUIVO_TRANCADO = "no_arquivo.trancado", false;
    NO_ARQUIVO_FORA_DO_ALCANCE = "no_arquivo.fora_do_alcance", false;
    NO_ARQUIVO_GRANDE_DEMAIS = "no_arquivo.grande_demais", false;
}

/// Motivos de "sem efeito" em `permissao.responder` (M-26, M-71).
pub const MOTIVOS_SEM_EFEITO: &[&str] = &[
    "nao_encontrado",
    "sessao_diferente",
    "turno_diferente",
    "resumo_diferente",
    "turno_cancelado",
    "sessao_reiniciou",
    "vencida",
    "ja_respondida",
    "opcao_invalida",
    "permitir_sempre_proibido",
    "modo_aceita_edicoes_nao_permitido",
    "teto_de_pedidos",
];

/// Estados de sessão (evento `sessao.estado`).
pub const ESTADOS_SESSAO: &[&str] = &[
    "rodando",
    "livre",
    "esperando_permissao",
    "dormindo",
    "parada_no_limite",
    "erro",
    "fechada",
];

pub fn comando(nome: &str) -> Option<&'static Comando> {
    COMANDOS.iter().find(|c| c.nome == nome)
}

pub fn evento(nome: &str) -> Option<&'static Evento> {
    EVENTOS.iter().find(|e| e.nome == nome)
}

pub fn codigo_erro(codigo: &str) -> Option<&'static CodigoErro> {
    CODIGOS_ERRO.iter().find(|c| c.codigo == codigo)
}

/// Erro como vai no fio (M-16).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Erro {
    pub codigo: String,
    pub mensagem: String,
    pub pode_repetir: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regra: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detalhes: Option<Value>,
}

impl Erro {
    pub fn novo(c: CodigoErro, mensagem: impl Into<String>) -> Self {
        Erro {
            codigo: c.codigo.to_owned(),
            mensagem: mensagem.into(),
            pode_repetir: c.pode_repetir,
            regra: None,
            detalhes: None,
        }
    }

    /// M-13: erro de política dizendo qual regra barrou.
    pub fn da_politica(c: CodigoErro, mensagem: impl Into<String>, regra: &str) -> Self {
        Erro {
            regra: Some(regra.to_owned()),
            ..Self::novo(c, mensagem)
        }
    }
}

/// Envelope das mensagens depois do aperto de mão (contrato.md, seção 2).
/// O aperto de mão (`ola_no`, `ola_servidor`, `prova`, `aceito`,
/// `recusado`, `incompativel`) é igual em toda versão e fica no esquema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case")]
pub enum Mensagem {
    Comando {
        v: u32,
        id: String,
        nome: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        chave: Option<String>,
        dados: Value,
    },
    Recebido {
        v: u32,
        id: String,
    },
    Resposta {
        v: u32,
        id: String,
        ok: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        repetida: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resultado: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        erro: Option<Erro>,
    },
    Evento {
        v: u32,
        seq: u64,
        epoca: String,
        nome: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sessao: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        turno: Option<String>,
        hora: String,
        dados: Value,
    },
    Confirmacao {
        v: u32,
        ate_seq: u64,
    },
    Pedido {
        v: u32,
        id: String,
        nome: String,
        dados: Value,
    },
    Retorno {
        v: u32,
        id: String,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resultado: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        erro: Option<Erro>,
    },
}

/// Primeira conferência de um comando recebido, antes de qualquer efeito:
/// versão, nome conhecido e chave de idempotência quando muda estado.
pub fn conferir_comando(
    v: u32,
    nome: &str,
    chave: Option<&str>,
) -> Result<&'static Comando, CodigoErro> {
    if !VERSOES_CONTRATO.contains(&v) {
        return Err(VERSAO_INCOMPATIVEL);
    }
    let c = comando(nome).ok_or(COMANDO_DESCONHECIDO)?;
    if c.muda_estado {
        let ok = chave.is_some_and(|k| {
            (16..=128).contains(&k.len())
                && k.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        });
        if !ok {
            return Err(CHAVE_AUSENTE);
        }
    }
    Ok(c)
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn nomes_sem_repeticao() {
        let mut v: Vec<_> = COMANDOS.iter().map(|c| c.nome).collect();
        v.sort();
        v.dedup();
        assert_eq!(v.len(), COMANDOS.len());
        let mut v: Vec<_> = EVENTOS.iter().map(|e| e.nome).collect();
        v.sort();
        v.dedup();
        assert_eq!(v.len(), EVENTOS.len());
        let mut v: Vec<_> = CODIGOS_ERRO.iter().map(|e| e.codigo).collect();
        v.sort();
        v.dedup();
        assert_eq!(v.len(), CODIGOS_ERRO.len());
    }

    #[test]
    fn eventos_de_estado_do_m72() {
        // A especificação cita: permissão, fim de turno, erro, limite, troca.
        for n in [
            "permissao.pedida",
            "permissao.encerrada",
            "turno.fim",
            "erro",
            "limite",
            "troca",
        ] {
            assert!(evento(n).unwrap().estado, "{n} tem de ser evento de estado");
        }
        assert!(!evento("mensagem.pedaco").unwrap().estado);
    }

    #[test]
    fn chave_obrigatoria_so_quando_muda_estado() {
        assert_eq!(
            conferir_comando(1, "sessao.enviar", None),
            Err(CHAVE_AUSENTE)
        );
        assert_eq!(
            conferir_comando(1, "sessao.enviar", Some("curta")),
            Err(CHAVE_AUSENTE)
        );
        assert!(conferir_comando(1, "sessao.enviar", Some("01JDX5Q7P8M2N3K4")).is_ok());
        assert!(conferir_comando(1, "sessao.listar", None).is_ok());
        assert_eq!(
            conferir_comando(1, "sessao.apagar", None),
            Err(COMANDO_DESCONHECIDO)
        );
        assert_eq!(
            conferir_comando(2, "sessao.listar", None),
            Err(VERSAO_INCOMPATIVEL)
        );
    }

    #[test]
    fn envelope_ida_e_volta() {
        let texto = r#"{"tipo":"comando","v":1,"id":"c-1","nome":"sessao.enviar","chave":"01JDX5Q7P8M2N3K4","dados":{"sessao":"s1","texto":"oi","origem":"pessoa"}}"#;
        let m: Mensagem = serde_json::from_str(texto).unwrap();
        let de_novo: Mensagem = serde_json::from_str(&serde_json::to_string(&m).unwrap()).unwrap();
        assert_eq!(m, de_novo);
        let r = Mensagem::Resposta {
            v: 1,
            id: "c-1".into(),
            ok: false,
            repetida: false,
            resultado: None,
            erro: Some(Erro::da_politica(
                POLITICA_PASTA,
                "Pasta fora das permitidas.",
                "pastas_permitidas",
            )),
        };
        let j = serde_json::to_value(&r).unwrap();
        assert_eq!(j["tipo"], "resposta");
        assert_eq!(j["erro"]["codigo"], "politica.pasta_nao_permitida");
        assert_eq!(j["erro"]["regra"], "pastas_permitidas");
        assert!(j.get("repetida").is_none());
    }

    #[test]
    fn revisao_5_prioridade_e_formulario_validam_estrito() {
        assert_eq!(REVISAO_CONTRATO, 11);
        assert_eq!(
            comando("sessao.presenca"),
            Some(&Comando {
                nome: "sessao.presenca",
                muda_estado: false,
            })
        );
        assert_eq!(PrioridadeEnvio::default(), PrioridadeEnvio::Normal);
        assert_eq!(
            PrioridadeEnvio::de_str("furar_fila"),
            Some(PrioridadeEnvio::FurarFila)
        );
        assert_eq!(
            PrioridadeEnvio::de_str("entrar_ja"),
            Some(PrioridadeEnvio::EntrarJa)
        );
        assert_eq!(PrioridadeEnvio::de_str("invalida"), None);

        let def_unica = PerguntaFormulario {
            pergunta: "perg-1".into(),
            titulo: "Qual ambiente?".into(),
            descricao: None,
            tipo: TipoPergunta::EscolhaUnica,
            opcoes: vec![
                OpcaoPergunta {
                    id: "homolog".into(),
                    rotulo: "Homologação".into(),
                    descricao: None,
                },
                OpcaoPergunta {
                    id: "prod".into(),
                    rotulo: "Produção".into(),
                    descricao: None,
                },
            ],
            obrigatoria: true,
            texto_livre_max_chars: None,
        };
        assert!(def_unica.validar_definicao().is_ok());
        assert!(
            RespostaPergunta {
                opcoes: vec!["homolog".into()],
                texto: None
            }
            .validar(&def_unica)
            .is_ok()
        );
        assert!(
            RespostaPergunta {
                opcoes: vec!["homolog".into(), "prod".into()],
                texto: None
            }
            .validar(&def_unica)
            .is_err()
        );
        assert!(
            RespostaPergunta {
                opcoes: vec!["inexistente".into()],
                texto: None
            }
            .validar(&def_unica)
            .is_err()
        );
        assert!(
            RespostaPergunta {
                opcoes: vec![],
                texto: None
            }
            .validar(&def_unica)
            .is_err()
        );

        let def_mult = PerguntaFormulario {
            tipo: TipoPergunta::EscolhaMultipla,
            ..def_unica.clone()
        };
        assert!(
            RespostaPergunta {
                opcoes: vec!["homolog".into(), "prod".into()],
                texto: None
            }
            .validar(&def_mult)
            .is_ok()
        );
        assert!(
            RespostaPergunta {
                opcoes: vec!["homolog".into(), "homolog".into()],
                texto: None
            }
            .validar(&def_mult)
            .is_err()
        );

        let def_txt = PerguntaFormulario {
            pergunta: "perg-2".into(),
            titulo: "Motivo".into(),
            descricao: None,
            tipo: TipoPergunta::TextoLivre,
            opcoes: vec![],
            obrigatoria: true,
            texto_livre_max_chars: Some(10),
        };
        assert!(def_txt.validar_definicao().is_ok());
        assert!(
            RespostaPergunta {
                opcoes: vec![],
                texto: Some("ok".into())
            }
            .validar(&def_txt)
            .is_ok()
        );
        assert!(
            RespostaPergunta {
                opcoes: vec![],
                texto: Some("   ".into())
            }
            .validar(&def_txt)
            .is_err()
        );
        assert!(
            RespostaPergunta {
                opcoes: vec![],
                texto: Some("12345678901".into())
            }
            .validar(&def_txt)
            .is_err()
        );
    }

    /// Auditoria (CONV-50): tetos da definição, contados em caracteres,
    /// e texto livre sem opções.
    #[test]
    fn tetos_da_definicao_de_pergunta() {
        let opcao = |rotulo: String, descricao: Option<String>| OpcaoPergunta {
            id: "a".into(),
            rotulo,
            descricao,
        };
        let base = PerguntaFormulario {
            pergunta: "p-1".into(),
            titulo: "T".into(),
            descricao: None,
            tipo: TipoPergunta::EscolhaUnica,
            opcoes: vec![opcao("A".into(), None)],
            obrigatoria: true,
            texto_livre_max_chars: None,
        };
        assert!(base.validar_definicao().is_ok());

        // No teto, em caracteres de 2 bytes: passa.
        let no_teto = PerguntaFormulario {
            titulo: "é".repeat(TETO_TITULO_PERGUNTA_CHARS),
            descricao: Some("é".repeat(TETO_DESCRICAO_PERGUNTA_CHARS)),
            opcoes: vec![opcao(
                "ç".repeat(TETO_ROTULO_OPCAO_CHARS),
                Some("ç".repeat(TETO_DESCRICAO_OPCAO_CHARS)),
            )],
            ..base.clone()
        };
        assert!(no_teto.validar_definicao().is_ok());

        // Um caractere acima, em cada campo: recusa.
        let acima = [
            PerguntaFormulario {
                titulo: "t".repeat(TETO_TITULO_PERGUNTA_CHARS + 1),
                ..base.clone()
            },
            PerguntaFormulario {
                descricao: Some("d".repeat(TETO_DESCRICAO_PERGUNTA_CHARS + 1)),
                ..base.clone()
            },
            PerguntaFormulario {
                opcoes: vec![opcao("r".repeat(TETO_ROTULO_OPCAO_CHARS + 1), None)],
                ..base.clone()
            },
            PerguntaFormulario {
                opcoes: vec![opcao(
                    "A".into(),
                    Some("o".repeat(TETO_DESCRICAO_OPCAO_CHARS + 1)),
                )],
                ..base.clone()
            },
            PerguntaFormulario {
                opcoes: (0..=TETO_OPCOES_PERGUNTA)
                    .map(|i| OpcaoPergunta {
                        id: format!("o{i}"),
                        rotulo: "R".into(),
                        descricao: None,
                    })
                    .collect(),
                ..base.clone()
            },
            PerguntaFormulario {
                pergunta: "p".repeat(TETO_ID_PERGUNTA_BYTES + 1),
                ..base.clone()
            },
        ];
        for (i, d) in acima.iter().enumerate() {
            assert!(
                d.validar_definicao().is_err(),
                "caso {i} passou do teto e entrou"
            );
        }

        // Texto livre não leva opções; sem elas, passa.
        let livre = PerguntaFormulario {
            tipo: TipoPergunta::TextoLivre,
            ..base.clone()
        };
        assert!(livre.validar_definicao().is_err());
        let livre = PerguntaFormulario {
            opcoes: vec![],
            ..livre
        };
        assert!(livre.validar_definicao().is_ok());
    }

    #[test]
    fn tc10_31_revisao_7_comandos_pedidos_eventos_erros_e_tipos() {
        assert_eq!(REVISAO_CONTRATO, 11);
        // Comandos que mudam estado exigem chave de idempotência; os de leitura não.
        for nome in [
            "perfil.criar",
            "perfil.gerir",
            "perfil.remover",
            "perfil.login_iniciar",
            "perfil.login_entrada",
            "perfil.login_conferir",
            "perfil.login_cancelar",
            "perfil.importar",
        ] {
            let c = comando(nome).expect(nome);
            assert!(c.muda_estado, "{nome} muda estado");
            assert_eq!(conferir_comando(1, nome, None), Err(CHAVE_AUSENTE));
            assert!(conferir_comando(1, nome, Some("01JDX5Q7P8M2N3K4")).is_ok());
        }
        for nome in ["perfil.login_ver", "perfil.conferir"] {
            let c = comando(nome).expect(nome);
            assert!(!c.muda_estado, "{nome} é só leitura (sem registro M-17)");
            assert!(conferir_comando(1, nome, None).is_ok());
        }
        assert!(PEDIDOS_DO_NO.contains(&"perfil.login_codigo"));
        assert!(PEDIDOS_DO_NO.contains(&"credencial_agente.obter"));
        assert!(PEDIDOS_DO_NO.contains(&"chave.resolver"));
        assert!(evento("perfil.login").is_some_and(|e| e.estado));

        // Tipos de credencial (EP10-01) e formas de login (EP10-02).
        for (variante, nome) in [
            (TipoCredencial::ChaveApi, "chave_api"),
            (TipoCredencial::LoginNoAgente, "login_no_agente"),
            (TipoCredencial::SemCredencial, "sem_credencial"),
        ] {
            assert_eq!(variante.nome(), nome);
            assert_eq!(TipoCredencial::de_str(nome), Some(variante));
            assert!(TIPOS_CREDENCIAL.contains(&nome));
        }
        assert_eq!(TipoCredencial::de_str("token_longo"), None);

        for (variante, nome) in [
            (FormaLogin::LinkCodigoColado, "link_codigo_colado"),
            (FormaLogin::CodigoDispositivo, "codigo_dispositivo"),
            (FormaLogin::TerminalDaPessoa, "terminal_da_pessoa"),
        ] {
            assert_eq!(variante.nome(), nome);
            assert_eq!(FormaLogin::de_str(nome), Some(variante));
            assert!(FORMAS_LOGIN.contains(&nome));
        }

        // EP10-18: plano com '@' é descartado; rótulo é normalizado antes do HMAC.
        assert_eq!(sanitizar_plano_conta("pro"), Some("pro"));
        assert_eq!(sanitizar_plano_conta("  team  "), Some("team"));
        assert_eq!(sanitizar_plano_conta("user@exemplo.invalid"), None);
        assert_eq!(sanitizar_plano_conta("   "), None);
        assert_eq!(
            normalizar_rotulo_identidade("  Membro@Exemplo.INVALID  "),
            "membro@exemplo.invalid"
        );

        // EP10-17 e EP10-07: códigos e pode_repetir.
        assert_eq!(codigo_erro("sessao.em_turno"), Some(&SESSAO_EM_TURNO));
        const {
            assert!(SESSAO_EM_TURNO.pode_repetir);
            assert!(PERFIL_EM_USO.pode_repetir);
            assert!(PERFIL_EM_MANUTENCAO.pode_repetir);
            assert!(PERFIL_PARTIDA_OCUPADA.pode_repetir);
            assert!(PERFIL_LOGIN_EM_ANDAMENTO.pode_repetir);
            assert!(PERFIL_CREDENCIAL_INDISPONIVEL.pode_repetir);
            assert!(!PERFIL_PERMISSOES_INSEGURAS.pode_repetir);
            assert!(!POLITICA_PERFIS_GERIDOS.pode_repetir);
            assert!(!POLITICA_LOGIN_CONDUZIDO.pode_repetir);
            assert!(!POLITICA_IMPORTAR_PERFIL.pode_repetir);
            assert!(!CLI_INTEGRIDADE_VIOLADA.pode_repetir);
        }

        // EP11-06: serialização ida e volta de RedeNo.
        let rede = RedeNo {
            lido_em: "2026-12-01T12:00:00.000Z".into(),
            interfaces: vec![InterfaceRede {
                nome: "eth0".into(),
                rx_bytes: 1234,
                tx_bytes: 5678,
                rota_padrao: true,
            }],
        };
        let v = serde_json::to_value(&rede).unwrap();
        let rede2: RedeNo = serde_json::from_value(v).unwrap();
        assert_eq!(rede, rede2);
    }

    #[test]
    fn revisao_9_carga_no_ida_e_volta_e_ausente_nao_vira_zero() {
        let reduzido = serde_json::json!({"lido_em": "2026-12-08T00:00:00.000Z", "fila_local": 0,
            "tetos": {"sessoes_acordadas": 4, "memoria_no_mb": 2048}, "saturado": false, "motivo": ""});
        let c: CargaNo = serde_json::from_value(reduzido.clone()).unwrap();
        assert_eq!(c.cpu_pct, None);
        assert_eq!(c.mem_disponivel_bytes, None);
        assert_eq!(
            serde_json::to_value(&c).unwrap(),
            reduzido,
            "ausente continua ausente"
        );
        let mut cheio = reduzido.clone();
        cheio["cpus"] = serde_json::json!(8);
        cheio["cpu_pct"] = serde_json::json!(12.5);
        cheio["mem_disponivel_bytes"] = serde_json::json!(1u64 << 33);
        cheio["saturado"] = serde_json::json!(true);
        cheio["motivo"] = serde_json::json!("fila");
        let c: CargaNo = serde_json::from_value(cheio.clone()).unwrap();
        assert_eq!(c.cpus, Some(8));
        assert!(MOTIVOS_CARGA.contains(&c.motivo.as_str()));
        assert_eq!(serde_json::to_value(&c).unwrap(), cheio);
        // Sem `tetos` não é bloco de carga válido.
        let mut sem = reduzido;
        sem.as_object_mut().unwrap().remove("tetos");
        assert!(serde_json::from_value::<CargaNo>(sem).is_err());
    }

    #[test]
    fn revisao_11_repasse_pedidos_codigos_e_id_valido() {
        assert_eq!(REVISAO_CONTRATO, 11);
        for p in ["repasse.abrir", "repasse.ler", "repasse.cancelar"] {
            assert!(PEDIDOS_DO_NO.contains(&p), "falta pedido {p}");
        }
        assert_eq!(RECURSO_REPASSE, "repasse");
        const {
            assert!(!REPASSE_SEM_ALCANCE.pode_repetir);
            assert!(!REPASSE_DESTINO_PROIBIDO.pode_repetir);
            assert!(!REPASSE_GRANDE_DEMAIS.pode_repetir);
            assert!(REPASSE_TEMPO_ESGOTADO.pode_repetir);
            assert!(REPASSE_FORNECEDOR_INDISPONIVEL.pode_repetir);
            assert!(REPASSE_LIMITE.pode_repetir);
            assert!(!CONTA_TETO_PESSOA_ATINGIDO.pode_repetir);
        }
        assert!(id_repasse_valido("AbCdEf0123456789"));
        assert!(id_repasse_valido("AbCdEf0123456789_-AbCdEf01234567"));
        assert!(!id_repasse_valido("curto_15_chars_"));
        assert!(!id_repasse_valido("muito_longo_33_caracteres_1234567"));
        assert!(!id_repasse_valido("id_com_ponto.12345"));
        assert!(!id_repasse_valido("id/com/barra/12345"));
    }

    #[test]
    fn caminho_para_file_uri_percent_encoding_rfc8089() {
        assert_eq!(
            caminho_para_file_uri("/tmp/a-b_c.d~e/nota.txt"),
            "file:///tmp/a-b_c.d~e/nota.txt"
        );
        assert_eq!(
            caminho_para_file_uri("/home/pessoa/Projeto Ação #1 (v2)/relatório 100%? (final).txt"),
            "file:///home/pessoa/Projeto%20A%C3%A7%C3%A3o%20%231%20%28v2%29/relat%C3%B3rio%20100%25%3F%20%28final%29.txt"
        );
        assert_eq!(
            caminho_para_file_uri("/tmp/ja%20codificado/a\\b[c]\"d\"<e>.txt"),
            "file:///tmp/ja%2520codificado/a%5Cb%5Bc%5D%22d%22%3Ce%3E.txt"
        );
        assert_eq!(caminho_para_file_uri("/"), "file:///");
        assert_eq!(caminho_para_file_uri("/a/b/"), "file:///a/b/");
    }

    #[test]
    fn revisor_imagens_valida_primeiros_bytes_mime_e_tetos() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        let png = STANDARD.encode(b"\x89PNG\r\n\x1a\n0000");
        let jpg = STANDARD.encode(b"\xFF\xD8\xFF\xE00000");
        let gif = STANDARD.encode(b"GIF89a0000");
        let webp = STANDARD.encode(b"RIFF\x00\x00\x00\x00WEBP0000");

        // Auto-detecção e conferência de MIME declarado.
        let ok = validar_imagens_revisor([
            (None, png.as_str()),
            (Some("IMAGE/JPEG"), jpg.as_str()),
            (Some("image/gif"), gif.as_str()),
            (Some("image/webp"), webp.as_str()),
        ])
        .unwrap();
        assert_eq!(ok.len(), 4);
        assert_eq!(ok[0].mime, "image/png");
        assert_eq!(ok[1].mime, "image/jpeg");
        assert_eq!(ok[2].mime, "image/gif");
        assert_eq!(ok[3].mime, "image/webp");

        // Recusa base64 vazio, inválido e prefixo data:.
        assert_eq!(
            validar_imagens_revisor([(None, "")]),
            Err(ErroImagemRevisor::Base64Vazio { indice: 0 })
        );
        assert_eq!(
            validar_imagens_revisor([(None, "!!!nao-b64!!!")]),
            Err(ErroImagemRevisor::Base64Invalido { indice: 0 })
        );
        let data_url = format!("data:image/png;base64,{png}");
        assert_eq!(
            validar_imagens_revisor([(None, data_url.as_str())]),
            Err(ErroImagemRevisor::Base64Invalido { indice: 0 })
        );

        // Recusa conteúdo não imagem (HTML, SVG, PDF, PNG truncado) mesmo declarando image/png.
        for falso in [
            b"<html><script>".as_slice(),
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>",
            b"%PDF-1.7",
            b"\x89PNG\r\n",
            b"RIFF\x00\x00\x00\x00WAVE0000",
        ] {
            let b64 = STANDARD.encode(falso);
            assert_eq!(
                validar_imagens_revisor([(Some("image/png"), b64.as_str())]),
                Err(ErroImagemRevisor::TipoNaoAceito { indice: 0 })
            );
        }

        // Recusa divergência entre MIME declarado e primeiros bytes.
        assert_eq!(
            validar_imagens_revisor([(Some("image/jpeg"), png.as_str())]),
            Err(ErroImagemRevisor::TipoDivergente {
                indice: 0,
                declarado: "image/jpeg".to_owned(),
                detectado: "image/png",
            })
        );
        assert_eq!(
            validar_imagens_revisor([(Some("image/png; charset=utf-8"), png.as_str())]),
            Err(ErroImagemRevisor::TipoDivergente {
                indice: 0,
                declarado: "image/png; charset=utf-8".to_owned(),
                detectado: "image/png",
            })
        );

        // Recusa excesso de quantidade (> REVISOR_MAX_IMAGENS).
        let seis: Vec<(Option<&str>, &str)> = (0..=REVISOR_MAX_IMAGENS)
            .map(|_| (None, png.as_str()))
            .collect();
        assert_eq!(
            validar_imagens_revisor(seis),
            Err(ErroImagemRevisor::QuantidadeExcedida {
                max: REVISOR_MAX_IMAGENS
            })
        );

        // Recusa imagem acima do teto unitário.
        let mut grande = vec![0u8; REVISOR_MAX_IMAGEM_BYTES + 1];
        grande[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        let grande_b64 = STANDARD.encode(&grande);
        assert_eq!(
            validar_imagens_revisor([(None, grande_b64.as_str())]),
            Err(ErroImagemRevisor::ImagemGrandeDemais {
                indice: 0,
                max_bytes: REVISOR_MAX_IMAGEM_BYTES,
            })
        );

        // Recusa soma acima do teto total (3 × 2,8 MiB = 8,4 MiB > 8 MiB).
        let mut media = vec![0u8; 2_900_000];
        media[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        let media_b64 = STANDARD.encode(&media);
        assert_eq!(
            validar_imagens_revisor([
                (None, media_b64.as_str()),
                (None, media_b64.as_str()),
                (None, media_b64.as_str()),
            ]),
            Err(ErroImagemRevisor::TotalGrandeDemais {
                max_bytes: REVISOR_MAX_IMAGENS_TOTAL_BYTES,
            })
        );
    }
}
