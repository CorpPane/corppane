//! Parser léxico estrito de `somente_leitura` (zero shell, allowlists fechadas por binário, `C13-25.2`, `TC13-11`)
//! e classificador Portão 2 de comandos com literais canônicos `C13-27.1` (`C13-26`, `TC13-13`, `R2-1`, Achados `#1`, `#3`, `#10`).

use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};

use super::modelo::{Ambiente, NivelAcao, PerfilAcesso};
use super::sftp_e_tuneis::{eh_caminho_sensivel_remoto, validar_caminho_leitura_comando};

/// Máximo de estágios em pipeline simples `|` no perfil `somente_leitura` (`C13-25.2`).
pub const MAX_ESTAGIOS_PIPELINE_RO: usize = 4;

/// Motivos canônicos fechados de `C13-27.1` (`motivos` em `servidores_ssh_pedidos_s24` / `R2-1` / Achado #10).
pub const MOTIVO_OPERAR_COM_APROVACAO: &str = "operar_com_aprovacao";
pub const MOTIVO_AMBIENTE_PRODUCAO_BANCO: &str = "ambiente_producao_banco";
pub const MOTIVO_COMANDO_PRIVILEGIADO: &str = "comando_privilegiado";
pub const MOTIVO_CONTAMINADO_A4: &str = "contaminado_a4";
pub const MOTIVO_RECURSO_ALHEIO: &str = "recurso_alheio";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstagioComando {
    pub binario: String,
    pub args: Vec<String>,
}

/// Plano validado de execução em `somente_leitura`: estágios, caminhos extraídos para
/// conferência SFTP canônica e comando canônico reescrito token a token (nunca string crua).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanoComandoSomenteLeitura {
    pub estagios: Vec<EstagioComando>,
    pub caminhos: Vec<String>,
    pub comando_canonico: String,
}

/// Citação POSIX segura por token: preserva tokens simples em `[A-Za-z0-9_./:=-]+` e envolve
/// qualquer outro token (vazio, espaços, `~`, `*`, `?`, `[`, `]`, `#`, aspas, etc.) em `'...'`.
pub fn citar_token_posix(token: &str) -> String {
    let seguro_cru = !token.is_empty()
        && token.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b':' | b'=' | b'-')
        });
    if seguro_cru {
        token.to_owned()
    } else {
        format!("'{}'", token.replace('\'', "'\\''"))
    }
}

/// Resultado da classificação de um comando SSH (`R2-1` + Achado `#10`: literais canônicos de `C13-27.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ClassificacaoComando {
    pub exige_s24: bool,
    pub nivel_acao: Option<NivelAcao>,
    pub motivos: Vec<String>,
}

fn proibido_somente_leitura() -> Recusa {
    Recusa::proibido("servidor.somente_leitura")
}

fn contem_metacaractere_shell_ro(comando: &str) -> bool {
    comando.bytes().any(|b| {
        matches!(
            b,
            b'&' | b';'
                | b'\n'
                | b'\r'
                | b'\0'
                | b'`'
                | b'$'
                | b'<'
                | b'>'
                | b'('
                | b')'
                | b'{'
                | b'}'
                | b'\\'
        ) || (b < 0x20 && b != b'\t')
            || b == 0x7f
    })
}

fn eh_atribuicao_env(token: &str) -> bool {
    let Some((chave, _)) = token.split_once('=') else {
        return false;
    };
    let b = chave.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}

/// Quebra um comando em estágios `|` respeitando aspas simples/duplas sem expansão de shell.
/// Rejeita `#` (comentário shell), `~`, `*`, `?`, `[`, `]` fora de aspas (Achado #1).
fn parsear_estagios_sem_shell(comando: &str) -> Result<Vec<EstagioComando>, Recusa> {
    if comando.trim().is_empty() || comando.len() > 4096 {
        return Err(proibido_somente_leitura());
    }
    if contem_metacaractere_shell_ro(comando) {
        return Err(proibido_somente_leitura());
    }

    let mut estagios_tokens: Vec<Vec<String>> = Vec::new();
    let mut tokens_atual: Vec<String> = Vec::new();
    let mut tok = String::new();
    let mut em_token = false;
    let mut aspa: Option<char> = None;

    for ch in comando.chars() {
        match aspa {
            Some(q) => {
                if ch == q {
                    aspa = None;
                } else {
                    tok.push(ch);
                }
            }
            None => match ch {
                '\'' | '"' => {
                    aspa = Some(ch);
                    em_token = true;
                }
                // Comentário shell `#` e globs `*`/`?`/`[`/`]` proibidos fora de aspas;
                // expansão de til `~` proibida no início de token ou após `=` / `:` (preserva `HEAD~1`).
                '#' | '*' | '?' | '[' | ']' => {
                    return Err(proibido_somente_leitura());
                }
                '~' if !em_token || tok.ends_with('=') || tok.ends_with(':') => {
                    return Err(proibido_somente_leitura());
                }
                '|' => {
                    if em_token {
                        tokens_atual.push(std::mem::take(&mut tok));
                        em_token = false;
                    }
                    if tokens_atual.is_empty() {
                        return Err(proibido_somente_leitura());
                    }
                    estagios_tokens.push(std::mem::take(&mut tokens_atual));
                    if estagios_tokens.len() >= MAX_ESTAGIOS_PIPELINE_RO {
                        return Err(proibido_somente_leitura());
                    }
                }
                c if c.is_ascii_whitespace() => {
                    if em_token {
                        tokens_atual.push(std::mem::take(&mut tok));
                        em_token = false;
                    }
                }
                _ => {
                    tok.push(ch);
                    em_token = true;
                }
            },
        }
    }

    if aspa.is_some() {
        return Err(proibido_somente_leitura());
    }
    if em_token {
        tokens_atual.push(tok);
    }
    if tokens_atual.is_empty() {
        return Err(proibido_somente_leitura());
    }
    estagios_tokens.push(tokens_atual);
    if estagios_tokens.len() > MAX_ESTAGIOS_PIPELINE_RO {
        return Err(proibido_somente_leitura());
    }

    let mut estagios = Vec::with_capacity(estagios_tokens.len());
    for mut lista in estagios_tokens {
        let binario = lista.remove(0);
        if binario.is_empty()
            || binario.contains('/')
            || binario.starts_with('-')
            || eh_atribuicao_env(&binario)
        {
            return Err(proibido_somente_leitura());
        }
        estagios.push(EstagioComando {
            binario,
            args: lista,
        });
    }
    Ok(estagios)
}

fn flag_curta_contem(arg: &str, letra: char) -> bool {
    arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains(letra)
}

fn eh_inteiro_positivo(s: &str, max: u64) -> bool {
    let limpo = s.strip_prefix('+').unwrap_or(s);
    limpo.parse::<u64>().is_ok_and(|n| n >= 1 && n <= max)
}

fn eh_flag_follow_ou_maiusculo_f(arg: &str) -> bool {
    arg == "-f"
        || arg == "-F"
        || arg == "--follow"
        || arg.starts_with("--follow=")
        || flag_curta_contem(arg, 'f')
        || flag_curta_contem(arg, 'F')
}

fn validar_flags_curtas_em(arg: &str, permitidas: &[char]) -> bool {
    arg.starts_with('-')
        && !arg.starts_with("--")
        && arg.len() > 1
        && arg[1..].chars().all(|c| permitidas.contains(&c))
}

fn validar_estagio_inspecao_arquivos(
    bin: &str,
    args: &[String],
    pastas_permitidas: &[String],
) -> Result<Vec<String>, Recusa> {
    let eh_grep = matches!(bin, "grep" | "egrep" | "fgrep");
    let mut usa_flag_e = false;
    let mut viu_recursivo = false;
    let mut viu_fim_opcoes = false;
    let mut espera_valor: Option<&str> = None;
    let mut posicionais: Vec<&str> = Vec::new();

    for arg in args {
        if let Some(tipo_val) = espera_valor.take() {
            match tipo_val {
                "num" => {
                    if !eh_inteiro_positivo(arg, 100_000) {
                        return Err(proibido_somente_leitura());
                    }
                }
                "padrao" => {
                    // Padrão de grep já consumido
                }
                _ => return Err(proibido_somente_leitura()),
            }
            continue;
        }
        if !viu_fim_opcoes && arg == "--" {
            viu_fim_opcoes = true;
            continue;
        }
        if !viu_fim_opcoes && arg.starts_with('-') && arg.len() > 1 {
            if eh_flag_follow_ou_maiusculo_f(arg) {
                return Err(proibido_somente_leitura());
            }
            match bin {
                "ls" => {
                    let ok_long = matches!(
                        arg.as_str(),
                        "--all"
                            | "--almost-all"
                            | "--human-readable"
                            | "--reverse"
                            | "--directory"
                            | "--classify"
                            | "--size"
                            | "--full-time"
                            | "--no-group"
                            | "--numeric-uid-gid"
                    );
                    let ok_short = validar_flags_curtas_em(
                        arg,
                        &[
                            'l', 'a', 'A', 'h', 't', 'r', 'S', 'd', '1', 'n', 's', 'i', 'p', 'R',
                        ],
                    );
                    if !ok_long && !ok_short {
                        return Err(proibido_somente_leitura());
                    }
                }
                "stat" => {
                    // Bloqueia -L / --dereference (Achado #2: proíbe seguir symlinks)
                    let ok = matches!(arg.as_str(), "-t" | "--terse");
                    if !ok {
                        return Err(proibido_somente_leitura());
                    }
                }
                "file" => {
                    // Bloqueia -C / --compile, -m / --magic-file, -f / --files-from e -L / --dereference (Achado #2)
                    let ok_long = matches!(
                        arg.as_str(),
                        "--brief" | "--mime" | "--mime-type" | "--mime-encoding"
                    );
                    let ok_short = validar_flags_curtas_em(arg, &['b', 'i', 'I', 'k', 's']);
                    if !ok_long && !ok_short {
                        return Err(proibido_somente_leitura());
                    }
                }
                "cat" => {
                    let ok_long = matches!(
                        arg.as_str(),
                        "--number"
                            | "--number-nonblank"
                            | "--squeeze-blank"
                            | "--show-ends"
                            | "--show-tabs"
                    );
                    let ok_short = validar_flags_curtas_em(arg, &['n', 'b', 's', 'E', 'T', 'v']);
                    if !ok_long && !ok_short {
                        return Err(proibido_somente_leitura());
                    }
                }
                "head" | "tail" => {
                    if matches!(arg.as_str(), "-n" | "-c" | "--lines" | "--bytes") {
                        espera_valor = Some("num");
                    } else if let Some(val) = arg
                        .strip_prefix("--lines=")
                        .or_else(|| arg.strip_prefix("--bytes="))
                        .or_else(|| arg.strip_prefix("-n"))
                        .or_else(|| arg.strip_prefix("-c"))
                    {
                        if !eh_inteiro_positivo(val, 100_000) {
                            return Err(proibido_somente_leitura());
                        }
                    } else if !matches!(
                        arg.as_str(),
                        "-q" | "--quiet" | "--silent" | "-v" | "--verbose"
                    ) {
                        return Err(proibido_somente_leitura());
                    }
                }
                "wc" => {
                    let ok_long = matches!(
                        arg.as_str(),
                        "--lines" | "--words" | "--bytes" | "--chars" | "--max-line-length"
                    );
                    let ok_short = validar_flags_curtas_em(arg, &['l', 'w', 'c', 'm', 'L']);
                    if !ok_long && !ok_short {
                        return Err(proibido_somente_leitura());
                    }
                }
                "du" => {
                    // Bloqueia -X / --exclude-from, --files0-from
                    if matches!(arg.as_str(), "-d" | "--max-depth") {
                        espera_valor = Some("num");
                    } else if let Some(val) = arg
                        .strip_prefix("--max-depth=")
                        .or_else(|| arg.strip_prefix("-d"))
                    {
                        if val.parse::<u32>().is_err() {
                            return Err(proibido_somente_leitura());
                        }
                    } else {
                        let ok_long = matches!(
                            arg.as_str(),
                            "--summarize"
                                | "--human-readable"
                                | "--all"
                                | "--total"
                                | "--bytes"
                                | "--one-file-system"
                        );
                        let ok_short =
                            validar_flags_curtas_em(arg, &['s', 'h', 'a', 'c', 'b', 'k', 'm', 'x']);
                        if !ok_long && !ok_short {
                            return Err(proibido_somente_leitura());
                        }
                    }
                }
                "md5sum" | "sha256sum" => {
                    // Bloqueia -c / --check (evita leitura indireta de lista de arquivos)
                    if !matches!(arg.as_str(), "-b" | "--binary" | "-t" | "--text" | "--tag") {
                        return Err(proibido_somente_leitura());
                    }
                }
                "grep" | "egrep" | "fgrep" => {
                    if arg == "-e" || arg == "--regexp" {
                        usa_flag_e = true;
                        espera_valor = Some("padrao");
                    } else if arg.starts_with("--regexp=") {
                        usa_flag_e = true;
                    } else if matches!(arg.as_str(), "-A" | "-B" | "-C" | "-m" | "--max-count") {
                        espera_valor = Some("num");
                    } else if let Some(val) = arg
                        .strip_prefix("--max-count=")
                        .or_else(|| arg.strip_prefix("-m"))
                        .or_else(|| arg.strip_prefix("-A"))
                        .or_else(|| arg.strip_prefix("-B"))
                        .or_else(|| arg.strip_prefix("-C"))
                    {
                        if !eh_inteiro_positivo(val, 10_000) {
                            return Err(proibido_somente_leitura());
                        }
                    } else if arg.starts_with("--") {
                        let ok_long = matches!(
                            arg.as_str(),
                            "--ignore-case"
                                | "--invert-match"
                                | "--line-number"
                                | "--count"
                                | "--files-with-matches"
                                | "--files-without-match"
                                | "--only-matching"
                                | "--extended-regexp"
                                | "--fixed-strings"
                                | "--word-regexp"
                                | "--line-regexp"
                                | "--quiet"
                                | "--silent"
                                | "--no-filename"
                                | "--with-filename"
                                | "--recursive"
                        );
                        if !ok_long {
                            return Err(proibido_somente_leitura());
                        }
                        if arg == "--recursive" {
                            viu_recursivo = true;
                        }
                    } else {
                        // Flags curtas de grep: trata `-e<padrao>` colado e clusters como `-ieroot` (Achado #1).
                        // Bloqueia `-R` (--dereference-recursive) para não seguir symlinks (Achado #2).
                        let chars: Vec<char> = arg[1..].chars().collect();
                        let mut pos_e: Option<usize> = None;
                        for (idx, &c) in chars.iter().enumerate() {
                            if c == 'e' {
                                pos_e = Some(idx);
                                break;
                            }
                            if c == 'r' {
                                viu_recursivo = true;
                            }
                            if !matches!(
                                c,
                                'i' | 'v'
                                    | 'n'
                                    | 'c'
                                    | 'l'
                                    | 'L'
                                    | 'o'
                                    | 'E'
                                    | 'w'
                                    | 'x'
                                    | 'q'
                                    | 's'
                                    | 'h'
                                    | 'H'
                                    | 'r'
                            ) {
                                return Err(proibido_somente_leitura());
                            }
                        }
                        if let Some(idx_e) = pos_e {
                            usa_flag_e = true;
                            if idx_e + 1 == chars.len() {
                                espera_valor = Some("padrao");
                            }
                            // Se houver chars após 'e', são o padrão colado (ex.: -eroot, -ieroot)
                        }
                    }
                }
                _ => return Err(proibido_somente_leitura()),
            }
            continue;
        }
        posicionais.push(arg.as_str());
    }

    if espera_valor.is_some() {
        return Err(proibido_somente_leitura());
    }

    // Em grep/egrep/fgrep sem `-e`, o 1º posicional é o padrão; os demais são caminhos.
    let inicio_caminhos = if eh_grep && !usa_flag_e { 1 } else { 0 };
    let caminhos_alvo: Vec<&str> = posicionais.iter().skip(inicio_caminhos).copied().collect();
    // Busca recursiva sem alvo explícito varreria `.` ($HOME); listagem/inspeção sem alvo vaza `.` quando há allowlist.
    if eh_grep && viu_recursivo && caminhos_alvo.is_empty() {
        return Err(proibido_somente_leitura());
    }
    if matches!(bin, "ls" | "du" | "stat" | "file")
        && !pastas_permitidas.is_empty()
        && caminhos_alvo.is_empty()
    {
        return Err(proibido_somente_leitura());
    }
    let mut caminhos_extraidos = Vec::with_capacity(caminhos_alvo.len());
    for &caminho in &caminhos_alvo {
        validar_caminho_leitura_comando(caminho, pastas_permitidas)?;
        let eh_stdin_traco = caminho == "-"
            && matches!(
                bin,
                "cat" | "head" | "tail" | "wc" | "grep" | "egrep" | "fgrep"
            );
        if !eh_stdin_traco {
            caminhos_extraidos.push(caminho.to_owned());
        }
    }
    Ok(caminhos_extraidos)
}

fn validar_estagio_info_sistema(
    bin: &str,
    args: &[String],
    pastas_permitidas: &[String],
) -> Result<Vec<String>, Recusa> {
    let mut espera_valor = false;
    let mut viu_fim_opcoes = false;
    let mut caminhos = Vec::new();
    for arg in args {
        if espera_valor {
            espera_valor = false;
            continue;
        }
        if eh_flag_follow_ou_maiusculo_f(arg) {
            return Err(proibido_somente_leitura());
        }
        match bin {
            "ss" => {
                // Allowlist estrita (bloqueia -D/--diag, --filter, -N/--net, -K/--kill, -F)
                if arg == "--state" {
                    espera_valor = true;
                } else if arg.starts_with("--") {
                    let ok_long = matches!(
                        arg.as_str(),
                        "--tcp"
                            | "--udp"
                            | "--listening"
                            | "--processes"
                            | "--numeric"
                            | "--all"
                            | "--ipv4"
                            | "--ipv6"
                            | "--summary"
                            | "--no-header"
                            | "--options"
                            | "--extended"
                            | "--info"
                            | "--memory"
                            | "--resolve"
                            | "--raw"
                            | "--unix"
                            | "--packet"
                    );
                    if !ok_long {
                        return Err(proibido_somente_leitura());
                    }
                } else if arg.starts_with('-') {
                    if !validar_flags_curtas_em(
                        arg,
                        &[
                            't', 'u', 'l', 'p', 'n', 'a', '4', '6', 's', 'H', 'o', 'e', 'i', 'm',
                            'r', 'w', 'x', '0',
                        ],
                    ) {
                        return Err(proibido_somente_leitura());
                    }
                } else {
                    return Err(proibido_somente_leitura());
                }
            }
            "free" => {
                // Allowlist estrita (bloqueia -s/--seconds, -c/--count stream infinito)
                let ok_long = matches!(
                    arg.as_str(),
                    "--bytes"
                        | "--kibi"
                        | "--mebi"
                        | "--gibi"
                        | "--human"
                        | "--si"
                        | "--total"
                        | "--wide"
                        | "--lohi"
                );
                let ok_short =
                    validar_flags_curtas_em(arg, &['b', 'k', 'm', 'g', 'h', 't', 'w', 'l']);
                if !ok_long && !ok_short {
                    return Err(proibido_somente_leitura());
                }
            }
            "dig" => {
                // Bloqueia -k*, -y*, -f* e flags longas arbitrárias
                if arg.starts_with('-') {
                    if matches!(arg.as_str(), "-t" | "-x" | "-p") {
                        espera_valor = true;
                    } else if !matches!(arg.as_str(), "-4" | "-6") {
                        return Err(proibido_somente_leitura());
                    }
                } else if arg.starts_with('+') {
                    let ok_plus = matches!(
                        arg.as_str(),
                        "+short"
                            | "+noall"
                            | "+answer"
                            | "+authority"
                            | "+additional"
                            | "+stats"
                            | "+nostats"
                            | "+tcp"
                    ) || arg.starts_with("+time=")
                        || arg.starts_with("+tries=");
                    if !ok_plus {
                        return Err(proibido_somente_leitura());
                    }
                }
            }
            "df" => {
                if !viu_fim_opcoes && arg == "--" {
                    viu_fim_opcoes = true;
                } else if !viu_fim_opcoes && arg.starts_with("--") {
                    let ok_long = matches!(
                        arg.as_str(),
                        "--human-readable"
                            | "--portability"
                            | "--inodes"
                            | "--local"
                            | "--print-type"
                            | "--total"
                            | "--si"
                    );
                    if !ok_long {
                        return Err(proibido_somente_leitura());
                    }
                } else if !viu_fim_opcoes && arg.starts_with('-') {
                    if !validar_flags_curtas_em(arg, &['h', 'H', 'P', 'k', 'm', 'i', 'l', 'T', 'a'])
                    {
                        return Err(proibido_somente_leitura());
                    }
                } else {
                    validar_caminho_leitura_comando(arg, pastas_permitidas)?;
                    caminhos.push(arg.to_owned());
                }
            }
            "uptime" | "whoami" | "lscpu" => {
                if arg.starts_with('-')
                    && !matches!(
                        arg.as_str(),
                        "-p" | "-s" | "--pretty" | "--since" | "-J" | "--json"
                    )
                {
                    return Err(proibido_somente_leitura());
                }
                if !arg.starts_with('-') {
                    return Err(proibido_somente_leitura());
                }
            }
            "uname" => {
                if !validar_flags_curtas_em(arg, &['a', 's', 'n', 'r', 'v', 'm', 'p', 'i', 'o'])
                    && !matches!(
                        arg.as_str(),
                        "--all" | "--kernel-name" | "--kernel-release" | "--machine"
                    )
                {
                    return Err(proibido_somente_leitura());
                }
            }
            "id" => {
                if arg.starts_with('-') && !validar_flags_curtas_em(arg, &['u', 'g', 'G', 'n', 'r'])
                {
                    return Err(proibido_somente_leitura());
                }
            }
            "lsblk" => {
                if arg == "-o" || arg == "--output" {
                    espera_valor = true;
                } else if arg.starts_with("--") {
                    let ok_long = matches!(
                        arg.as_str(),
                        "--all"
                            | "--bytes"
                            | "--fs"
                            | "--json"
                            | "--list"
                            | "--noheadings"
                            | "--paths"
                            | "--raw"
                    ) || arg.starts_with("--output=");
                    if !ok_long {
                        return Err(proibido_somente_leitura());
                    }
                } else if arg.starts_with('-') {
                    if !validar_flags_curtas_em(arg, &['a', 'b', 'J', 'l', 'n', 'p', 'r']) {
                        return Err(proibido_somente_leitura());
                    }
                } else {
                    return Err(proibido_somente_leitura());
                }
            }
            "ps" => {
                if matches!(arg.as_str(), "-o" | "-p" | "-u" | "--format" | "--sort") {
                    espera_valor = true;
                } else if arg.starts_with("--") {
                    let ok_long = matches!(arg.as_str(), "--no-headers" | "--forest" | "--ww")
                        || arg.starts_with("--sort=")
                        || arg.starts_with("--format=");
                    if !ok_long {
                        return Err(proibido_somente_leitura());
                    }
                } else if arg.starts_with('-') {
                    if !validar_flags_curtas_em(arg, &['e', 'a', 'u', 'x', 'w', 'H', 'L', 'T']) {
                        return Err(proibido_somente_leitura());
                    }
                } else {
                    // Forma BSD (ex.: `ps aux`, `ps axww`)
                    if !arg
                        .chars()
                        .all(|c| matches!(c, 'a' | 'u' | 'x' | 'w' | 'e' | 'f'))
                    {
                        return Err(proibido_somente_leitura());
                    }
                }
            }
            "nslookup" => {
                if arg.starts_with('-') {
                    return Err(proibido_somente_leitura());
                }
            }
            _ => return Err(proibido_somente_leitura()),
        }
    }
    if espera_valor {
        return Err(proibido_somente_leitura());
    }
    Ok(caminhos)
}

fn validar_estagio_vmstat_iostat(args: &[String]) -> Result<(), Recusa> {
    let mut numericos = Vec::new();
    for arg in args {
        if eh_flag_follow_ou_maiusculo_f(arg) {
            return Err(proibido_somente_leitura());
        }
        if arg.starts_with('-') {
            if !validar_flags_curtas_em(
                arg,
                &['a', 'd', 'c', 'x', 'm', 'k', 'h', 't', 'w', 's', 'y', 'z'],
            ) {
                return Err(proibido_somente_leitura());
            }
        } else if let Ok(n) = arg.parse::<u32>() {
            numericos.push(n);
        } else {
            return Err(proibido_somente_leitura());
        }
    }
    match numericos.as_slice() {
        [] => Ok(()),
        [delay, count] if (1..=10).contains(delay) && (1..=5).contains(count) => Ok(()),
        _ => Err(proibido_somente_leitura()),
    }
}

fn validar_estagio_hostname(args: &[String]) -> Result<(), Recusa> {
    for arg in args {
        if !matches!(arg.as_str(), "-f" | "-s" | "-i" | "-I" | "-A" | "-d") {
            return Err(proibido_somente_leitura());
        }
    }
    Ok(())
}

/// Allowlist estrita para `date` (bloqueia `date 010100002020`, `date -r`, `--se=`, `--fi=`, `-s`, `-f` — Achado #1).
fn validar_estagio_date(args: &[String]) -> Result<(), Recusa> {
    for arg in args {
        let ok = arg.starts_with('+')
            || matches!(
                arg.as_str(),
                "-u" | "--utc"
                    | "--universal"
                    | "-R"
                    | "--rfc-email"
                    | "-I"
                    | "--iso-8601"
                    | "--iso-8601=date"
                    | "--iso-8601=hours"
                    | "--iso-8601=minutes"
                    | "--iso-8601=seconds"
                    | "--iso-8601=ns"
                    | "--rfc-3339=date"
                    | "--rfc-3339=seconds"
                    | "--rfc-3339=ns"
            );
        if !ok {
            return Err(proibido_somente_leitura());
        }
    }
    Ok(())
}

/// Allowlist estrita de flags para `ip` (bloqueia `-bat`, `-batch`, `-force`, `netns`, mutações — Achado #1).
fn validar_estagio_ip(args: &[String]) -> Result<(), Recusa> {
    let mut posicionais = Vec::new();
    for arg in args {
        if arg.starts_with('-') {
            let ok_flag = matches!(
                arg.as_str(),
                "-4" | "-6"
                    | "-j"
                    | "-json"
                    | "--json"
                    | "-o"
                    | "-oneline"
                    | "-br"
                    | "-brief"
                    | "-s"
                    | "-stats"
                    | "-d"
                    | "-details"
                    | "-h"
                    | "-human"
            );
            if !ok_flag {
                return Err(proibido_somente_leitura());
            }
        } else {
            posicionais.push(arg.as_str());
        }
    }
    if posicionais.len() < 2 {
        return Err(proibido_somente_leitura());
    }
    let objeto_ok = matches!(
        posicionais[0],
        "addr" | "address" | "route" | "link" | "neigh" | "rule"
    );
    let acao_ok = matches!(posicionais[1], "show" | "list" | "get");
    if !objeto_ok || !acao_ok {
        return Err(proibido_somente_leitura());
    }
    Ok(())
}

/// Validação estrita de `systemctl` (Achado #1): antes do subcomando só permite `--no-pager`;
/// após o subcomando usa allowlist fechada de flags de consulta.
fn validar_estagio_systemctl(args: &[String]) -> Result<(), Recusa> {
    let mut tem_no_pager = false;
    let mut sub_idx: Option<usize> = None;

    for (i, arg) in args.iter().enumerate() {
        if arg == "--no-pager" {
            tem_no_pager = true;
            continue;
        }
        if arg.starts_with('-') {
            // Proíbe qualquer outra flag antes do subcomando (bloqueia `-p status stop`, `-Hhost`, etc.)
            return Err(proibido_somente_leitura());
        }
        sub_idx = Some(i);
        break;
    }

    let Some(idx) = sub_idx else {
        return Err(proibido_somente_leitura());
    };
    let sub = args[idx].as_str();
    if !matches!(
        sub,
        "status" | "is-active" | "is-enabled" | "list-units" | "list-timers" | "cat" | "show"
    ) {
        return Err(proibido_somente_leitura());
    }

    let mut espera_valor: Option<&str> = None;
    for arg in &args[idx + 1..] {
        if let Some(tipo) = espera_valor.take() {
            if tipo == "num" && !eh_inteiro_positivo(arg, 5000) {
                return Err(proibido_somente_leitura());
            }
            if arg.starts_with('-') {
                return Err(proibido_somente_leitura());
            }
            continue;
        }
        if arg == "--no-pager" {
            tem_no_pager = true;
            continue;
        }
        if arg.starts_with('-') {
            if matches!(arg.as_str(), "-n" | "--lines") {
                espera_valor = Some("num");
            } else if matches!(arg.as_str(), "-p" | "--property" | "--type" | "--state") {
                espera_valor = Some("texto");
            } else if let Some(val) = arg.strip_prefix("--lines=") {
                if !eh_inteiro_positivo(val, 5000) {
                    return Err(proibido_somente_leitura());
                }
            } else {
                let ok_flag = matches!(
                    arg.as_str(),
                    "--no-legend"
                        | "--plain"
                        | "--full"
                        | "--all"
                        | "--value"
                        | "--user"
                        | "--system"
                        | "--failed"
                        | "-l"
                        | "-a"
                        | "-q"
                        | "--quiet"
                ) || arg.starts_with("--type=")
                    || arg.starts_with("--state=")
                    || arg.starts_with("--property=");
                if !ok_flag {
                    return Err(proibido_somente_leitura());
                }
            }
        }
    }

    if espera_valor.is_some() || !tem_no_pager {
        return Err(proibido_somente_leitura());
    }
    Ok(())
}

/// Valida valor opcional de `-b`/`--boot` do `journalctl`: `^-?[0-9]+$` (1..=6 dígitos) ou ID hex de 32 chars (`R2-B`).
fn eh_valor_boot_journalctl(s: &str) -> bool {
    if s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    let digitos = s.strip_prefix('-').unwrap_or(s);
    !digitos.is_empty() && digitos.len() <= 6 && digitos.bytes().all(|b| b.is_ascii_digit())
}

/// Allowlist estrita para `journalctl` (bloqueia `--update-catalog`, `--setup-keys`, `--vacuum-*`,
/// `--rotate`, `--flush`, `--sync`, `-D*`, `-M*`, `--root*`, `--image*`, `-f` e injeção pós-`-b` — Achado #1 + `R2-B`).
fn validar_estagio_journalctl(args: &[String]) -> Result<(), Recusa> {
    let mut tem_no_pager = false;
    let mut tem_limite_linhas = false;
    let mut i = 0usize;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--no-pager" {
            tem_no_pager = true;
            i += 1;
            continue;
        }
        if arg == "-n" || arg == "--lines" {
            let Some(val) = args.get(i + 1) else {
                return Err(proibido_somente_leitura());
            };
            if !eh_inteiro_positivo(val, 5000) {
                return Err(proibido_somente_leitura());
            }
            tem_limite_linhas = true;
            i += 2;
            continue;
        }
        if let Some(val) = arg
            .strip_prefix("--lines=")
            .or_else(|| arg.strip_prefix("-n"))
            && !val.is_empty()
        {
            if !eh_inteiro_positivo(val, 5000) {
                return Err(proibido_somente_leitura());
            }
            tem_limite_linhas = true;
            i += 1;
            continue;
        }
        // `-b` / `--boot` tem argumento OPCIONAL: só consome o próximo token se casar estritamente `^-?[0-9]+$` ou 32-hex (`R2-B`).
        if arg == "-b" || arg == "--boot" {
            if let Some(prox) = args.get(i + 1)
                && eh_valor_boot_journalctl(prox)
            {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(val) = arg.strip_prefix("--boot=") {
            if !eh_valor_boot_journalctl(val) {
                return Err(proibido_somente_leitura());
            }
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-b")
            && !val.is_empty()
        {
            if !eh_valor_boot_journalctl(val) {
                return Err(proibido_somente_leitura());
            }
            i += 1;
            continue;
        }
        // Flags que exigem argumento de texto separado: rejeitam qualquer valor começando com '-' (`R2-B`);
        // datas relativas iniciadas por '-' devem usar `--since=...` / `--until=...`.
        if matches!(
            arg,
            "-u" | "--unit"
                | "-t"
                | "--identifier"
                | "-p"
                | "--priority"
                | "-S"
                | "--since"
                | "-U"
                | "--until"
                | "-o"
                | "--output"
                | "-g"
                | "--grep"
        ) {
            let Some(val) = args.get(i + 1) else {
                return Err(proibido_somente_leitura());
            };
            if val.is_empty() || val.starts_with('-') {
                return Err(proibido_somente_leitura());
            }
            i += 2;
            continue;
        }
        let ok_flag_kv = [
            "--unit=",
            "--identifier=",
            "--priority=",
            "--since=",
            "--until=",
            "--output=",
            "--grep=",
        ]
        .iter()
        .any(|pref| arg.strip_prefix(pref).is_some_and(|v| !v.is_empty()));
        let ok_flag = ok_flag_kv
            || matches!(
                arg,
                "--no-hostname"
                    | "--utc"
                    | "--reverse"
                    | "-r"
                    | "-q"
                    | "--quiet"
                    | "-x"
                    | "--catalog"
                    | "-e"
                    | "--pager-end"
                    | "-k"
                    | "--dmesg"
                    | "--user"
                    | "--system"
                    | "--no-full"
            );
        if !ok_flag {
            return Err(proibido_somente_leitura());
        }
        i += 1;
    }

    if !tem_no_pager || !tem_limite_linhas {
        return Err(proibido_somente_leitura());
    }
    Ok(())
}

fn validar_estagio_container_cli(args: &[String]) -> Result<(), Recusa> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(proibido_somente_leitura());
    };
    if !matches!(
        sub,
        "ps" | "logs" | "inspect" | "stats" | "images" | "version" | "info"
    ) {
        return Err(proibido_somente_leitura());
    }
    let resto = &args[1..];
    let mut tem_no_stream = false;
    let mut espera_valor = false;
    for arg in resto {
        if espera_valor {
            espera_valor = false;
            continue;
        }
        if eh_flag_follow_ou_maiusculo_f(arg) {
            return Err(proibido_somente_leitura());
        }
        if arg == "--no-stream" {
            tem_no_stream = true;
            continue;
        }
        if arg.starts_with('-') {
            if matches!(
                arg.as_str(),
                "--tail" | "--since" | "--until" | "--format" | "-n"
            ) {
                espera_valor = true;
            } else {
                let ok_flag = matches!(
                    arg.as_str(),
                    "-a" | "--all"
                        | "-q"
                        | "--quiet"
                        | "--no-trunc"
                        | "-t"
                        | "--timestamps"
                        | "--details"
                        | "--size"
                        | "-s"
                ) || arg.starts_with("--tail=")
                    || arg.starts_with("--since=")
                    || arg.starts_with("--until=")
                    || arg.starts_with("--format=");
                if !ok_flag {
                    return Err(proibido_somente_leitura());
                }
            }
        }
    }
    if espera_valor || (sub == "stats" && !tem_no_stream) {
        return Err(proibido_somente_leitura());
    }
    Ok(())
}

/// Verifica se um nome posicional (mesmo nu, sem `/`) corresponde a arquivo/diretório sensível de `C13-20.2` (`R2-C`).
fn eh_nome_arquivo_sensivel_nu(arg: &str) -> bool {
    if arg.is_empty() || arg.contains("..") || arg.contains('\0') {
        return true;
    }
    if arg.starts_with('/') {
        return eh_caminho_sensivel_remoto(arg);
    }
    eh_caminho_sensivel_remoto(&format!("/{arg}"))
        || eh_caminho_sensivel_remoto(&format!("/etc/{arg}"))
        || eh_caminho_sensivel_remoto(&format!("/etc/ssh/{arg}"))
        || eh_caminho_sensivel_remoto(&format!("/home/u/.ssh/{arg}"))
        || eh_caminho_sensivel_remoto(&format!("/home/u/{arg}"))
}

/// Reconhece referências Git explícitas baseadas em `HEAD` (nunca nomes nus arbitrários de arquivo em disco).
fn eh_ref_head_git(arg: &str) -> bool {
    if arg == "HEAD" {
        return true;
    }
    if let Some(resto) = arg
        .strip_prefix("HEAD~")
        .or_else(|| arg.strip_prefix("HEAD^"))
    {
        return resto.is_empty() || resto.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

const GIT_ENV_SEGURO: &str = "GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null";
const GIT_FLAGS_NEUTRALIZACAO: &[&str] = &[
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.pager=cat",
    "-c",
    "core.editor=/bin/false",
    "-c",
    "core.sshCommand=/bin/false",
    "-c",
    "core.attributesFile=/dev/null",
    "-c",
    "core.alternateRefsCommand=",
    "-c",
    "credential.helper=",
    "-c",
    "diff.external=",
    "-c",
    "log.showSignature=false",
    "-c",
    "gpg.program=/bin/false",
    "-c",
    "gpg.ssh.program=/bin/false",
    "-c",
    "gpg.ssh.defaultKeyCommand=/bin/false",
    "-c",
    "gpg.x509.program=/bin/false",
    "-c",
    "gpg.format=openpgp",
    "-c",
    "protocol.allow=never",
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "protocol.file.allow=never",
    "-c",
    "http.proxy=",
    "-c",
    "http.sslVerify=true",
    "-c",
    "http.followRedirects=false",
    "--no-replace-objects",
    "--no-pager",
];

fn resolver_alvo_relativo_git(alvo: &str, base_dir_c: Option<&str>) -> String {
    if alvo.starts_with('/') {
        alvo.to_owned()
    } else if let Some(base) = base_dir_c {
        format!("{}/{}", base.trim_end_matches('/'), alvo)
    } else {
        alvo.to_owned()
    }
}

/// Allowlist fechada de flags somente-leitura por subcomando Git, defesa contra `--no-index`
/// implícito (`R2-C`) e reescrita canônica com neutralização de `.git/config` (Achado #1).
fn validar_estagio_git(
    args: &[String],
    pastas_permitidas: &[String],
) -> Result<(Vec<String>, String), Recusa> {
    let mut tem_no_pager = false;
    let mut dirs_c: Vec<String> = Vec::new();
    let mut base_dir_c: Option<String> = None;
    let mut caminhos: Vec<String> = Vec::new();
    let mut sub_idx: Option<usize> = None;
    let mut pre_i = 0usize;

    while pre_i < args.len() {
        let arg = args[pre_i].as_str();
        if arg == "--no-pager" {
            tem_no_pager = true;
            pre_i += 1;
            continue;
        }
        if arg == "-C" {
            let Some(dir) = args.get(pre_i + 1) else {
                return Err(proibido_somente_leitura());
            };
            if dir.is_empty() || dir.starts_with('-') {
                return Err(proibido_somente_leitura());
            }
            let resolvido = resolver_alvo_relativo_git(dir, base_dir_c.as_deref());
            validar_caminho_leitura_comando(&resolvido, pastas_permitidas)?;
            caminhos.push(resolvido.clone());
            base_dir_c = Some(resolvido);
            dirs_c.push(dir.clone());
            pre_i += 2;
            continue;
        }
        if let Some(dir) = arg.strip_prefix("-C")
            && !dir.is_empty()
        {
            if dir.starts_with('-') {
                return Err(proibido_somente_leitura());
            }
            let resolvido = resolver_alvo_relativo_git(dir, base_dir_c.as_deref());
            validar_caminho_leitura_comando(&resolvido, pastas_permitidas)?;
            caminhos.push(resolvido.clone());
            base_dir_c = Some(resolvido);
            dirs_c.push(dir.to_owned());
            pre_i += 1;
            continue;
        }
        if arg.starts_with('-') {
            return Err(proibido_somente_leitura());
        }
        sub_idx = Some(pre_i);
        break;
    }

    if !tem_no_pager {
        return Err(proibido_somente_leitura());
    }
    let Some(idx) = sub_idx else {
        return Err(proibido_somente_leitura());
    };
    let sub = args[idx].as_str();
    if !matches!(
        sub,
        "status" | "log" | "diff" | "show" | "branch" | "rev-parse" | "describe"
    ) {
        return Err(proibido_somente_leitura());
    }

    let sub_args = &args[idx + 1..];
    let mut apos_duplo_hifen = false;
    let mut posicionais_pre_hifen: Vec<&str> = Vec::new();
    let mut i = 0usize;

    while i < sub_args.len() {
        let arg = sub_args[i].as_str();
        if !apos_duplo_hifen && arg == "--" {
            apos_duplo_hifen = true;
            i += 1;
            continue;
        }
        if !apos_duplo_hifen && arg.starts_with('-') {
            if eh_flag_follow_ou_maiusculo_f(arg)
                || matches!(arg, "--ext-diff" | "--textconv" | "--show-signature")
                || arg.starts_with("--show-signature=")
            {
                return Err(proibido_somente_leitura());
            }
            match sub {
                "status" => {
                    let ok = matches!(
                        arg,
                        "-s" | "--short"
                            | "-b"
                            | "--branch"
                            | "--porcelain"
                            | "--porcelain=v1"
                            | "--porcelain=v2"
                            | "-u"
                            | "--untracked-files"
                            | "--untracked-files=no"
                            | "--untracked-files=normal"
                            | "--untracked-files=all"
                            | "--ignored"
                            | "--no-ahead-behind"
                            | "--show-stash"
                            | "-sb"
                    );
                    if !ok {
                        return Err(proibido_somente_leitura());
                    }
                    i += 1;
                }
                "log" => {
                    if matches!(arg, "-n" | "--max-count") {
                        let Some(val) = sub_args.get(i + 1) else {
                            return Err(proibido_somente_leitura());
                        };
                        if !eh_inteiro_positivo(val, 5000) {
                            return Err(proibido_somente_leitura());
                        }
                        i += 2;
                    } else if let Some(val) = arg
                        .strip_prefix("--max-count=")
                        .or_else(|| arg.strip_prefix("-n"))
                        && !val.is_empty()
                    {
                        if !eh_inteiro_positivo(val, 5000) {
                            return Err(proibido_somente_leitura());
                        }
                        i += 1;
                    } else if arg.len() > 1
                        && arg[1..].bytes().all(|b| b.is_ascii_digit())
                        && eh_inteiro_positivo(&arg[1..], 5000)
                    {
                        // Forma curta numérica `git log -5`
                        i += 1;
                    } else if matches!(
                        arg,
                        "--since"
                            | "--until"
                            | "--after"
                            | "--before"
                            | "--author"
                            | "--grep"
                            | "--format"
                            | "--pretty"
                    ) {
                        let Some(val) = sub_args.get(i + 1) else {
                            return Err(proibido_somente_leitura());
                        };
                        if val.is_empty() || val.starts_with('-') {
                            return Err(proibido_somente_leitura());
                        }
                        i += 2;
                    } else {
                        let ok_kv = [
                            "--since=",
                            "--until=",
                            "--after=",
                            "--before=",
                            "--author=",
                            "--grep=",
                            "--format=",
                            "--pretty=",
                        ]
                        .iter()
                        .any(|p| arg.strip_prefix(p).is_some_and(|v| !v.is_empty()));
                        let ok = ok_kv
                            || matches!(
                                arg,
                                "--oneline"
                                    | "--stat"
                                    | "--numstat"
                                    | "--shortstat"
                                    | "--name-only"
                                    | "--name-status"
                                    | "--graph"
                                    | "--decorate"
                                    | "--no-decorate"
                                    | "--all"
                                    | "--first-parent"
                                    | "--merges"
                                    | "--no-merges"
                                    | "--abbrev-commit"
                                    | "--no-abbrev-commit"
                                    | "--reverse"
                                    | "-p"
                                    | "--patch"
                                    | "--no-patch"
                                    | "-s"
                                    | "--no-ext-diff"
                                    | "--no-textconv"
                                    | "--no-show-signature"
                                    | "--no-color"
                                    | "--color=never"
                            );
                        if !ok {
                            return Err(proibido_somente_leitura());
                        }
                        i += 1;
                    }
                }
                "diff" => {
                    if matches!(arg, "-U" | "--unified") {
                        let Some(val) = sub_args.get(i + 1) else {
                            return Err(proibido_somente_leitura());
                        };
                        if !val.parse::<u32>().is_ok_and(|n| n <= 500) {
                            return Err(proibido_somente_leitura());
                        }
                        i += 2;
                    } else if let Some(val) = arg
                        .strip_prefix("--unified=")
                        .or_else(|| arg.strip_prefix("-U"))
                        && !val.is_empty()
                    {
                        if !val.parse::<u32>().is_ok_and(|n| n <= 500) {
                            return Err(proibido_somente_leitura());
                        }
                        i += 1;
                    } else {
                        let ok = matches!(
                            arg,
                            "--staged"
                                | "--cached"
                                | "--stat"
                                | "--numstat"
                                | "--shortstat"
                                | "--name-only"
                                | "--name-status"
                                | "--summary"
                                | "--check"
                                | "--raw"
                                | "--patch"
                                | "-p"
                                | "--no-patch"
                                | "-s"
                                | "-w"
                                | "--ignore-all-space"
                                | "-b"
                                | "--ignore-space-change"
                                | "--ignore-blank-lines"
                                | "--color=never"
                                | "--no-color"
                                | "--no-ext-diff"
                                | "--no-textconv"
                        );
                        if !ok {
                            return Err(proibido_somente_leitura());
                        }
                        i += 1;
                    }
                }
                "show" => {
                    if matches!(arg, "-U" | "--unified") {
                        let Some(val) = sub_args.get(i + 1) else {
                            return Err(proibido_somente_leitura());
                        };
                        if !val.parse::<u32>().is_ok_and(|n| n <= 500) {
                            return Err(proibido_somente_leitura());
                        }
                        i += 2;
                    } else if let Some(val) = arg
                        .strip_prefix("--unified=")
                        .or_else(|| arg.strip_prefix("-U"))
                        && !val.is_empty()
                    {
                        if !val.parse::<u32>().is_ok_and(|n| n <= 500) {
                            return Err(proibido_somente_leitura());
                        }
                        i += 1;
                    } else if matches!(arg, "--format" | "--pretty") {
                        let Some(val) = sub_args.get(i + 1) else {
                            return Err(proibido_somente_leitura());
                        };
                        if val.is_empty() || val.starts_with('-') {
                            return Err(proibido_somente_leitura());
                        }
                        i += 2;
                    } else {
                        let ok_kv = ["--format=", "--pretty="]
                            .iter()
                            .any(|p| arg.strip_prefix(p).is_some_and(|v| !v.is_empty()));
                        let ok = ok_kv
                            || matches!(
                                arg,
                                "--stat"
                                    | "--numstat"
                                    | "--shortstat"
                                    | "--name-only"
                                    | "--name-status"
                                    | "--oneline"
                                    | "--no-patch"
                                    | "-s"
                                    | "-p"
                                    | "--patch"
                                    | "--no-ext-diff"
                                    | "--no-textconv"
                                    | "--no-show-signature"
                                    | "--no-color"
                                    | "--color=never"
                            );
                        if !ok {
                            return Err(proibido_somente_leitura());
                        }
                        i += 1;
                    }
                }
                "branch" => {
                    let ok = matches!(
                        arg,
                        "--list"
                            | "-a"
                            | "--all"
                            | "-r"
                            | "--remotes"
                            | "--show-current"
                            | "-v"
                            | "-vv"
                    );
                    if !ok {
                        return Err(proibido_somente_leitura());
                    }
                    i += 1;
                }
                "rev-parse" => {
                    let ok_short = arg
                        .strip_prefix("--short=")
                        .is_some_and(|v| v.parse::<u32>().is_ok_and(|n| (4..=40).contains(&n)));
                    let ok = ok_short
                        || matches!(
                            arg,
                            "--abbrev-ref"
                                | "--short"
                                | "--show-toplevel"
                                | "--is-inside-work-tree"
                                | "--git-dir"
                                | "--verify"
                                | "--symbolic-full-name"
                        );
                    if !ok {
                        return Err(proibido_somente_leitura());
                    }
                    i += 1;
                }
                "describe" => {
                    let ok_abbrev = arg
                        .strip_prefix("--abbrev=")
                        .is_some_and(|v| v.parse::<u32>().is_ok_and(|n| n <= 40));
                    let ok =
                        ok_abbrev || matches!(arg, "--tags" | "--always" | "--long" | "--dirty");
                    if !ok {
                        return Err(proibido_somente_leitura());
                    }
                    i += 1;
                }
                _ => return Err(proibido_somente_leitura()),
            }
            continue;
        }

        // Argumento posicional
        if sub == "branch" {
            return Err(proibido_somente_leitura());
        }
        if matches!(sub, "diff" | "log" | "show" | "status") {
            if !apos_duplo_hifen {
                posicionais_pre_hifen.push(arg);
            }
            // Checa sensibilidade inclusive em nomes nus (`id_rsa`, `authorized_keys`, `shadow`, `sudoers`, `ssh_host_*`)
            // e em referências `<rev>:<caminho>` ou `:<n>:<caminho>` (`R2-C`).
            if arg.contains(':') {
                let (_, apos_primeiro) = arg.split_once(':').unwrap_or(("", ""));
                let (_, apos_ultimo) = arg.rsplit_once(':').unwrap_or(("", ""));
                if eh_nome_arquivo_sensivel_nu(apos_primeiro)
                    || eh_nome_arquivo_sensivel_nu(apos_ultimo)
                {
                    return Err(proibido_somente_leitura());
                }
                let caminho_rev = if !apos_ultimo.is_empty() && arg.starts_with(':') {
                    apos_ultimo
                } else {
                    apos_primeiro
                };
                if !caminho_rev.is_empty() {
                    let alvo = resolver_alvo_relativo_git(caminho_rev, base_dir_c.as_deref());
                    validar_caminho_leitura_comando(&alvo, pastas_permitidas)?;
                    caminhos.push(alvo);
                }
            } else {
                // Em `git log`/`diff`, intervalos `A..B` não são traversal quando não começam por `.` nem têm `/`
                let eh_intervalo_git = !apos_duplo_hifen
                    && !arg.starts_with('.')
                    && !arg.starts_with('/')
                    && !arg.contains('/')
                    && arg.contains("..");
                if !eh_intervalo_git && eh_nome_arquivo_sensivel_nu(arg) {
                    return Err(proibido_somente_leitura());
                }
                if sub == "status"
                    || apos_duplo_hifen
                    || arg.starts_with('/')
                    || arg.starts_with('.')
                    || arg.starts_with('~')
                    || arg.contains('/')
                {
                    let alvo = resolver_alvo_relativo_git(arg, base_dir_c.as_deref());
                    validar_caminho_leitura_comando(&alvo, pastas_permitidas)?;
                    caminhos.push(alvo);
                } else if !eh_intervalo_git && !eh_ref_head_git(arg) && base_dir_c.is_some() {
                    let alvo = resolver_alvo_relativo_git(arg, base_dir_c.as_deref());
                    caminhos.push(alvo);
                }
            }
        } else if arg.starts_with('/') || arg.contains("..") || eh_nome_arquivo_sensivel_nu(arg) {
            return Err(proibido_somente_leitura());
        }
        i += 1;
    }

    // Prevenção de `--no-index` implícito em `git diff` fora de repo Git (`R2-C`):
    // recusa >= 2 posicionais pré-`--` salvo quando forem refs `HEAD`/`HEAD~N`/`HEAD^N` ou ambos caminhos
    // absolutos explicitamente cobertos por `pastas_permitidas` não-vazio.
    if sub == "diff" && posicionais_pre_hifen.len() >= 2 {
        let todos_head = posicionais_pre_hifen.iter().all(|p| eh_ref_head_git(p));
        let todos_em_pastas = !pastas_permitidas.is_empty()
            && posicionais_pre_hifen.iter().all(|p| {
                p.starts_with('/') && validar_caminho_leitura_comando(p, pastas_permitidas).is_ok()
            });
        if !todos_head && !todos_em_pastas {
            return Err(proibido_somente_leitura());
        }
    }

    let mut tokens_saida: Vec<String> = Vec::with_capacity(
        1 + GIT_FLAGS_NEUTRALIZACAO.len() + dirs_c.len() * 2 + 4 + sub_args.len(),
    );
    tokens_saida.push("git".to_owned());
    for &flag in GIT_FLAGS_NEUTRALIZACAO {
        tokens_saida.push(flag.to_owned());
    }
    for dir in &dirs_c {
        tokens_saida.push("-C".to_owned());
        tokens_saida.push(citar_token_posix(dir));
    }
    tokens_saida.push(sub.to_owned());
    let injeta_no_ext = matches!(sub, "diff" | "log" | "show");
    if injeta_no_ext {
        tokens_saida.push("--no-ext-diff".to_owned());
        tokens_saida.push("--no-textconv".to_owned());
    }
    if matches!(sub, "log" | "show") {
        tokens_saida.push("--no-show-signature".to_owned());
    }
    for arg in sub_args {
        if injeta_no_ext
            && matches!(
                arg.as_str(),
                "--no-ext-diff" | "--no-textconv" | "--no-show-signature"
            )
        {
            continue;
        }
        tokens_saida.push(citar_token_posix(arg));
    }
    let comando_canonico = format!("{GIT_ENV_SEGURO} {}", tokens_saida.join(" "));
    Ok((caminhos, comando_canonico))
}

fn reescrever_estagio_simples(est: &EstagioComando) -> String {
    let mut partes = Vec::with_capacity(1 + est.args.len());
    partes.push(citar_token_posix(&est.binario));
    for arg in &est.args {
        partes.push(citar_token_posix(arg));
    }
    partes.join(" ")
}

/// Valida e gera o plano canônico de `somente_leitura`: estágios, caminhos extraídos para
/// conferência SFTP e comando reescrito token a token (nunca string crua em estágios `git`).
pub fn planejar_comando_somente_leitura(
    comando: &str,
    pastas_permitidas: &[String],
) -> Result<PlanoComandoSomenteLeitura, Recusa> {
    let estagios = parsear_estagios_sem_shell(comando)?;
    let mut caminhos = Vec::new();
    let mut estagios_canonicos = Vec::with_capacity(estagios.len());
    for est in &estagios {
        match est.binario.as_str() {
            "ls" | "stat" | "file" | "cat" | "head" | "tail" | "wc" | "grep" | "egrep"
            | "fgrep" | "du" | "md5sum" | "sha256sum" => {
                let extraidos =
                    validar_estagio_inspecao_arquivos(&est.binario, &est.args, pastas_permitidas)?;
                caminhos.extend(extraidos);
                estagios_canonicos.push(reescrever_estagio_simples(est));
            }
            "df" | "free" | "uptime" | "uname" | "id" | "whoami" | "ps" | "ss" | "dig"
            | "nslookup" | "lsblk" | "lscpu" => {
                let extraidos =
                    validar_estagio_info_sistema(&est.binario, &est.args, pastas_permitidas)?;
                caminhos.extend(extraidos);
                estagios_canonicos.push(reescrever_estagio_simples(est));
            }
            "vmstat" | "iostat" => {
                validar_estagio_vmstat_iostat(&est.args)?;
                estagios_canonicos.push(reescrever_estagio_simples(est));
            }
            "hostname" => {
                validar_estagio_hostname(&est.args)?;
                estagios_canonicos.push(reescrever_estagio_simples(est));
            }
            "date" => {
                validar_estagio_date(&est.args)?;
                estagios_canonicos.push(reescrever_estagio_simples(est));
            }
            "ip" => {
                validar_estagio_ip(&est.args)?;
                estagios_canonicos.push(reescrever_estagio_simples(est));
            }
            "systemctl" => {
                validar_estagio_systemctl(&est.args)?;
                estagios_canonicos.push(reescrever_estagio_simples(est));
            }
            "journalctl" => {
                validar_estagio_journalctl(&est.args)?;
                estagios_canonicos.push(reescrever_estagio_simples(est));
            }
            "docker" | "podman" => {
                validar_estagio_container_cli(&est.args)?;
                estagios_canonicos.push(reescrever_estagio_simples(est));
            }
            "git" => {
                let (extraidos, cmd_git) = validar_estagio_git(&est.args, pastas_permitidas)?;
                caminhos.extend(extraidos);
                estagios_canonicos.push(cmd_git);
            }
            _ => return Err(proibido_somente_leitura()),
        }
    }
    let comando_canonico = estagios_canonicos.join(" | ");
    Ok(PlanoComandoSomenteLeitura {
        estagios,
        caminhos,
        comando_canonico,
    })
}

/// Parser léxico estrito de `somente_leitura` (`C13-25.2`, `TC13-11`, Achado #1).
pub fn validar_comando_somente_leitura(
    comando: &str,
    pastas_permitidas: &[String],
) -> Result<Vec<EstagioComando>, Recusa> {
    planejar_comando_somente_leitura(comando, pastas_permitidas).map(|p| p.estagios)
}

/// Remove emendas de aspas/barras usadas para ofuscar nomes de binário (`s''udo`, `s""udo`, `s\udo`, `k''ubectl`).
fn desofuscar_token(tok: &str) -> (String, bool) {
    let mut limpo = String::with_capacity(tok.len());
    let mut ofuscado = false;
    let chars: Vec<char> = tok.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' || c == '"' {
            if i > 0 && i + 1 < chars.len() {
                ofuscado = true;
            }
            i += 1;
            continue;
        }
        if c == '\\' && i + 1 < chars.len() {
            ofuscado = true;
            limpo.push(chars[i + 1]);
            i += 2;
            continue;
        }
        limpo.push(c);
        i += 1;
    }
    (limpo, ofuscado)
}

fn desofuscar_comando_inteiro(comando: &str) -> String {
    let sem_ifs = comando
        .replace("${IFS}", " ")
        .replace("${ifs}", " ")
        .replace("$IFS", " ")
        .replace("$ifs", " ");
    sem_ifs
        .split_whitespace()
        .map(|t| desofuscar_token(t).0)
        .collect::<Vec<String>>()
        .join(" ")
}

fn basename_binario(tok: &str) -> &str {
    tok.rsplit('/').next().unwrap_or(tok)
}

fn eh_shell_nome(nome: &str) -> bool {
    matches!(
        nome,
        "sh" | "bash" | "dash" | "zsh" | "ash" | "ksh" | "csh" | "tcsh" | "fish"
    )
}

fn eh_interpretador_remoto(nome: &str) -> bool {
    eh_shell_nome(nome)
        || nome.starts_with("python")
        || matches!(nome, "perl" | "ruby" | "node" | "nodejs" | "php" | "lua")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContextoPortao2 {
    AspasSimples,
    AspasDuplas,
    SubshellParen,
    Backtick,
}

/// Quebra o comando em segmentos para o Portão 2 com pilha explícita de contextos
/// (`AspasSimples`, `AspasDuplas`, `SubshellParen`, `Backtick`), expandindo `${IFS}`/`$IFS`,
/// subshells dentro de aspas duplas (`"$(...)"`, ``"`...`"``) e aninhamentos (`Achado #3` + `R2-A`).
fn quebrar_segmentos_portao2(comando: &str) -> (Vec<Vec<String>>, bool) {
    let mut teve_ifs = false;
    let mut normalizado = comando.to_owned();
    for padrao in ["${IFS}", "${ifs}", "$IFS", "$ifs"] {
        if normalizado.contains(padrao) {
            teve_ifs = true;
            normalizado = normalizado.replace(padrao, " ");
        }
    }

    let mut segmentos: Vec<Vec<String>> = Vec::new();
    let mut atual: Vec<String> = Vec::new();
    let mut tok = String::new();
    let mut pilha: Vec<ContextoPortao2> = Vec::new();
    let chars: Vec<char> = normalizado.chars().collect();
    let mut i = 0;

    let descarregar_tok = |tok: &mut String, atual: &mut Vec<String>| {
        if !tok.is_empty() {
            atual.push(std::mem::take(tok));
        }
    };
    let descarregar_seg =
        |tok: &mut String, atual: &mut Vec<String>, segmentos: &mut Vec<Vec<String>>| {
            if !tok.is_empty() {
                atual.push(std::mem::take(tok));
            }
            if !atual.is_empty() {
                segmentos.push(std::mem::take(atual));
            }
        };

    while i < chars.len() {
        let ch = chars[i];
        match pilha.last().copied() {
            Some(ContextoPortao2::AspasSimples) => {
                tok.push(ch);
                if ch == '\'' {
                    pilha.pop();
                }
                i += 1;
            }
            Some(ContextoPortao2::AspasDuplas) => {
                // Em aspas duplas POSIX, `\"`, `\\`, `\$`, `` \` `` escapam o próximo caractere sem fechar nem abrir subshell
                if ch == '\\'
                    && let Some(&prox) = chars.get(i + 1)
                    && matches!(prox, '"' | '\\' | '$' | '`')
                {
                    tok.push(ch);
                    tok.push(prox);
                    i += 2;
                    continue;
                }
                // `$(` dentro de aspas duplas empilha `SubshellParen` e entra no parser normal de tokens/operadores (`R2-A`)
                if ch == '$' && chars.get(i + 1) == Some(&'(') {
                    descarregar_seg(&mut tok, &mut atual, &mut segmentos);
                    pilha.push(ContextoPortao2::SubshellParen);
                    i += 2;
                    continue;
                }
                // `` ` `` dentro de aspas duplas empilha `Backtick` em modo normal de tokens até o próximo `` ` `` (`R2-A`)
                if ch == '`' {
                    descarregar_seg(&mut tok, &mut atual, &mut segmentos);
                    pilha.push(ContextoPortao2::Backtick);
                    i += 1;
                    continue;
                }
                if ch == '"' {
                    if !tok.is_empty() {
                        tok.push(ch);
                    }
                    pilha.pop();
                    i += 1;
                    continue;
                }
                tok.push(ch);
                i += 1;
            }
            None | Some(ContextoPortao2::SubshellParen) | Some(ContextoPortao2::Backtick) => {
                // Backtick escapado `` \` `` dentro de `Backtick` pode abrir subshell aninhado em sh/bash
                if ch == '\\'
                    && let Some(&prox) = chars.get(i + 1)
                {
                    if pilha.last() == Some(&ContextoPortao2::Backtick) && prox == '`' {
                        descarregar_seg(&mut tok, &mut atual, &mut segmentos);
                        pilha.push(ContextoPortao2::Backtick);
                        i += 2;
                        continue;
                    }
                    tok.push(ch);
                    tok.push(prox);
                    i += 2;
                    continue;
                }
                if ch == '$' && chars.get(i + 1) == Some(&'(') {
                    descarregar_seg(&mut tok, &mut atual, &mut segmentos);
                    pilha.push(ContextoPortao2::SubshellParen);
                    i += 2;
                    continue;
                }
                match ch {
                    '\'' => {
                        pilha.push(ContextoPortao2::AspasSimples);
                        tok.push(ch);
                    }
                    '"' => {
                        pilha.push(ContextoPortao2::AspasDuplas);
                        tok.push(ch);
                    }
                    '(' => {
                        descarregar_seg(&mut tok, &mut atual, &mut segmentos);
                        pilha.push(ContextoPortao2::SubshellParen);
                    }
                    ')' => {
                        descarregar_seg(&mut tok, &mut atual, &mut segmentos);
                        if pilha.last() == Some(&ContextoPortao2::SubshellParen) {
                            pilha.pop();
                        }
                    }
                    '`' => {
                        descarregar_seg(&mut tok, &mut atual, &mut segmentos);
                        if pilha.last() == Some(&ContextoPortao2::Backtick) {
                            pilha.pop();
                        } else {
                            pilha.push(ContextoPortao2::Backtick);
                        }
                    }
                    '|' | ';' | '&' | '\n' | '\r' | '{' | '}' => {
                        descarregar_seg(&mut tok, &mut atual, &mut segmentos);
                    }
                    c if c.is_ascii_whitespace() => {
                        descarregar_tok(&mut tok, &mut atual);
                    }
                    _ => tok.push(ch),
                }
                i += 1;
            }
        }
    }
    descarregar_seg(&mut tok, &mut atual, &mut segmentos);
    (segmentos, teve_ifs)
}

fn adicionar_motivo(motivos: &mut Vec<String>, motivo: &str) {
    if !motivos.iter().any(|m| m == motivo) {
        motivos.push(motivo.to_owned());
    }
}

fn token_desofuscado(seg: &[String], idx: usize, teve_ofuscacao: &mut bool) -> String {
    let (limpo, ofuscado) = desofuscar_token(&seg[idx]);
    if ofuscado {
        *teve_ofuscacao = true;
    }
    limpo
}

/// Simula `getopt(3)` sobre flags curtas: retorna `true` se a primeira opção com valor em `letras`
/// for o último caractere do token (logo o valor está no próximo token; se vier colado, retorna `false`).
fn flag_curta_exige_proximo(arg: &str, letras_com_valor: &[char]) -> bool {
    if !arg.starts_with('-') || arg.starts_with("--") || arg.len() < 2 {
        return false;
    }
    let chars: Vec<char> = arg[1..].chars().collect();
    for (pos, &c) in chars.iter().enumerate() {
        if letras_com_valor.contains(&c) {
            return pos + 1 == chars.len();
        }
    }
    false
}

/// Detecta se uma flag curta (ex.: `S` em `env -iS`) ocorre antes de qualquer opção que consome
/// o resto do token como valor (`u`/`C`).
fn flag_curta_ativa_antes_valor(arg: &str, alvo: char, letras_com_valor: &[char]) -> bool {
    if !arg.starts_with('-') || arg.starts_with("--") || arg.len() < 2 {
        return false;
    }
    for c in arg[1..].chars() {
        if c == alvo {
            return true;
        }
        if letras_com_valor.contains(&c) {
            return false;
        }
    }
    false
}

/// Avança wrappers (`timeout`, `nice`, `env`, `xargs`, `stdbuf`, `nohup`, `command`, `exec`, `time`, `busybox`, `setsid`)
/// desofuscando todos os tokens (inclusive flags entre aspas), tratando opções longas/combinadas e
/// escalando fail-closed se restar flag desconhecida após o wrapper (`Achado #3` + `R2-D`).
fn avancar_wrappers(seg: &[String], teve_ofuscacao: &mut bool) -> usize {
    let mut idx = 0usize;
    let mut houve_wrapper = false;

    while idx < seg.len() {
        let desof = token_desofuscado(seg, idx, teve_ofuscacao);
        if eh_atribuicao_env(&desof) {
            idx += 1;
            continue;
        }
        let base = basename_binario(&desof).to_ascii_lowercase();
        match base.as_str() {
            "timeout" => {
                houve_wrapper = true;
                idx += 1;
                while idx < seg.len() {
                    let f = token_desofuscado(seg, idx, teve_ofuscacao);
                    if f == "--" {
                        idx += 1;
                        break;
                    }
                    if !f.starts_with('-') {
                        break;
                    }
                    idx += 1;
                    if (matches!(f.as_str(), "--kill-after" | "--signal")
                        || flag_curta_exige_proximo(&f, &['k', 's']))
                        && idx < seg.len()
                    {
                        let _ = token_desofuscado(seg, idx, teve_ofuscacao);
                        idx += 1;
                    }
                }
                // Pula duração obrigatória (ex.: 30, 10s, 1m)
                if idx < seg.len() {
                    let _ = token_desofuscado(seg, idx, teve_ofuscacao);
                    idx += 1;
                }
            }
            "nice" => {
                houve_wrapper = true;
                idx += 1;
                while idx < seg.len() {
                    let f = token_desofuscado(seg, idx, teve_ofuscacao);
                    if f == "--" {
                        idx += 1;
                        break;
                    }
                    if !f.starts_with('-') {
                        break;
                    }
                    idx += 1;
                    if (f == "--adjustment" || flag_curta_exige_proximo(&f, &['n']))
                        && idx < seg.len()
                    {
                        let _ = token_desofuscado(seg, idx, teve_ofuscacao);
                        idx += 1;
                    }
                }
            }
            "env" => {
                houve_wrapper = true;
                idx += 1;
                while idx < seg.len() {
                    let t = token_desofuscado(seg, idx, teve_ofuscacao);
                    if t == "--" {
                        idx += 1;
                        break;
                    }
                    if t.starts_with('-') {
                        if t == "--split-string"
                            || t.starts_with("--split-string=")
                            || flag_curta_ativa_antes_valor(&t, 'S', &['u', 'C'])
                        {
                            // `env -S` / `env -iS` / `--split-string` interpreta string composta arbitrariamente (`R2-D`)
                            *teve_ofuscacao = true;
                            return idx;
                        }
                        idx += 1;
                        if (matches!(t.as_str(), "--unset" | "--chdir")
                            || flag_curta_exige_proximo(&t, &['u', 'C']))
                            && idx < seg.len()
                        {
                            let _ = token_desofuscado(seg, idx, teve_ofuscacao);
                            idx += 1;
                        }
                    } else if eh_atribuicao_env(&t) {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "xargs" => {
                houve_wrapper = true;
                idx += 1;
                while idx < seg.len() {
                    let f = token_desofuscado(seg, idx, teve_ofuscacao);
                    if f == "--" {
                        idx += 1;
                        break;
                    }
                    if !f.starts_with('-') {
                        break;
                    }
                    idx += 1;
                    // Nota `R2-D`: `--replace` tem argumento opcional (só com `=`), NUNCA consome o próximo token!
                    if (matches!(
                        f.as_str(),
                        "--arg-file"
                            | "--delimiter"
                            | "--eof"
                            | "--max-lines"
                            | "--max-args"
                            | "--max-chars"
                            | "--max-procs"
                            | "--process-slot-var"
                    ) || flag_curta_exige_proximo(
                        &f,
                        &['I', 'n', 'P', 'L', 'd', 'a', 'E', 's'],
                    )) && idx < seg.len()
                    {
                        let _ = token_desofuscado(seg, idx, teve_ofuscacao);
                        idx += 1;
                    }
                }
            }
            "stdbuf" => {
                houve_wrapper = true;
                idx += 1;
                while idx < seg.len() {
                    let f = token_desofuscado(seg, idx, teve_ofuscacao);
                    if f == "--" {
                        idx += 1;
                        break;
                    }
                    if !f.starts_with('-') {
                        break;
                    }
                    idx += 1;
                    if (matches!(f.as_str(), "--input" | "--output" | "--error")
                        || flag_curta_exige_proximo(&f, &['i', 'o', 'e']))
                        && idx < seg.len()
                    {
                        let _ = token_desofuscado(seg, idx, teve_ofuscacao);
                        idx += 1;
                    }
                }
            }
            "time" => {
                houve_wrapper = true;
                idx += 1;
                while idx < seg.len() {
                    let f = token_desofuscado(seg, idx, teve_ofuscacao);
                    if f == "--" {
                        idx += 1;
                        break;
                    }
                    if !f.starts_with('-') {
                        break;
                    }
                    idx += 1;
                    if (matches!(f.as_str(), "--format" | "--output")
                        || flag_curta_exige_proximo(&f, &['f', 'o']))
                        && idx < seg.len()
                    {
                        let _ = token_desofuscado(seg, idx, teve_ofuscacao);
                        idx += 1;
                    }
                }
            }
            "exec" => {
                houve_wrapper = true;
                idx += 1;
                while idx < seg.len() {
                    let f = token_desofuscado(seg, idx, teve_ofuscacao);
                    if f == "--" {
                        idx += 1;
                        break;
                    }
                    if !f.starts_with('-') {
                        break;
                    }
                    idx += 1;
                    if flag_curta_exige_proximo(&f, &['a']) && idx < seg.len() {
                        let _ = token_desofuscado(seg, idx, teve_ofuscacao);
                        idx += 1;
                    }
                }
            }
            "nohup" | "command" | "busybox" | "setsid" => {
                houve_wrapper = true;
                idx += 1;
                while idx < seg.len() {
                    let f = token_desofuscado(seg, idx, teve_ofuscacao);
                    if f == "--" {
                        idx += 1;
                        break;
                    }
                    if !f.starts_with('-') {
                        break;
                    }
                    idx += 1;
                }
            }
            _ => break,
        }
    }

    // Defesa em profundidade (`R2-D`): se após avançar um wrapper o token resultante ainda começar
    // com '-' (flag desconhecida/não mapeada ou entre aspas), escala fail-closed como privilegiado.
    if houve_wrapper && idx < seg.len() {
        let desof_res = token_desofuscado(seg, idx, teve_ofuscacao);
        if desof_res.starts_with('-') {
            *teve_ofuscacao = true;
        }
    }
    idx
}

/// Analisa Portão 2 (`C13-26.2`, `TC13-13`, Achados `#3` e `#10`), retornando `true` quando
/// o comando aciona `"comando_privilegiado"` (Nível 3 + `S-24` irrevogável).
pub fn detectar_portao2_privilegiado(comando: &str) -> bool {
    let lower_full = comando.to_ascii_lowercase();
    let lower_desof = desofuscar_comando_inteiro(comando).to_ascii_lowercase();

    // Caminhos críticos de persistência / credencial SSH / sistema (`C13-26.2`)
    const ALVOS_CRITICOS: &[&str] = &[
        "authorized_keys",
        "sshd_config",
        "/etc/",
        "/boot/",
        "/root/",
        "/var/spool/cron",
    ];
    if ALVOS_CRITICOS
        .iter()
        .any(|a| lower_full.contains(a) || lower_desof.contains(a))
    {
        return true;
    }

    let (segmentos, teve_ifs) = quebrar_segmentos_portao2(comando);
    if teve_ifs {
        return true;
    }

    let mut viu_decodificador_ou_download = false;

    for seg in &segmentos {
        let mut ofuscado_wrapper = false;
        let idx = avancar_wrappers(seg, &mut ofuscado_wrapper);
        if ofuscado_wrapper {
            return true;
        }
        let Some(bruto_bin) = seg.get(idx) else {
            continue;
        };
        let (desof_bin, ofuscado_bin) = desofuscar_token(bruto_bin);
        if ofuscado_bin {
            return true;
        }
        let bin = basename_binario(&desof_bin).to_ascii_lowercase();
        let mut ofuscado_arg = false;
        let args_seg: Vec<String> = seg[idx + 1..]
            .iter()
            .map(|a| {
                let (d, of) = desofuscar_token(a);
                if of {
                    ofuscado_arg = true;
                }
                d.to_ascii_lowercase()
            })
            .collect();
        if ofuscado_arg {
            return true;
        }

        // Pipeline de decodificação/download -> qualquer interpretador (*sh, python*, perl, ruby, node, php, lua)
        if viu_decodificador_ou_download && eh_interpretador_remoto(&bin) {
            return true;
        }
        if matches!(bin.as_str(), "base64" | "xxd" | "openssl" | "curl" | "wget") {
            viu_decodificador_ou_download = true;
        }

        // Execução dinâmica: eval ou shell com `-c` / `-lc` / `-ec` / `--command`
        if bin == "eval"
            || (eh_shell_nome(&bin)
                && args_seg
                    .iter()
                    .any(|a| a == "--command" || flag_curta_contem(a, 'c')))
        {
            return true;
        }

        // Elevação de privilégio, contas, serviços, chown
        if matches!(
            bin.as_str(),
            "sudo"
                | "su"
                | "doas"
                | "pkexec"
                | "visudo"
                | "passwd"
                | "chpasswd"
                | "usermod"
                | "useradd"
                | "userdel"
                | "groupmod"
                | "setcap"
                | "capsh"
                | "service"
                | "chown"
        ) {
            return true;
        }

        // Escapes de contêiner / namespace / systemd-run
        if matches!(
            bin.as_str(),
            "nsenter" | "unshare" | "chroot" | "pivot_root" | "systemd-run"
        ) {
            return true;
        }
        if matches!(bin.as_str(), "docker" | "podman" | "nerdctl" | "ctr") {
            let sub_perigoso = args_seg.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "run"
                        | "exec"
                        | "cp"
                        | "create"
                        | "build"
                        | "compose"
                        | "rm"
                        | "kill"
                        | "stop"
                        | "restart"
                        | "system"
                ) || a.contains("privileged")
                    || a.contains("--pid=host")
                    || a.contains("--net=host")
            });
            if sub_perigoso {
                return true;
            }
        }

        // Destruição de disco/arquivos/kernel/reboot
        if matches!(
            bin.as_str(),
            "dd" | "fdisk"
                | "parted"
                | "wipefs"
                | "mount"
                | "umount"
                | "modprobe"
                | "insmod"
                | "rmmod"
                | "reboot"
                | "shutdown"
                | "poweroff"
                | "halt"
                | "init"
                | "telinit"
        ) || bin.starts_with("mkfs")
        {
            return true;
        }
        if bin == "rm" {
            let recursivo_ou_critico = args_seg.iter().any(|a| {
                a == "-r"
                    || a == "-R"
                    || a == "--recursive"
                    || flag_curta_contem(a, 'r')
                    || flag_curta_contem(a, 'R')
                    || a.starts_with("/etc")
                    || a.starts_with("/boot")
                    || a.starts_with("/root")
                    || a.starts_with("/usr")
            });
            if recursivo_ou_critico {
                return true;
            }
        }
        if bin == "chmod"
            && args_seg.iter().any(|a| {
                a.contains("+s")
                    || a.contains("4755")
                    || a.contains("2755")
                    || a.contains("777")
                    || a.starts_with("/etc")
                    || a.starts_with("/usr")
                    || a.starts_with("/var")
                    || a.starts_with("/root")
            })
        {
            return true;
        }
        // Qualquer sysctl fora de leitura pura (allowlist estrita: -a/-n/-N/-e/-b sem '=' nem -w/-p/-f/--load/--system)
        if bin == "sysctl" {
            let somente_leitura = args_seg.iter().all(|a| {
                if a.contains('=') {
                    return false;
                }
                if a.starts_with("--") {
                    matches!(
                        a.as_str(),
                        "--all" | "--values" | "--names" | "--ignore" | "--binary" | "--quiet"
                    )
                } else if a.starts_with('-') {
                    validar_flags_curtas_em(a, &['a', 'n', 'N', 'e', 'b', 'q'])
                } else {
                    true
                }
            });
            if !somente_leitura {
                return true;
            }
        }

        // Rede / firewall / roteamento mutável
        if matches!(
            bin.as_str(),
            "iptables" | "ip6tables" | "nft" | "ufw" | "firewall-cmd"
        ) {
            return true;
        }
        // Qualquer `ip` fora da consulta estrita `validar_estagio_ip` (cobre -b/-bat/netns/restore/append/mutações)
        if bin == "ip" && validar_estagio_ip(&args_seg).is_err() {
            return true;
        }

        // Agendamento e serviços: qualquer `systemctl` fora de consulta pura
        if matches!(bin.as_str(), "crontab" | "at" | "batch") {
            return true;
        }
        if bin == "systemctl" {
            let mut sub_idx: Option<usize> = None;
            let mut flag_pre_invalida = false;
            for (i, a) in args_seg.iter().enumerate() {
                if matches!(a.as_str(), "--no-pager" | "--user" | "--system") {
                    continue;
                }
                if a.starts_with('-') {
                    // Impede injeção de subcomando no Portão 2 (ex.: `systemctl -p status stop nginx`, `-Hhost`)
                    flag_pre_invalida = true;
                    break;
                }
                sub_idx = Some(i);
                break;
            }
            let eh_ro = !flag_pre_invalida
                && sub_idx.is_some_and(|idx| {
                    let sub_ok = matches!(
                        args_seg[idx].as_str(),
                        "status"
                            | "is-active"
                            | "is-enabled"
                            | "list-units"
                            | "list-timers"
                            | "cat"
                            | "show"
                    );
                    let sem_flag_perigosa = !args_seg[idx + 1..].iter().any(|a| {
                        a == "--force"
                            || a == "--now"
                            || a.starts_with("-H")
                            || a.starts_with("-M")
                            || a.starts_with("--host")
                            || a.starts_with("--machine")
                            || a.starts_with("--root")
                            || a.starts_with("--image")
                    });
                    sub_ok && sem_flag_perigosa
                });
            if !eh_ro {
                return true;
            }
        }
    }

    false
}

/// Classifica uma operação de comando segundo perfil, ambiente, Portões 1/2/3 (`C13-25`, `C13-26`)
/// e política extra de negação (`comandos_negados_extra`, aplicada ao comando bruto e desofuscado).
pub fn classificar_operacao_comando(
    comando: &str,
    ambiente: Ambiente,
    perfil: PerfilAcesso,
    contaminado_a4: bool,
    pastas_permitidas: &[String],
    comandos_negados_extra: &[String],
) -> Result<ClassificacaoComando, Recusa> {
    if matches!(perfil, PerfilAcesso::Nenhum) {
        return Err(Recusa::proibido("servidor.sem_permissao"));
    }
    let lower_bruto = comando.to_ascii_lowercase();
    let lower_desof = desofuscar_comando_inteiro(comando).to_ascii_lowercase();
    for negado in comandos_negados_extra {
        let n = negado.trim().to_ascii_lowercase();
        if !n.is_empty() && (lower_bruto.contains(&n) || lower_desof.contains(&n)) {
            return Err(Recusa::proibido("servidor.comando_negado_politica"));
        }
    }

    if matches!(perfil, PerfilAcesso::SomenteLeitura) {
        validar_comando_somente_leitura(comando, pastas_permitidas)?;
        return Ok(ClassificacaoComando {
            exige_s24: false,
            nivel_acao: None,
            motivos: Vec::new(),
        });
    }

    // Inspeção estritamente aprovada pelo parser somente_leitura executa sem S-24
    if validar_comando_somente_leitura(comando, pastas_permitidas).is_ok() {
        return Ok(ClassificacaoComando {
            exige_s24: false,
            nivel_acao: None,
            motivos: Vec::new(),
        });
    }

    let mut motivos = Vec::new();
    let mut nivel_acao: Option<NivelAcao> = None;

    // Portão 1: ambiente crítico (producao ou banco)
    if ambiente.eh_critico() {
        adicionar_motivo(&mut motivos, MOTIVO_AMBIENTE_PRODUCAO_BANCO);
        nivel_acao = Some(NivelAcao::Nivel3);
    }

    // Portão 2: comando privilegiado / destrutivo / ofuscado / container escape
    if detectar_portao2_privilegiado(comando) {
        adicionar_motivo(&mut motivos, MOTIVO_COMANDO_PRIVILEGIADO);
        nivel_acao = Some(NivelAcao::Nivel3);
    }

    // Portão 3: contaminação A4 pós-leitura externa
    if contaminado_a4 {
        adicionar_motivo(&mut motivos, MOTIVO_CONTAMINADO_A4);
        if nivel_acao.is_none() {
            nivel_acao = Some(NivelAcao::Nivel2);
        }
    }

    // Perfil operar_com_aprovacao retém toda mutação
    if matches!(perfil, PerfilAcesso::OperarComAprovacao) {
        adicionar_motivo(&mut motivos, MOTIVO_OPERAR_COM_APROVACAO);
        if nivel_acao.is_none() {
            nivel_acao = Some(NivelAcao::Nivel2);
        }
    }

    let exige_s24 = nivel_acao.is_some();
    Ok(ClassificacaoComando {
        exige_s24,
        nivel_acao,
        motivos,
    })
}
