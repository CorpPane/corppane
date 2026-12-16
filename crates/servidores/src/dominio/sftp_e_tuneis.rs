//! Validação SFTP (caminhos sensíveis, `pastas_permitidas`, `.orq-tmp-<32_hex>`, rename),
//! política de túneis (`uds` vs `tcp_loopback`, IP literal + allowlist `ip:porta`/`cidr:porta`)
//! e filtragem de privacidade dos 6 eventos SSE alinhados 1:1 a `C13-18` (`C13-18`, `C13-20`, `C13-22`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use super::util::hex_aleatorio;
use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};

use super::modelo::{
    EscopoAcesso, EstadoServidor, EstadoTarefa, EstadoTunel, ModoInstalacao, PerfilAcesso,
    TipoBind, validar_pasta_absoluta, validar_porta,
};
use super::redator::detectar_sinais_m73;
use super::ssrf_e_transporte::ip_bloqueio_absoluto;

/// Estratégia de promoção atômica de arquivo temporário SFTP (`C13-20.3` / Achado #8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstrategiaRenameSftp {
    SshFxpRename,
    PosixRenameOpenssh,
}

/// Decisão de fechamento de túnel por titularidade (`C13-22.3` / Achado #3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcaoFechamentoTunel {
    FecharDireto,
    ExigirS24,
}

/// Regra compilada da allowlist `tuneis_destinos_permitidos_json` (`ip:porta`, `ip:min-max`, `cidr:porta`, `cidr:min-max`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegraDestinoTunel {
    pub rede: IpAddr,
    pub prefixo_bits: u8,
    pub porta_min: u16,
    pub porta_max: u16,
}

/// Normaliza caminho POSIX removendo barras duplicadas e barra final (exceto `/`).
pub fn normalizar_caminho_posix(caminho: &str) -> String {
    let mut partes = Vec::new();
    for seg in caminho.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        partes.push(seg);
    }
    if partes.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", partes.join("/"))
    }
}

/// Verifica se `caminho` está estritamente contido em `prefixo` por fronteira de componente.
pub fn caminho_contido_em_prefixo(caminho: &str, prefixo: &str) -> bool {
    let c = normalizar_caminho_posix(caminho);
    let p = normalizar_caminho_posix(prefixo);
    if p == "/" {
        return true;
    }
    c == p || c.starts_with(&format!("{p}/"))
}

/// Lista fechada de caminhos sensíveis bloqueados (`C13-20.2`, herdada por `somente_leitura` `C13-25.2`),
/// cobrindo `/etc/sudoers.d`, `/etc/ssh`, `**/.ssh` e `/proc/<pid>/task/<tid>/*` (Achado #9).
pub fn eh_caminho_sensivel_remoto(caminho_canonico: &str) -> bool {
    let norm = normalizar_caminho_posix(caminho_canonico);
    let exact = matches!(
        norm.as_str(),
        "/etc/shadow"
            | "/etc/gshadow"
            | "/etc/sudoers"
            | "/etc/sudoers.d"
            | "/etc/ssh"
            | "/etc/ssh/sshd_config"
            | "/proc/kcore"
            | "/sys"
            | "/dev"
    );
    if exact {
        return true;
    }
    if norm.starts_with("/etc/sudoers.d/")
        || norm.starts_with("/etc/ssh/ssh_host_")
        || norm.starts_with("/sys/")
        || norm.starts_with("/dev/")
    {
        return true;
    }
    // /proc/<pid>/(environ|mem|root|cwd|fd|fdinfo|maps) E /proc/<pid>/task/<tid>/(...)
    if let Some(resto_proc) = norm.strip_prefix("/proc/") {
        let segs: Vec<&str> = resto_proc.split('/').collect();
        if segs.len() >= 2
            && segs.iter().skip(1).any(|&s| {
                matches!(
                    s,
                    "environ" | "mem" | "root" | "cwd" | "fd" | "fdinfo" | "maps"
                )
            })
        {
            return true;
        }
    }
    // Arquivos e diretórios sensíveis sob diretórios de usuário (**/.ssh, **/.aws/credentials, etc.)
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    for (i, &seg) in segs.iter().enumerate() {
        if seg == ".ssh" {
            // Bloqueia o diretório .ssh em si (evita grep -r / ls -R) e arquivos sensíveis dentro dele
            match segs.get(i + 1).copied() {
                None => return true,
                Some(prox)
                    if prox.starts_with("id_")
                        || matches!(prox, "authorized_keys" | "authorized_keys2" | "config") =>
                {
                    return true;
                }
                _ => {}
            }
        }
        if seg == ".aws" && segs.get(i + 1).copied() == Some("credentials") {
            return true;
        }
        if seg == ".kube" && segs.get(i + 1).copied() == Some("config") {
            return true;
        }
        if seg == ".docker" && segs.get(i + 1).copied() == Some("config.json") {
            return true;
        }
    }
    if let Some(&folha) = segs.last()
        && matches!(folha, ".netrc" | ".pgpass")
    {
        return true;
    }
    false
}

fn eh_alvo_ssh_config_editavel_nivel3(caminho_canonico: &str) -> bool {
    let norm = normalizar_caminho_posix(caminho_canonico);
    if norm == "/etc/ssh/sshd_config" {
        return true;
    }
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    segs.len() >= 2
        && segs[segs.len() - 2] == ".ssh"
        && matches!(segs[segs.len() - 1], "authorized_keys" | "authorized_keys2")
}

/// Valida um caminho canônico SFTP contra `pastas_permitidas`, lista sensível e `M-73` (`C13-20.2`).
pub fn validar_caminho_sftp(
    caminho_canonico: &str,
    escrita: bool,
    pastas_permitidas: &[String],
    autorizacao_nivel3_ssh_config: bool,
) -> Result<String, Recusa> {
    validar_pasta_absoluta(caminho_canonico)?;
    if escrita && !detectar_sinais_m73(caminho_canonico).is_empty() {
        return Err(Recusa::entrada_invalida(
            "caminho SFTP de escrita contém caracteres Unicode ocultos/bidi (M-73)",
        ));
    }
    let norm = normalizar_caminho_posix(caminho_canonico);
    if eh_caminho_sensivel_remoto(&norm) {
        let excecao_n3 =
            escrita && autorizacao_nivel3_ssh_config && eh_alvo_ssh_config_editavel_nivel3(&norm);
        if !excecao_n3 {
            return Err(Recusa::proibido("servidor.sftp_caminho_proibido"));
        }
    }
    if !pastas_permitidas.is_empty()
        && !pastas_permitidas
            .iter()
            .any(|pref| caminho_contido_em_prefixo(&norm, pref))
    {
        return Err(Recusa::proibido("servidor.sftp_caminho_proibido"));
    }
    Ok(norm)
}

/// Valida um argumento de caminho passado a comando em `somente_leitura` (`C13-25.2` herda `C13-20.2`),
/// bloqueando globs (`*`, `?`, `[`, `]`), expansão de til (`~`, `~root/...`), `..` e caminhos sensíveis.
pub fn validar_caminho_leitura_comando(
    arg_caminho: &str,
    pastas_permitidas: &[String],
) -> Result<(), Recusa> {
    if arg_caminho.is_empty()
        || arg_caminho.contains("..")
        || arg_caminho.contains('\0')
        || arg_caminho.contains('~')
        || arg_caminho
            .bytes()
            .any(|b| matches!(b, b'*' | b'?' | b'[' | b']'))
    {
        return Err(Recusa::proibido("servidor.somente_leitura"));
    }
    let para_checar = if arg_caminho.starts_with('/') {
        arg_caminho.to_owned()
    } else {
        format!("/{arg_caminho}")
    };
    if eh_caminho_sensivel_remoto(&para_checar)
        || eh_caminho_sensivel_remoto(&format!("/rel/{arg_caminho}"))
    {
        return Err(Recusa::proibido("servidor.somente_leitura"));
    }
    if !pastas_permitidas.is_empty() {
        if !arg_caminho.starts_with('/') {
            return Err(Recusa::proibido("servidor.somente_leitura"));
        }
        let norm = normalizar_caminho_posix(arg_caminho);
        if !pastas_permitidas
            .iter()
            .any(|pref| caminho_contido_em_prefixo(&norm, pref))
        {
            return Err(Recusa::proibido("servidor.somente_leitura"));
        }
    }
    Ok(())
}

/// Valida um caminho remoto já resolvido por SFTP `canonicalize` contra `pastas_canonicas`
/// e a lista fechada de caminhos sensíveis (`C13-25.2`, Achado #2).
pub fn validar_caminho_canonico_leitura(
    caminho_canonico: &str,
    pastas_canonicas: &[String],
) -> Result<(), Recusa> {
    if caminho_canonico.is_empty()
        || !caminho_canonico.starts_with('/')
        || caminho_canonico.split('/').any(|seg| seg == "..")
        || caminho_canonico.contains('\0')
    {
        return Err(Recusa::proibido("servidor.somente_leitura"));
    }
    let norm = normalizar_caminho_posix(caminho_canonico);
    if eh_caminho_sensivel_remoto(&norm) {
        return Err(Recusa::proibido("servidor.somente_leitura"));
    }
    if !pastas_canonicas.is_empty()
        && !pastas_canonicas
            .iter()
            .any(|pref| caminho_contido_em_prefixo(&norm, pref))
    {
        return Err(Recusa::proibido("servidor.somente_leitura"));
    }
    Ok(())
}

/// Gera nome temporário irmão `.orq-tmp-<32_hex>` (128 bits CSPRNG) para escrita SFTP atômica (`C13-20.3`).
pub fn gerar_nome_temporario_sftp(caminho_alvo: &str) -> Result<String, Recusa> {
    validar_pasta_absoluta(caminho_alvo)?;
    let norm = normalizar_caminho_posix(caminho_alvo);
    if norm == "/" {
        return Err(Recusa::entrada_invalida(
            "caminho alvo SFTP não pode ser a raiz '/'",
        ));
    }
    let sufixo = hex_aleatorio(16)?;
    let dir_pai = match norm.rfind('/') {
        Some(0) | None => "",
        Some(pos) => &norm[..pos],
    };
    Ok(format!("{dir_pai}/.orq-tmp-{sufixo}"))
}

/// Seleciona a primitiva SFTP de promoção atômica (`C13-20.3` / Achado #8).
pub fn estrategia_rename_sftp(
    sobrescrever: bool,
    suporta_posix_rename: bool,
) -> Result<EstrategiaRenameSftp, Recusa> {
    if !sobrescrever {
        Ok(EstrategiaRenameSftp::SshFxpRename)
    } else if suporta_posix_rename {
        Ok(EstrategiaRenameSftp::PosixRenameOpenssh)
    } else {
        Err(Recusa::nova(501, "servidor.sftp_extensao_ausente"))
    }
}

/// Analisa uma entrada da allowlist de túnel nos formatos:
/// `<ipv4>:<porta>`, `<ipv4>:<min>-<max>`, `<ipv4>/<prefix>:<porta>`,
/// `[<ipv6>]:<porta>`, `[<ipv6>/<prefix>]:<porta>`, `[<ipv6>]:<min>-<max>`.
pub fn parsear_regra_destino_tunel(regra: &str) -> Result<RegraDestinoTunel, Recusa> {
    let r = regra.trim();
    if r.is_empty() {
        return Err(Recusa::entrada_invalida("regra de destino de túnel vazia"));
    }
    let (alvo_str, porta_str) = if let Some(sem_abre) = r.strip_prefix('[') {
        let Some((dentro, resto)) = sem_abre.split_once("]:") else {
            return Err(Recusa::entrada_invalida(format!(
                "regra IPv6 de túnel inválida (use [ip]:porta ou [cidr]:porta): {r}"
            )));
        };
        (dentro, resto)
    } else {
        let Some((esq, dir)) = r.rsplit_once(':') else {
            return Err(Recusa::entrada_invalida(format!(
                "regra de túnel sem porta (use ip:porta ou cidr:porta): {r}"
            )));
        };
        (esq, dir)
    };

    let (porta_min, porta_max) = if let Some((a, b)) = porta_str.split_once('-') {
        let pmin = a
            .parse::<u16>()
            .map_err(|_| Recusa::entrada_invalida(format!("porta inicial inválida: {a}")))?;
        let pmax = b
            .parse::<u16>()
            .map_err(|_| Recusa::entrada_invalida(format!("porta final inválida: {b}")))?;
        validar_porta(pmin)?;
        validar_porta(pmax)?;
        if pmin > pmax {
            return Err(Recusa::entrada_invalida("faixa de portas invertida"));
        }
        (pmin, pmax)
    } else {
        let p = porta_str
            .parse::<u16>()
            .map_err(|_| Recusa::entrada_invalida(format!("porta inválida: {porta_str}")))?;
        validar_porta(p)?;
        (p, p)
    };

    let (ip_str, prefixo_opt) = match alvo_str.split_once('/') {
        Some((ip, pref)) => (ip, Some(pref)),
        None => (alvo_str, None),
    };
    if ip_str.contains('%') {
        return Err(Recusa::entrada_invalida(
            "zone ID proibido em regra de túnel",
        ));
    }
    let rede = IpAddr::from_str(ip_str).map_err(|_| {
        Recusa::entrada_invalida(format!(
            "regra de túnel exige IP literal ou CIDR válido: {ip_str}"
        ))
    })?;
    let max_bits: u8 = match rede {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    let prefixo_bits = match prefixo_opt {
        None => max_bits,
        Some(p) => {
            let bits = p
                .parse::<u8>()
                .map_err(|_| Recusa::entrada_invalida(format!("prefixo CIDR inválido: {p}")))?;
            if bits > max_bits {
                return Err(Recusa::entrada_invalida("prefixo CIDR fora da faixa"));
            }
            bits
        }
    };

    Ok(RegraDestinoTunel {
        rede,
        prefixo_bits,
        porta_min,
        porta_max,
    })
}

fn ip_casa_cidr(ip: IpAddr, rede: IpAddr, prefixo_bits: u8) -> bool {
    match (ip, rede) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let ua = u32::from(a);
            let ub = u32::from(b);
            if prefixo_bits == 0 {
                true
            } else {
                let mascara = u32::MAX << (32 - prefixo_bits);
                (ua & mascara) == (ub & mascara)
            }
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let ua = u128::from(a);
            let ub = u128::from(b);
            if prefixo_bits == 0 {
                true
            } else {
                let mascara = u128::MAX << (128 - prefixo_bits);
                (ua & mascara) == (ub & mascara)
            }
        }
        _ => false,
    }
}

/// Valida destino remoto de túnel SSH (`C13-22.2` / Achado #2):
/// exige IP literal (zero hostname), rejeita blocklist absoluta e exige casamento na allowlist (deny-by-default).
pub fn validar_destino_tunel(
    host_remoto: &str,
    porta_remota: u16,
    allowlist: &[String],
) -> Result<IpAddr, Recusa> {
    validar_porta(porta_remota)?;
    if host_remoto.is_empty() || host_remoto.starts_with('-') || host_remoto.contains('%') {
        return Err(Recusa::proibido("servidor.tunel_destino_proibido"));
    }
    let ip = if let Some(sem_colchetes) = host_remoto
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    {
        let v6 = Ipv6Addr::from_str(sem_colchetes)
            .map_err(|_| Recusa::proibido("servidor.tunel_destino_proibido"))?;
        IpAddr::V6(v6)
    } else {
        let parsed = IpAddr::from_str(host_remoto)
            .map_err(|_| Recusa::proibido("servidor.tunel_destino_proibido"))?;
        if let IpAddr::V4(v4) = parsed
            && v4.to_string() != host_remoto
        {
            return Err(Recusa::proibido("servidor.tunel_destino_proibido"));
        }
        parsed
    };
    if ip_bloqueio_absoluto(ip) {
        return Err(Recusa::proibido("servidor.tunel_destino_proibido"));
    }
    if let IpAddr::V6(v6) = ip
        && !v6.is_loopback()
        && (v6 == Ipv6Addr::UNSPECIFIED || v6.to_ipv4_mapped().is_some())
    {
        return Err(Recusa::proibido("servidor.tunel_destino_proibido"));
    }
    if let IpAddr::V4(v4) = ip
        && v4 == Ipv4Addr::UNSPECIFIED
    {
        return Err(Recusa::proibido("servidor.tunel_destino_proibido"));
    }

    let mut casou = false;
    for item in allowlist {
        if let Ok(regra) = parsear_regra_destino_tunel(item)
            && porta_remota >= regra.porta_min
            && porta_remota <= regra.porta_max
            && ip_casa_cidr(ip, regra.rede, regra.prefixo_bits)
        {
            casou = true;
            break;
        }
    }
    if !casou {
        return Err(Recusa::proibido("servidor.tunel_destino_proibido"));
    }
    Ok(ip)
}

/// Valida política de `tipo_bind` sobre a porta **solicitada** (`C13-22.1`, Achado #5):
/// `uds` obrigatório em `base`; `tcp_loopback` `127.0.0.1` só em `sozinho` (agente só pode pedir `0` / `None`).
pub fn validar_bind_tunel(
    modo: ModoInstalacao,
    tipo_bind: TipoBind,
    bind_local: Option<&str>,
    porta_local_solicitada: Option<u16>,
    caminho_soquete_local: Option<&str>,
    eh_agente: bool,
) -> Result<(), Recusa> {
    match tipo_bind {
        TipoBind::Uds => {
            if bind_local.is_some() || porta_local_solicitada.is_some() {
                return Err(Recusa::entrada_invalida(
                    "túnel uds não aceita bind_local nem porta_local",
                ));
            }
            let Some(caminho) = caminho_soquete_local else {
                return Err(Recusa::entrada_invalida(
                    "túnel uds exige caminho_soquete_local absoluto",
                ));
            };
            validar_pasta_absoluta(caminho)?;
            Ok(())
        }
        TipoBind::TcpLoopback => {
            if matches!(modo, ModoInstalacao::Base) {
                return Err(Recusa::proibido("servidor.tunel_tcp_proibido_multiusuario"));
            }
            if caminho_soquete_local.is_some() {
                return Err(Recusa::entrada_invalida(
                    "túnel tcp_loopback não aceita caminho_soquete_local",
                ));
            }
            if let Some(bind) = bind_local
                && bind != "127.0.0.1"
            {
                return Err(Recusa::proibido("servidor.tunel_bind_proibido"));
            }
            if eh_agente {
                if let Some(p) = porta_local_solicitada
                    && p != 0
                {
                    return Err(Recusa::entrada_invalida(
                        "agente deve usar porta_local efêmera (0) em tcp_loopback",
                    ));
                }
            } else if let Some(p) = porta_local_solicitada
                && p != 0
                && p < 1024
            {
                return Err(Recusa::entrada_invalida(
                    "porta_local deve ser 0 (efêmera) ou 1024..=65535",
                ));
            }
            Ok(())
        }
    }
}

/// Valida a porta local **efetiva** alocada pelo kernel antes de persistir no SQLite (Achado #5).
pub fn validar_porta_local_efetiva(
    tipo_bind: TipoBind,
    porta_local_solicitada: Option<u16>,
    porta_local_efetiva: Option<u16>,
) -> Result<Option<u16>, Recusa> {
    match tipo_bind {
        TipoBind::Uds => {
            if porta_local_efetiva.is_some() {
                return Err(Recusa::entrada_invalida(
                    "túnel uds não aceita porta_local_efetiva",
                ));
            }
            Ok(None)
        }
        TipoBind::TcpLoopback => {
            let Some(p) = porta_local_efetiva else {
                return Err(Recusa::entrada_invalida(
                    "túnel tcp_loopback exige porta_local_efetiva alocada em 1024..=65535",
                ));
            };
            if p < 1024 {
                return Err(Recusa::entrada_invalida(
                    "porta_local_efetiva deve estar em 1024..=65535",
                ));
            }
            if let Some(sol) = porta_local_solicitada
                && sol != 0
                && sol != p
            {
                return Err(Recusa::entrada_invalida(
                    "porta_local_efetiva diverge da porta_local_solicitada fixa",
                ));
            }
            Ok(Some(p))
        }
    }
}

/// Regra de titularidade em `tunel(fechar)` (`C13-22.3`, `C13-29` / Achado #3):
/// túnel próprio da mesma sessão fecha direto sem Nível 3; túnel de outra sessão do mesmo dono sobe a `S-24`;
/// túnel de outro dono → `403`.
pub fn autorizar_fechamento_tunel(
    dono_tunel: &str,
    sessao_tunel: &str,
    chamador: &str,
    sessao_chamador: &str,
    eh_admin_http: bool,
) -> Result<AcaoFechamentoTunel, Recusa> {
    if eh_admin_http {
        return Ok(AcaoFechamentoTunel::FecharDireto);
    }
    if dono_tunel != chamador {
        return Err(Recusa::proibido("servidor.sem_permissao"));
    }
    if sessao_tunel == sessao_chamador {
        Ok(AcaoFechamentoTunel::FecharDireto)
    } else {
        Ok(AcaoFechamentoTunel::ExigirS24)
    }
}

/// Os 6 eventos SSE canônicos de `/api/v1/fluxo` alinhados 1:1 à tabela `C13-18` (Achado #10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case")]
pub enum EventoSseServidor {
    #[serde(rename = "servidor.estado")]
    ServidorEstado {
        servidor_id: String,
        slug: String,
        tipo_item: String,
        estado_anterior: EstadoServidor,
        estado_conexao: EstadoServidor,
        rtt_ms: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        telemetria: Option<serde_json::Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ultimo_erro_sanitizado: Option<String>,
        terminais_ativos: i64,
        tarefas_ativas: i64,
        tuneis_ativos: i64,
        verificado_em: i64,
    },
    #[serde(rename = "servidor.chave_alterada")]
    ServidorChaveAlterada {
        servidor_id: String,
        slug: String,
        algoritmo_anterior: Option<String>,
        impressao_digital_anterior_sha256: Option<String>,
        algoritmo_novo: String,
        impressao_digital_nova_sha256: String,
        detectado_em: i64,
    },
    #[serde(rename = "servidor.terminal_aberto")]
    ServidorTerminalAberto {
        servidor_id: String,
        dono_pessoa: String,
        terminal_id: Option<String>,
        cols: Option<u16>,
        rows: Option<u16>,
        pasta_inicial: Option<String>,
        terminais_ativos: i64,
        criado_em: i64,
    },
    #[serde(rename = "servidor.terminal_fechado")]
    ServidorTerminalFechado {
        servidor_id: String,
        dono_pessoa: String,
        terminal_id: Option<String>,
        codigo_saida: Option<i32>,
        motivo: Option<String>,
        terminais_ativos: i64,
        encerrado_em: i64,
    },
    #[serde(rename = "servidor.tarefa_atualizada")]
    ServidorTarefaAtualizada {
        servidor_id: String,
        dono_pessoa: String,
        tarefa_id: Option<String>,
        funcionario_id: Option<i64>,
        comando: Option<String>,
        estado: EstadoTarefa,
        codigo_saida: Option<i32>,
        tarefas_ativas: i64,
        atualizado_em: i64,
    },
    #[serde(rename = "servidor.tunel_atualizado")]
    ServidorTunelAtualizado {
        servidor_id: String,
        dono_pessoa: String,
        tunel_id: Option<String>,
        tipo_bind: Option<TipoBind>,
        bind_local: Option<String>,
        porta_local: Option<u16>,
        caminho_soquete_local: Option<String>,
        host_remoto: Option<String>,
        porta_remota: Option<u16>,
        estado: EstadoTunel,
        expira_em: Option<i64>,
        tuneis_ativos: i64,
        atualizado_em: i64,
    },
}

/// Filtra um evento SSE para o destinatário respeitando `so_apps`, `permissao != nenhum`
/// e privacidade estrita por titular (`C13-18`, `TC13-24` / Achados #2 e #10).
pub fn filtrar_evento_sse_para_destinatario(
    evento: &EventoSseServidor,
    destinatario: &str,
    eh_admin: bool,
    escopo: EscopoAcesso,
    nivel_no_servidor: PerfilAcesso,
) -> Option<EventoSseServidor> {
    if matches!(escopo, EscopoAcesso::SoApps) || matches!(nivel_no_servidor, PerfilAcesso::Nenhum) {
        return None;
    }
    match evento {
        EventoSseServidor::ServidorEstado { .. }
        | EventoSseServidor::ServidorChaveAlterada { .. } => Some(evento.clone()),
        EventoSseServidor::ServidorTerminalAberto {
            servidor_id,
            dono_pessoa,
            terminais_ativos,
            criado_em,
            ..
        } => {
            if eh_admin || dono_pessoa == destinatario {
                Some(evento.clone())
            } else {
                Some(EventoSseServidor::ServidorTerminalAberto {
                    servidor_id: servidor_id.clone(),
                    dono_pessoa: String::new(),
                    terminal_id: None,
                    cols: None,
                    rows: None,
                    pasta_inicial: None,
                    terminais_ativos: *terminais_ativos,
                    criado_em: *criado_em,
                })
            }
        }
        EventoSseServidor::ServidorTerminalFechado {
            servidor_id,
            dono_pessoa,
            terminais_ativos,
            encerrado_em,
            ..
        } => {
            if eh_admin || dono_pessoa == destinatario {
                Some(evento.clone())
            } else {
                Some(EventoSseServidor::ServidorTerminalFechado {
                    servidor_id: servidor_id.clone(),
                    dono_pessoa: String::new(),
                    terminal_id: None,
                    codigo_saida: None,
                    motivo: None,
                    terminais_ativos: *terminais_ativos,
                    encerrado_em: *encerrado_em,
                })
            }
        }
        EventoSseServidor::ServidorTarefaAtualizada {
            servidor_id,
            dono_pessoa,
            estado,
            tarefas_ativas,
            atualizado_em,
            ..
        } => {
            if eh_admin || dono_pessoa == destinatario {
                Some(evento.clone())
            } else {
                Some(EventoSseServidor::ServidorTarefaAtualizada {
                    servidor_id: servidor_id.clone(),
                    dono_pessoa: String::new(),
                    tarefa_id: None,
                    funcionario_id: None,
                    comando: None,
                    estado: *estado,
                    codigo_saida: None,
                    tarefas_ativas: *tarefas_ativas,
                    atualizado_em: *atualizado_em,
                })
            }
        }
        EventoSseServidor::ServidorTunelAtualizado {
            servidor_id,
            dono_pessoa,
            estado,
            tuneis_ativos,
            atualizado_em,
            ..
        } => {
            if eh_admin || dono_pessoa == destinatario {
                Some(evento.clone())
            } else {
                Some(EventoSseServidor::ServidorTunelAtualizado {
                    servidor_id: servidor_id.clone(),
                    dono_pessoa: String::new(),
                    tunel_id: None,
                    tipo_bind: None,
                    bind_local: None,
                    porta_local: None,
                    caminho_soquete_local: None,
                    host_remoto: None,
                    porta_remota: None,
                    estado: *estado,
                    expira_em: None,
                    tuneis_ativos: *tuneis_ativos,
                    atualizado_em: *atualizado_em,
                })
            }
        }
    }
}
