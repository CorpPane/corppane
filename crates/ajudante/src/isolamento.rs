//! `isolamento_conferir { modo: "verificar" }` (8ª operação, `C3-29.3.8`, `C3-30.2`): só lê.
//!
//! - `hidepid` da montagem do `/proc` em `/proc/self/mountinfo`. A unidade **não** usa
//!   `ProtectProc=` nem `ProcSubset=`: com eles o systemd monta um `/proc` próprio para o
//!   `ajudante` e a leitura mostraria o dele, não o da máquina;
//! - conta do `servico` em `/etc/passwd` e grupos privilegiados (`GRUPOS_SO_PRIVILEGIADOS`) em
//!   `/etc/group`, pelo nome na lista de membros ou pelo grupo principal;
//! - dono e modo da configuração, do soquete e da pasta do soquete (`C3-28.2`, `C3-28.3`).
//!
//! `aplicar_hidepid` escreve (remonta o `/proc`): fica para uma fatia de escrita.
//! Fica para depois também a "conformidade de membros" do `C3-33` (pede a lista de contas
//! gerenciadas, que vem com `usuario_criar`) e a varredura de `sudoers`.

use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use nucleo_ajudante_fio::fio::{EstadoHidepid, IsolamentoVerificado};
use nucleo_ajudante_fio::validadores::GRUPOS_SO_PRIVILEGIADOS;

use crate::config::{conferir_meta_config, uid_efetivo};
use crate::registro::{Ambiente, Falha};

const MAX_ARQUIVO_BYTES: u64 = 4 * 1024 * 1024;

/// Lê o arquivo inteiro até `max`; passou do teto (lido `max + 1` para saber), falha tipada: um
/// `mountinfo`, `passwd` ou `group` cortado poderia esconder justamente a linha que reprova.
pub fn ler(caminho: &Path, max: u64, ilegivel: Falha) -> Result<String, Falha> {
    let arq = std::fs::File::open(caminho).map_err(|_| ilegivel)?;
    let mut b = Vec::new();
    arq.take(max.saturating_add(1))
        .read_to_end(&mut b)
        .map_err(|_| ilegivel)?;
    if !u64::try_from(b.len()).is_ok_and(|n| n <= max) {
        return Err(Falha::IsolamentoArquivoGrandeDemais);
    }
    String::from_utf8(b).map_err(|_| ilegivel)
}

pub fn verificar(amb: &Ambiente) -> Result<IsolamentoVerificado, Falha> {
    verificar_com_teto(amb, MAX_ARQUIVO_BYTES)
}

pub fn verificar_com_teto(amb: &Ambiente, max: u64) -> Result<IsolamentoVerificado, Falha> {
    let mountinfo = ler(
        &amb.raiz_proc.join("self/mountinfo"),
        max,
        Falha::ProcIlegivel,
    )?;
    let (hidepid, hidepid_com_gid) = hidepid_de_mountinfo(&mountinfo);
    let passwd = ler(&amb.raiz_etc.join("passwd"), max, Falha::EtcIlegivel)?;
    let grupos = ler(&amb.raiz_etc.join("group"), max, Falha::EtcIlegivel)?;
    let conta = conta_por_uid(&passwd, amb.cfg.uid_servico_autorizado);
    let privilegiados = match &conta {
        Some((nome, gid)) => grupos_privilegiados(&grupos, nome, *gid),
        None => vec![],
    };
    let euid = uid_efetivo();
    let config_conforme = std::fs::symlink_metadata(&amb.caminho_config)
        .ok()
        .is_some_and(|m| conferir_meta_config(&m, euid).is_ok());
    let soquete_conforme = std::fs::symlink_metadata(&amb.cfg.soquete)
        .ok()
        .is_some_and(|m| {
            use std::os::unix::fs::FileTypeExt;
            m.file_type().is_socket()
                && m.uid() == euid
                && m.gid() == amb.cfg.gid_servico
                && m.permissions().mode() & 0o777 == 0o660
        });
    let diretorio_soquete_conforme = amb
        .cfg
        .soquete
        .parent()
        .and_then(|p| std::fs::symlink_metadata(p).ok())
        .is_some_and(|m| {
            m.file_type().is_dir()
                && m.uid() == euid
                && m.gid() == amb.cfg.gid_servico
                && m.permissions().mode() & 0o777 == 0o710
        });
    Ok(IsolamentoVerificado {
        hidepid,
        hidepid_com_gid,
        servico_conta_encontrada: conta.is_some(),
        servico_grupos_privilegiados: privilegiados,
        config_conforme,
        soquete_conforme,
        diretorio_soquete_conforme,
    })
}

/// `hidepid` da última montagem `proc` em `/proc` (a de cima, se houver mais de uma).
pub fn hidepid_de_mountinfo(texto: &str) -> (EstadoHidepid, bool) {
    let mut achado: Option<(EstadoHidepid, bool)> = None;
    for linha in texto.lines() {
        let Some((esq, dir)) = linha.split_once(" - ") else {
            continue;
        };
        let ponto = esq.split_whitespace().nth(4);
        let mut d = dir.split_whitespace();
        let tipo = d.next();
        let opcoes = d.nth(1).unwrap_or("");
        if ponto != Some("/proc") || tipo != Some("proc") {
            continue;
        }
        let mut estado = EstadoHidepid::Inativo;
        let mut gid = false;
        for op in opcoes.split(',') {
            match op {
                "hidepid=2" | "hidepid=invisible" => estado = EstadoHidepid::Ativo,
                "hidepid=1" | "hidepid=noaccess" => estado = EstadoHidepid::Parcial,
                _ if op.starts_with("gid=") => gid = true,
                _ => {}
            }
        }
        achado = Some((estado, gid));
    }
    achado.unwrap_or((EstadoHidepid::Desconhecido, false))
}

/// `(nome, gid principal)` da conta com esse `uid`.
pub fn conta_por_uid(passwd: &str, uid: u32) -> Option<(String, u32)> {
    passwd.lines().find_map(|l| {
        let mut c = l.split(':');
        let nome = c.next()?;
        let _senha = c.next()?;
        let u: u32 = c.next()?.parse().ok()?;
        let g: u32 = c.next()?.parse().ok()?;
        (u == uid && !nome.is_empty()).then(|| (nome.to_owned(), g))
    })
}

/// Grupos de [`GRUPOS_SO_PRIVILEGIADOS`] que têm a conta como membro ou como grupo principal.
/// Só sai nome da lista fixa.
pub fn grupos_privilegiados(group: &str, nome: &str, gid_principal: u32) -> Vec<String> {
    let mut saida: Vec<String> = Vec::new();
    for l in group.lines() {
        let mut c = l.split(':');
        let (Some(g), Some(_), Some(gid), Some(membros)) = (c.next(), c.next(), c.next(), c.next())
        else {
            continue;
        };
        let Some(fixo) = GRUPOS_SO_PRIVILEGIADOS.iter().find(|p| **p == g) else {
            continue;
        };
        let pelo_gid = gid.parse::<u32>().ok() == Some(gid_principal);
        let pelo_nome = membros.split(',').any(|m| m == nome);
        if (pelo_gid || pelo_nome) && !saida.iter().any(|s| s == fixo) {
            saida.push((*fixo).to_owned());
        }
    }
    saida
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn hidepid_lido_da_montagem_certa() {
        let m = "22 1 0:21 / /sys rw - sysfs sysfs rw\n23 1 0:22 / /proc rw,nosuid shared:12 - proc proc rw\n";
        assert_eq!(hidepid_de_mountinfo(m), (EstadoHidepid::Inativo, false));
        let m2 = format!("{m}99 23 0:50 / /proc rw - proc proc rw,hidepid=invisible,gid=4\n");
        assert_eq!(hidepid_de_mountinfo(&m2), (EstadoHidepid::Ativo, true));
        let m3 = "23 1 0:22 / /proc rw - proc proc rw,hidepid=1\n";
        assert_eq!(hidepid_de_mountinfo(m3), (EstadoHidepid::Parcial, false));
        assert_eq!(
            hidepid_de_mountinfo("lixo\n"),
            (EstadoHidepid::Desconhecido, false)
        );
    }

    #[test]
    fn grupos_so_da_lista_fixa() {
        let passwd =
            "root:x:0:0::/root:/bin/bash\nnucleo-servico:x:990:990::/var/lib/x:/usr/sbin/nologin\n";
        assert_eq!(
            conta_por_uid(passwd, 990),
            Some(("nucleo-servico".to_owned(), 990))
        );
        let group = "sudo:x:27:alguem,nucleo-servico\ndocker:x:990:\nqualquer:x:5:nucleo-servico\nadm:x:4:outro\n";
        assert_eq!(
            grupos_privilegiados(group, "nucleo-servico", 990),
            vec!["sudo".to_owned(), "docker".to_owned()]
        );
    }
}
