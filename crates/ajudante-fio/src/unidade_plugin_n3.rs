//! Unidade `orq-app@<unidade>` dos plugins de nível 3 (F4 da frente de plugins,;
//! desenho em `docs/apps-nivel3-desenho.md`).
//!
//! Domínio puro, compartilhado pelo `servico` (que escreve o `pedido.json`) e pelo `ajudante`
//! (que o lê como **não confiável**, poda pelos tetos dele e gera as unidades):
//!
//! - [`conferir_pedido_n3`]: parse estrito do `pedido.json` (`<= 4 KiB`, campo desconhecido
//!   recusa), runtime da lista fechada, `entrada` relativa sem `..`, recursos podados pelos tetos;
//! - [`gerar_diretivas_unidade_plugin_n3`]: a seção `[Service]` endurecida (sem rede, sem disco
//!   persistente, sem área montada, código somente leitura do pacote conferido);
//! - [`gerar_unidade_soquete_n3`]: `orq-app@<unidade>.socket`, o `app.sock` criado pelo systemd
//!   (ativação por soquete) dentro da pasta da unidade no `servico`, dono o `servico`, `0600`;
//! - [`gerar_unidades_parada_n3`]: o par `orq-app-parar@<unidade>.path` + `.service` que para a
//!   unidade quando o `servico` cria o marcador na pasta dele (o `servico` só **para**; nunca
//!   inicia nem muda unidade);
//! - [`renderizar_unidades_n3`]: o texto final das quatro, o mesmo que o executor escreve e que o
//!   `nucleo-ajudante-unidades-n3` imprime para o roteiro de VM.
//!
//! **Canal (A1).** O app roda como `DynamicUser` (uid aleatório): não pode criar soquete
//! na pasta do `servico`, e o `servico` não pode entrar num grupo que só existe enquanto a unidade
//! roda. Por isso nenhum dos dois cria nada na pasta do outro:
//!
//! - `app.sock` (núcleo → app) é do systemd: `ListenStream=<pasta_run>/<unidade>/app.sock`,
//!   `SocketUser`/`SocketGroup` do `servico`, `SocketMode=0600`; o app recebe o descritor pronto
//!   (`LISTEN_FDS`, fd 3) e nunca vê o caminho. Só o `servico` (e root) conecta;
//! - `nucleo.sock` (app → núcleo) é do `servico`, em `<pasta_run>/<unidade>/canal/` (`0711`, só
//!   esse soquete). A unidade monta só essa subpasta em `/run/nucleo`; a pasta da unidade
//!   (`0700`, do `servico`) fecha o caminho para qualquer outro usuário local, e a credencial
//!   (`<pasta_run>/<unidade>/credencial`) fica fora da montagem (o PID 1 a copia por
//!   `LoadCredential`).
//!
//! O app não escreve em lugar nenhum fora do `/tmp` privado (que conta na memória).
//!
//! O fio do ajudante não muda: `AppUnidadeGerir { app_slug: <unidade>, .. }`.

use serde::{Deserialize, Serialize};

use crate::erro::ErroProtocolo;
use crate::protocolo::{ClasseOom, DiretivasUnidadeSystemd, oom_score_adjust};

/// Versão do `pedido.json`.
pub const VERSAO_PEDIDO_N3: u8 = 1;
/// Teto do `pedido.json`.
pub const MAX_PEDIDO_N3_BYTES: usize = 4 * 1024;
/// Nome do pedido na pasta do pacote (`<pasta_pacotes>/<unidade>/pedido.json`).
pub const NOME_PEDIDO_N3: &str = "pedido.json";
/// Tetos fixos (o `ajudante.toml` só pode baixar).
pub const TETO_MEMORIA_N3_MB: u32 = 512;
pub const TETO_CPU_N3_PCT: u16 = 100;
pub const TETO_TAREFAS_N3: u32 = 64;
/// Limites fixos de arquivo (o único gravável é o `/tmp` privado, que conta na memória).
pub const LIMITE_NOFILE_N3: u32 = 256;
pub const LIMITE_FSIZE_N3_BYTES: u64 = 16 * 1024 * 1024;
/// Onde o ajudante guarda o código conferido (`<raiz>/<unidade>/<resumo>/`, do root, `0755`).
pub const RAIZ_CODIGO_N3: &str = "/var/lib/orq-apps";
/// Onde o código aparece dentro da unidade.
pub const MONTAGEM_CODIGO_N3: &str = "/opt/app";
/// Onde a subpasta `canal` (só o `nucleo.sock` do `servico`) aparece dentro da unidade.
pub const MONTAGEM_CANAL_N3: &str = "/run/nucleo";
/// Subpasta de `<pasta_run>/<unidade>` montada na unidade (só o `nucleo.sock`).
pub const PASTA_CANAL_N3: &str = "canal";
/// Soquete do app, criado pelo systemd em `<pasta_run>/<unidade>/` (fora da montagem).
pub const NOME_SOQUETE_APP_N3: &str = "app.sock";
/// Subpasta de `pasta_run` onde o `servico` cria os marcadores de parada.
pub const PASTA_MARCADORES_N3: &str = "parar";
/// Prefixo das unidades de plugin.
pub const PREFIXO_UNIDADE_N3: &str = "pl";

/// Runtimes aceitos (lista fechada; o binário vem do `ajudante.toml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeN3 {
    Node,
}

impl RuntimeN3 {
    pub const fn as_str(self) -> &'static str {
        match self {
            RuntimeN3::Node => "node",
        }
    }

    /// Runtime com JIT não sobe com `MemoryDenyWriteExecute=yes`.
    pub const fn precisa_jit(self) -> bool {
        match self {
            RuntimeN3::Node => true,
        }
    }

    pub const fn extensoes(self) -> &'static [&'static str] {
        match self {
            RuntimeN3::Node => &["mjs", "js"],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecursosPedidoN3 {
    pub memoria_mb: u32,
    pub cpu_pct: u16,
    pub tarefas: u32,
}

/// `pedido.json`, como o `servico` escreve.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PedidoN3 {
    pub v: u8,
    /// `uid` do plugin (32 hex); a unidade tem de ser `pl` + os 30 primeiros.
    pub uid: String,
    pub resumo_sha256: String,
    pub runtime: RuntimeN3,
    pub entrada: String,
    pub recursos: RecursosPedidoN3,
}

/// Tetos do ajudante (do `ajudante.toml`, cada um `<=` o teto fixo).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TetosN3 {
    pub memoria_mb: u32,
    pub cpu_pct: u16,
    pub tarefas: u32,
}

impl Default for TetosN3 {
    fn default() -> Self {
        Self {
            memoria_mb: TETO_MEMORIA_N3_MB,
            cpu_pct: TETO_CPU_N3_PCT,
            tarefas: TETO_TAREFAS_N3,
        }
    }
}

/// Pedido conferido e podado, pronto para gerar a unidade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnidadeN3Conferida {
    pub unidade: String,
    pub uid: String,
    pub resumo_sha256: String,
    pub runtime: RuntimeN3,
    pub entrada: String,
    pub memoria_mb: u32,
    pub cpu_pct: u16,
    pub tarefas: u32,
}

fn invalido(codigo: &str, msg: &str) -> ErroProtocolo {
    ErroProtocolo::invalido(codigo, msg).com_regra("F4-N3")
}

fn eh_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `pl` + 30 hex minúsculos.
pub fn eh_unidade_n3(s: &str) -> bool {
    s.len() == 32 && s.starts_with(PREFIXO_UNIDADE_N3) && eh_hex(&s[2..], 30)
}

/// Caminho relativo seguro: segmentos de `[A-Za-z0-9._-]`, sem vazio, `.`, `..` nem oculto,
/// até 8 níveis e 200 bytes.
fn caminho_relativo_seguro(rel: &str) -> bool {
    if rel.is_empty() || rel.len() > 200 {
        return false;
    }
    let segs: Vec<&str> = rel.split('/').collect();
    segs.len() <= 8
        && segs.iter().all(|s| {
            !s.is_empty()
                && !s.starts_with('.')
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        })
}

/// Caminho absoluto sem nada que o systemd interprete (`%`, `:`, espaço, aspas, `\`, `$`),
/// sem `.`/`..` e sem `/` no fim.
pub fn caminho_absoluto_seguro(p: &str) -> bool {
    p.len() > 1
        && p.len() <= 200
        && p.starts_with('/')
        && !p.ends_with('/')
        && p[1..].split('/').all(|s| {
            !s.is_empty()
                && s != "."
                && s != ".."
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        })
}

/// Confere o `pedido.json` da `unidade` (bytes lidos pelo ajudante) e poda pelos `tetos`.
pub fn conferir_pedido_n3(
    unidade: &str,
    bytes: &[u8],
    tetos: &TetosN3,
) -> Result<UnidadeN3Conferida, ErroProtocolo> {
    if !eh_unidade_n3(unidade) {
        return Err(invalido(
            "ajudante.n3_unidade_invalida",
            "Unidade de plugin deve ser pl + 30 hex minúsculos.",
        ));
    }
    if bytes.len() > MAX_PEDIDO_N3_BYTES {
        return Err(invalido(
            "ajudante.n3_pedido_grande",
            "pedido.json passa de 4 KiB.",
        ));
    }
    let p: PedidoN3 = serde_json::from_slice(bytes).map_err(|_| {
        invalido(
            "ajudante.n3_pedido_invalido",
            "pedido.json fora do formato.",
        )
    })?;
    if p.v != VERSAO_PEDIDO_N3 {
        return Err(invalido(
            "ajudante.n3_pedido_invalido",
            "Versão do pedido.json não suportada.",
        ));
    }
    if !eh_hex(&p.uid, 32) || unidade.get(2..) != p.uid.get(..30) {
        return Err(invalido(
            "ajudante.n3_pedido_invalido",
            "uid do pedido.json não é o da unidade.",
        ));
    }
    if !eh_hex(&p.resumo_sha256, 64) {
        return Err(invalido(
            "ajudante.n3_pedido_invalido",
            "resumo_sha256 deve ter 64 hex minúsculos.",
        ));
    }
    let ext_ok = p
        .entrada
        .rsplit_once('.')
        .is_some_and(|(_, e)| p.runtime.extensoes().contains(&e));
    if !caminho_relativo_seguro(&p.entrada) || !ext_ok {
        return Err(invalido(
            "ajudante.n3_entrada_invalida",
            "entrada deve ser caminho relativo seguro com a extensão do runtime.",
        ));
    }
    let r = p.recursos;
    if r.memoria_mb == 0 || r.cpu_pct == 0 || r.tarefas == 0 {
        return Err(invalido(
            "ajudante.limites_cgroup_invalidos",
            "Recursos do plugin devem ser positivos.",
        ));
    }
    let teto_mem = tetos.memoria_mb.clamp(1, TETO_MEMORIA_N3_MB);
    let teto_cpu = tetos.cpu_pct.clamp(1, TETO_CPU_N3_PCT);
    let teto_tar = tetos.tarefas.clamp(1, TETO_TAREFAS_N3);
    Ok(UnidadeN3Conferida {
        unidade: unidade.to_owned(),
        uid: p.uid,
        resumo_sha256: p.resumo_sha256,
        runtime: p.runtime,
        entrada: p.entrada,
        memoria_mb: r.memoria_mb.min(teto_mem),
        cpu_pct: r.cpu_pct.min(teto_cpu),
        tarefas: r.tarefas.min(teto_tar),
    })
}

/// Pasta do código conferido de uma unidade (`/var/lib/orq-apps/<unidade>/<resumo>`).
pub fn pasta_codigo_n3(c: &UnidadeN3Conferida) -> String {
    format!("{RAIZ_CODIGO_N3}/{}/{}", c.unidade, c.resumo_sha256)
}

/// Seção `[Service]` da unidade `orq-app@<unidade>.service`.
///
/// `binario_runtime` (do `ajudante.toml`) e `pasta_run` (onde o `servico` cria a pasta de canal
/// da unidade) têm de ser caminhos absolutos seguros.
pub fn gerar_diretivas_unidade_plugin_n3(
    c: &UnidadeN3Conferida,
    binario_runtime: &str,
    pasta_run: &str,
) -> Result<DiretivasUnidadeSystemd, ErroProtocolo> {
    if !eh_unidade_n3(&c.unidade) {
        return Err(invalido(
            "ajudante.n3_unidade_invalida",
            "Unidade de plugin deve ser pl + 30 hex minúsculos.",
        ));
    }
    if !caminho_absoluto_seguro(binario_runtime) || !caminho_absoluto_seguro(pasta_run) {
        return Err(invalido(
            "ajudante.n3_caminho_invalido",
            "Binário do runtime e pasta de canal devem ser caminhos absolutos seguros.",
        ));
    }
    if !caminho_relativo_seguro(&c.entrada) {
        return Err(invalido(
            "ajudante.n3_entrada_invalida",
            "entrada deve ser caminho relativo seguro.",
        ));
    }
    if c.memoria_mb == 0
        || c.memoria_mb > TETO_MEMORIA_N3_MB
        || c.cpu_pct == 0
        || c.cpu_pct > TETO_CPU_N3_PCT
        || c.tarefas == 0
        || c.tarefas > TETO_TAREFAS_N3
    {
        return Err(invalido(
            "ajudante.limites_cgroup_invalidos",
            "Recursos do plugin fora dos tetos.",
        ));
    }
    let d = |k: &str, v: &str| (k.to_owned(), v.to_owned());
    let diretivas = vec![
        d("Type", "simple"),
        // Identidade e arquivos.
        d("DynamicUser", "yes"),
        d("UMask", "0077"),
        d("NoNewPrivileges", "yes"),
        d("RestrictSUIDSGID", "yes"),
        d("CapabilityBoundingSet", ""),
        d("AmbientCapabilities", ""),
        d("ProtectSystem", "strict"),
        d("ProtectHome", "yes"),
        d("PrivateTmp", "yes"),
        d("PrivateDevices", "yes"),
        d("ProtectProc", "invisible"),
        d("ProcSubset", "pid"),
        d("ProtectKernelTunables", "yes"),
        d("ProtectKernelModules", "yes"),
        d("ProtectKernelLogs", "yes"),
        d("ProtectControlGroups", "yes"),
        d("ProtectClock", "yes"),
        d("ProtectHostname", "yes"),
        d("RestrictNamespaces", "yes"),
        d("RestrictRealtime", "yes"),
        d("LockPersonality", "yes"),
        d("RemoveIPC", "yes"),
        d("KeyringMode", "private"),
        d("SystemCallFilter", "@system-service"),
        d(
            "SystemCallFilter",
            "~@privileged @resources @mount @debug @cpu-emulation @obsolete",
        ),
        //  B4: o que `@system-service` deixa em algumas versões e o app não usa.
        d(
            "SystemCallFilter",
            "~@keyring bpf perf_event_open userfaultfd",
        ),
        d("SystemCallArchitectures", "native"),
        d("SystemCallErrorNumber", "EPERM"),
        d(
            "MemoryDenyWriteExecute",
            if c.runtime.precisa_jit() { "no" } else { "yes" },
        ),
        // Rede: nenhuma. Só soquete Unix (o canal com o núcleo).
        d("PrivateNetwork", "yes"),
        d("RestrictAddressFamilies", "AF_UNIX"),
        d("IPAddressDeny", "any"),
        d("IPAccounting", "yes"),
        // Código: só o pacote conferido, somente leitura.
        (
            "BindReadOnlyPaths".to_owned(),
            format!("{}:{MONTAGEM_CODIGO_N3}", pasta_codigo_n3(c)),
        ),
        // Canal app → núcleo: só a subpasta `canal` (o `nucleo.sock`). O `app.sock` chega como
        // descritor pela unidade `.socket` (A1).
        (
            "BindPaths".to_owned(),
            format!(
                "{pasta_run}/{}/{PASTA_CANAL_N3}:{MONTAGEM_CANAL_N3}",
                c.unidade
            ),
        ),
        ("Sockets".to_owned(), nome_soquete_n3(&c.unidade)),
        d("WorkingDirectory", MONTAGEM_CODIGO_N3),
        (
            "LoadCredential".to_owned(),
            format!("credencial:{pasta_run}/{}/credencial", c.unidade),
        ),
        d("Environment", "NODE_ENV=production"),
        (
            "ExecStart".to_owned(),
            format!("{binario_runtime} {MONTAGEM_CODIGO_N3}/{}", c.entrada),
        ),
        // Recursos.
        ("MemoryMax".to_owned(), format!("{}M", c.memoria_mb)),
        d("MemorySwapMax", "0"),
        ("CPUQuota".to_owned(), format!("{}%", c.cpu_pct)),
        ("TasksMax".to_owned(), c.tarefas.to_string()),
        ("LimitNOFILE".to_owned(), LIMITE_NOFILE_N3.to_string()),
        ("LimitFSIZE".to_owned(), LIMITE_FSIZE_N3_BYTES.to_string()),
        d("LimitCORE", "0"),
        (
            "OOMScoreAdjust".to_owned(),
            oom_score_adjust(ClasseOom::SessaoAgente).to_string(),
        ),
        // Reinício contido.
        d("Restart", "on-failure"),
        d("RestartSec", "5"),
    ];
    // Ordem estável; nenhuma interpolação de shell (ExecStart é argv simples).
    Ok(DiretivasUnidadeSystemd {
        nome_unidade: format!("orq-app@{}.service", c.unidade),
        diretivas,
    })
}

/// Seção `[Unit]` da unidade de plugin (limite de reinício fica aqui no systemd atual). A unidade
/// pede o próprio `.socket` (sem ele o app não tem por onde ouvir).
pub fn secao_unit_plugin_n3(c: &UnidadeN3Conferida) -> String {
    let s = nome_soquete_n3(&c.unidade);
    format!(
        "[Unit]\nDescription=Plugin de nível 3 {}\nRequires={s}\nAfter={s}\n\
         StartLimitIntervalSec=300\nStartLimitBurst=3\n",
        c.unidade
    )
}

/// `orq-app@<unidade>.socket`.
pub fn nome_soquete_n3(unidade: &str) -> String {
    format!("orq-app@{unidade}.socket")
}

/// Unidade `.socket` do `app.sock` (A1): o systemd cria o soquete na pasta da unidade no
/// `servico` (que já existe, `0700`, do `servico`), com dono `uid_servico:gid_servico` e `0600`;
/// o app recebe só o descritor. Sem `[Install]`: sobe junto com o `.service` (`Requires=`).
/// Devolve `(nome, texto)`.
pub fn gerar_unidade_soquete_n3(
    unidade: &str,
    pasta_run: &str,
    uid_servico: u32,
    gid_servico: u32,
) -> Result<(String, String), ErroProtocolo> {
    if !eh_unidade_n3(unidade) {
        return Err(invalido(
            "ajudante.n3_unidade_invalida",
            "Unidade de plugin deve ser pl + 30 hex minúsculos.",
        ));
    }
    if !caminho_absoluto_seguro(pasta_run) {
        return Err(invalido(
            "ajudante.n3_caminho_invalido",
            "Pasta de canal deve ser caminho absoluto seguro.",
        ));
    }
    if uid_servico == 0 || gid_servico == 0 {
        return Err(invalido(
            "ajudante.n3_caminho_invalido",
            "O dono do app.sock é o servico, nunca root.",
        ));
    }
    let texto = format!(
        "[Unit]\nDescription=Canal app.sock do plugin {unidade} (só o servico conecta)\n\n\
         [Socket]\nListenStream={pasta_run}/{unidade}/{NOME_SOQUETE_APP_N3}\n\
         FileDescriptorName=app\nSocketUser={uid_servico}\nSocketGroup={gid_servico}\n\
         SocketMode=0600\nDirectoryMode=0700\nRemoveOnStop=yes\nAccept=no\n\
         Service=orq-app@{unidade}.service\n"
    );
    Ok((nome_soquete_n3(unidade), texto))
}

/// As quatro unidades de um plugin, na ordem em que o executor escreve: `.service` do app,
/// `.socket` do app, `.path` e `.service` da parada. Mesmo texto que vai para o disco.
pub fn renderizar_unidades_n3(
    c: &UnidadeN3Conferida,
    binario_runtime: &str,
    pasta_run: &str,
    binario_systemctl: &str,
    uid_servico: u32,
    gid_servico: u32,
) -> Result<Vec<(String, String)>, ErroProtocolo> {
    let d = gerar_diretivas_unidade_plugin_n3(c, binario_runtime, pasta_run)?;
    let texto_app = format!(
        "{}\n{}\n",
        secao_unit_plugin_n3(c),
        d.renderizar_secao_service()
    );
    let (nome_sock, texto_sock) =
        gerar_unidade_soquete_n3(&c.unidade, pasta_run, uid_servico, gid_servico)?;
    let (nome_path, texto_path, nome_parar, texto_parar) =
        gerar_unidades_parada_n3(&c.unidade, pasta_run, binario_systemctl)?;
    Ok(vec![
        (d.nome_unidade, texto_app),
        (nome_sock, texto_sock),
        (nome_path, texto_path),
        (nome_parar, texto_parar),
    ])
}

/// Par de unidades da parada pelo marcador: `.path` vigia `<pasta_run>/parar/<unidade>`; o
/// `.service` (oneshot) para `orq-app@<unidade>.service`. Devolve `(nome_path, texto_path,
/// nome_service, texto_service)`.
pub fn gerar_unidades_parada_n3(
    unidade: &str,
    pasta_run: &str,
    binario_systemctl: &str,
) -> Result<(String, String, String, String), ErroProtocolo> {
    if !eh_unidade_n3(unidade) {
        return Err(invalido(
            "ajudante.n3_unidade_invalida",
            "Unidade de plugin deve ser pl + 30 hex minúsculos.",
        ));
    }
    if !caminho_absoluto_seguro(pasta_run) || !caminho_absoluto_seguro(binario_systemctl) {
        return Err(invalido(
            "ajudante.n3_caminho_invalido",
            "Pasta de canal e systemctl devem ser caminhos absolutos seguros.",
        ));
    }
    let nome_path = format!("orq-app-parar@{unidade}.path");
    let nome_service = format!("orq-app-parar@{unidade}.service");
    let texto_path = format!(
        "[Unit]\nDescription=Marcador de parada do plugin {unidade}\n\n\
         [Path]\nPathExists={pasta_run}/{PASTA_MARCADORES_N3}/{unidade}\nUnit={nome_service}\n\n\
         [Install]\nWantedBy=paths.target\n"
    );
    let texto_service = format!(
        "[Unit]\nDescription=Para o plugin {unidade} (marcador do servico)\n\n\
         [Service]\nType=oneshot\nExecStart={binario_systemctl} stop --no-block orq-app@{unidade}.socket \
         orq-app@{unidade}.service\n\
         NoNewPrivileges=yes\nPrivateNetwork=yes\nProtectSystem=strict\nProtectHome=yes\n"
    );
    Ok((nome_path, texto_path, nome_service, texto_service))
}

#[cfg(test)]
mod testes {
    use super::*;

    const U: &str = "pl0123456789abcdef0123456789abcd";

    fn pedido(v: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&v).unwrap_or_default()
    }

    fn bom() -> serde_json::Value {
        serde_json::json!({
            "v": 1,
            "uid": format!("{}ef", &U[2..]),
            "resumo_sha256": "a".repeat(64),
            "runtime": "node",
            "entrada": "srv/servidor.mjs",
            "recursos": { "memoria_mb": 256, "cpu_pct": 50, "tarefas": 32 }
        })
    }

    #[test]
    fn pedido_bom_passa_e_hostil_e_podado_ou_recusado() {
        let c = conferir_pedido_n3(U, &pedido(bom()), &TetosN3::default());
        assert!(c.is_ok(), "{c:?}");
        // Recurso enorme: podado pelo teto do ajudante.
        let mut v = bom();
        v["recursos"] =
            serde_json::json!({ "memoria_mb": 99999, "cpu_pct": 9999, "tarefas": 9999 });
        let tetos = TetosN3 {
            memoria_mb: 128,
            cpu_pct: 25,
            tarefas: 16,
        };
        let c = conferir_pedido_n3(U, &pedido(v), &tetos);
        assert_eq!(
            c.as_ref()
                .map(|c| (c.memoria_mb, c.cpu_pct, c.tarefas))
                .ok(),
            Some((128, 25, 16))
        );
        // Teto do toml acima do fixo vale o fixo.
        let mut v = bom();
        v["recursos"]["memoria_mb"] = serde_json::json!(4096);
        let c = conferir_pedido_n3(
            U,
            &pedido(v),
            &TetosN3 {
                memoria_mb: 100_000,
                ..TetosN3::default()
            },
        );
        assert_eq!(c.map(|c| c.memoria_mb).ok(), Some(TETO_MEMORIA_N3_MB));

        for (rotulo, mexer) in [
            (
                "entrada com ..",
                serde_json::json!({ "entrada": "../x.mjs" }),
            ),
            (
                "entrada absoluta",
                serde_json::json!({ "entrada": "/bin/sh" }),
            ),
            (
                "entrada oculta",
                serde_json::json!({ "entrada": ".x/a.mjs" }),
            ),
            (
                "entrada com espaço",
                serde_json::json!({ "entrada": "a.mjs --x" }),
            ),
            ("entrada com %", serde_json::json!({ "entrada": "%h.mjs" })),
            ("extensão errada", serde_json::json!({ "entrada": "a.sh" })),
            ("runtime fora", serde_json::json!({ "runtime": "python" })),
            (
                "resumo curto",
                serde_json::json!({ "resumo_sha256": "abc" }),
            ),
            ("versão 2", serde_json::json!({ "v": 2 })),
            ("uid de outro", serde_json::json!({ "uid": "f".repeat(32) })),
            ("uid curto", serde_json::json!({ "uid": &U[2..] })),
            ("campo a mais", serde_json::json!({ "rede": ["x"] })),
            (
                "recurso zero",
                serde_json::json!({ "recursos": { "memoria_mb": 0, "cpu_pct": 1, "tarefas": 1 } }),
            ),
        ] {
            let mut v = bom();
            if let (Some(o), Some(m)) = (v.as_object_mut(), mexer.as_object()) {
                for (k, x) in m {
                    o.insert(k.clone(), x.clone());
                }
            }
            assert!(
                conferir_pedido_n3(U, &pedido(v), &TetosN3::default()).is_err(),
                "{rotulo}"
            );
        }
        assert!(conferir_pedido_n3("meu-app", &pedido(bom()), &TetosN3::default()).is_err());
        assert!(
            conferir_pedido_n3(U, &[b' '; MAX_PEDIDO_N3_BYTES + 1], &TetosN3::default()).is_err()
        );
    }

    #[test]
    fn unidade_endurecida_sem_rede_sem_disco_e_com_limites() {
        let c = conferir_pedido_n3(U, &pedido(bom()), &TetosN3::default());
        assert!(c.is_ok(), "{c:?}");
        let Ok(c) = c else { return };
        let u = gerar_diretivas_unidade_plugin_n3(&c, "/usr/bin/node", "/run/orquestrador/apps-n3");
        assert!(u.is_ok(), "{u:?}");
        let Ok(u) = u else { return };
        assert_eq!(u.nome_unidade, format!("orq-app@{U}.service"));
        for (k, v) in [
            ("DynamicUser", "yes"),
            ("PrivateNetwork", "yes"),
            ("RestrictAddressFamilies", "AF_UNIX"),
            ("IPAddressDeny", "any"),
            ("ProtectSystem", "strict"),
            ("ProtectHome", "yes"),
            ("PrivateTmp", "yes"),
            ("ProtectProc", "invisible"),
            ("NoNewPrivileges", "yes"),
            ("CapabilityBoundingSet", ""),
            ("MemoryMax", "256M"),
            ("MemorySwapMax", "0"),
            ("CPUQuota", "50%"),
            ("TasksMax", "32"),
            ("LimitNOFILE", "256"),
            ("MemoryDenyWriteExecute", "no"),
        ] {
            assert_eq!(u.obter(k), Some(v), "{k}");
        }
        assert_eq!(
            u.obter("ExecStart"),
            Some("/usr/bin/node /opt/app/srv/servidor.mjs")
        );
        assert_eq!(
            u.obter("BindReadOnlyPaths"),
            Some(format!("/var/lib/orq-apps/{U}/{}:/opt/app", "a".repeat(64)).as_str())
        );
        //  A1: só a subpasta `canal` (o `nucleo.sock`) entra na unidade; o `app.sock` vem
        // da unidade `.socket`; a credencial fica fora da montagem.
        assert_eq!(
            u.obter("BindPaths"),
            Some(format!("/run/orquestrador/apps-n3/{U}/canal:/run/nucleo").as_str())
        );
        assert_eq!(
            u.obter("Sockets"),
            Some(format!("orq-app@{U}.socket").as_str())
        );
        assert_eq!(
            u.obter("LoadCredential"),
            Some(format!("credencial:/run/orquestrador/apps-n3/{U}/credencial").as_str())
        );
        let filtros: Vec<&str> = u
            .diretivas
            .iter()
            .filter(|(k, _)| k == "SystemCallFilter")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(
            filtros,
            [
                "@system-service",
                "~@privileged @resources @mount @debug @cpu-emulation @obsolete",
                "~@keyring bpf perf_event_open userfaultfd",
            ]
        );
        // Sem estado em disco, sem pasta própria gravável e sem área montada: o app não escreve
        // fora do `/tmp` privado.
        for proibida in [
            "StateDirectory",
            "ReadWritePaths",
            "CacheDirectory",
            "LogsDirectory",
            "RuntimeDirectory",
            "ConfigurationDirectory",
            "BindReadWritePaths",
        ] {
            assert!(u.obter(proibida).is_none(), "{proibida}");
        }
        let texto = u.renderizar_secao_service();
        // Nenhum caminho começa nas áreas (`/srv/...`); `/opt/app/srv/servidor.mjs` (a entrada do
        // pacote) é dentro do app e não conta.
        assert!(
            !texto
                .split(|ch: char| ch.is_whitespace() || ch == '=' || ch == ':')
                .any(|t| t.starts_with("/srv/")),
            "nenhuma área montada: {texto}"
        );
        // Caminhos com o que o systemd interpreta: recusa.
        for ruim in ["/usr/bin/no de", "/usr/%h/node", "relativo/node", "/a/../b"] {
            assert!(
                gerar_diretivas_unidade_plugin_n3(&c, ruim, "/run/x").is_err(),
                "{ruim}"
            );
        }
        // Limite acima do teto fixo (conferida montada à mão): recusa.
        let mut gorda = c.clone();
        gorda.memoria_mb = TETO_MEMORIA_N3_MB + 1;
        assert!(gerar_diretivas_unidade_plugin_n3(&gorda, "/usr/bin/node", "/run/x").is_err());
    }

    #[test]
    fn soquete_do_app_e_do_servico_e_fechado() {
        let r = gerar_unidade_soquete_n3(U, "/run/orquestrador/apps-n3", 990, 991);
        assert!(r.is_ok(), "{r:?}");
        let Ok((nome, texto)) = r else { return };
        assert_eq!(nome, format!("orq-app@{U}.socket"));
        for linha in [
            format!("ListenStream=/run/orquestrador/apps-n3/{U}/app.sock"),
            "SocketUser=990".to_owned(),
            "SocketGroup=991".to_owned(),
            "SocketMode=0600".to_owned(),
            "DirectoryMode=0700".to_owned(),
            "Accept=no".to_owned(),
            "RemoveOnStop=yes".to_owned(),
            format!("Service=orq-app@{U}.service"),
        ] {
            assert!(texto.lines().any(|l| l == linha), "{linha}\n{texto}");
        }
        assert!(!texto.contains("[Install]"), "não sobe sozinho no boot");
        // Nunca do root; caminho e unidade conferidos.
        assert!(gerar_unidade_soquete_n3(U, "/run/x", 0, 991).is_err());
        assert!(gerar_unidade_soquete_n3(U, "/run/x", 990, 0).is_err());
        assert!(gerar_unidade_soquete_n3(U, "/run/a b", 990, 991).is_err());
        assert!(gerar_unidade_soquete_n3("x", "/run/x", 990, 991).is_err());
    }

    #[test]
    fn renderizar_da_as_quatro_unidades_ligadas_entre_si() {
        let c = conferir_pedido_n3(U, &pedido(bom()), &TetosN3::default());
        assert!(c.is_ok(), "{c:?}");
        let Ok(c) = c else { return };
        let r = renderizar_unidades_n3(
            &c,
            "/usr/bin/node",
            "/run/orquestrador/apps-n3",
            "/usr/bin/systemctl",
            990,
            990,
        );
        assert!(r.is_ok(), "{r:?}");
        let Ok(v) = r else { return };
        let nomes: Vec<&str> = v.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            nomes,
            [
                format!("orq-app@{U}.service"),
                format!("orq-app@{U}.socket"),
                format!("orq-app-parar@{U}.path"),
                format!("orq-app-parar@{U}.service"),
            ]
        );
        let app = &v[0].1;
        for linha in [
            "[Unit]".to_owned(),
            format!("Requires=orq-app@{U}.socket"),
            format!("After=orq-app@{U}.socket"),
            "[Service]".to_owned(),
            format!("Sockets=orq-app@{U}.socket"),
            format!("BindPaths=/run/orquestrador/apps-n3/{U}/canal:/run/nucleo"),
        ] {
            assert!(app.lines().any(|l| l == linha), "{linha}\n{app}");
        }
    }

    #[test]
    fn parada_pelo_marcador_so_para() {
        let r = gerar_unidades_parada_n3(U, "/run/orquestrador/apps-n3", "/usr/bin/systemctl");
        assert!(r.is_ok(), "{r:?}");
        let Ok((np, tp, ns, ts)) = r else { return };
        assert_eq!(np, format!("orq-app-parar@{U}.path"));
        assert_eq!(ns, format!("orq-app-parar@{U}.service"));
        assert!(tp.contains(&format!("PathExists=/run/orquestrador/apps-n3/parar/{U}")));
        // Para o `.socket` junto: senão uma conexão no `app.sock` reativaria o app.
        assert!(ts.contains(&format!(
            "ExecStart=/usr/bin/systemctl stop --no-block orq-app@{U}.socket orq-app@{U}.service"
        )));
        assert!(!ts.contains(" start"), "o marcador nunca inicia");
        assert!(gerar_unidades_parada_n3("x", "/run/a", "/usr/bin/systemctl").is_err());
    }
}
