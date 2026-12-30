//! Leitura confinada de arquivo regular dentro de uma raiz permitida no nó (`area.arquivo_ler`).
//!
//! Usada pelo servidor quando um arquivo citado ou aberto em uma sessão que rodou neste nó
//! precisa ser lido ou baixado diretamente do nó (ex.: arquivo recém-criado no PC/notebook que
//! ainda não foi enviado para a VPS).
//!
//! Regras de segurança (falha fechada):
//! - `raiz` exige política local válida (`M-12`) e precisa estar dentro de `politica.pastas_permitidas`
//!   (nunca a raiz do sistema operacional);
//! - `caminho` é estritamente relativo, sem barra inicial, sem `\`, sem controle/NUL e sem `.`/`..`;
//! - `.git` e itens sensíveis (`PS-A6`) são recusados aqui também (defesa em profundidade);
//! - nenhum link simbólico é seguido em nenhum componente dentro de `raiz`, conferido componente a
//!   componente + `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` + conferência `(dev, ino)` pós-abertura;
//! - somente arquivo regular, leitura por fatias de até `ARQUIVO_LER_MAX_FATIA_BYTES` (`1 MiB`) e
//!   tamanho total até `ARQUIVO_LER_MAX_TOTAL_BYTES` (`100 MiB`).

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
#[cfg(not(unix))]
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::caminhos;
use crate::contrato::{self, CodigoErro, Erro};
use crate::nucleo::Motor;
use crate::politica::Politica;

fn campo(c: &str) -> Erro {
    let mut e = Erro::novo(
        contrato::CAMPO_INVALIDO,
        format!("Campo ausente ou inválido: {c}."),
    );
    e.detalhes = Some(json!({ "campo": c }));
    e
}

fn erro_codigo(c: CodigoErro, msg: &str) -> Erro {
    Erro::novo(c, msg)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NivelSensivel {
    Normal,
    OcultoGit,
    Trancado,
}

fn eh_chave_ssh_privada(n: &str) -> bool {
    if n.ends_with(".pub") {
        return false;
    }
    for pref in ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"] {
        if n == pref {
            return true;
        }
        if let Some(resto) = n.strip_prefix(pref)
            && resto.starts_with(['_', '-', '.'])
        {
            return true;
        }
    }
    false
}

fn componente_trancado(n: &str, anterior: Option<&str>) -> bool {
    const PASTAS_OU_EXATOS: &[&str] = &[
        ".secrets",
        ".ssh",
        ".gnupg",
        ".aws",
        ".azure",
        ".kube",
        ".docker",
        ".password-store",
        ".env",
        ".envrc",
        ".npmrc",
        ".yarnrc.yml",
        ".pypirc",
        ".netrc",
        "_netrc",
        ".git-credentials",
        ".pgpass",
        ".my.cnf",
        "auth.json",
    ];
    const EXTENSOES: &[&str] = &[
        ".env",
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".jks",
        ".keystore",
        ".kdbx",
        ".cookies",
    ];
    if PASTAS_OU_EXATOS.contains(&n) || EXTENSOES.iter().any(|e| n.ends_with(e)) {
        return true;
    }
    if n == "gcloud" && anterior == Some(".config") {
        return true;
    }
    if n == "settings.local.json" && anterior == Some(".claude") {
        return true;
    }
    if let Some(resto) = n.strip_prefix(".env.") {
        return !matches!(resto, "example" | "sample" | "template" | "dist");
    }
    if eh_chave_ssh_privada(n) {
        return true;
    }
    if n.ends_with(".json")
        && (n.starts_with("credentials")
            || n.ends_with("-credentials.json")
            || n.starts_with("service-account")
            || n.starts_with("token")
            || n.starts_with("cookies")
            || n.starts_with("storage-state")
            || n.starts_with("storagestate"))
    {
        return true;
    }
    false
}

fn classificar_sensivel(segs: &[&str]) -> NivelSensivel {
    let baixos: Vec<String> = segs.iter().map(|s| s.to_lowercase()).collect();
    if baixos.iter().any(|s| s == ".git") {
        return NivelSensivel::OcultoGit;
    }
    let mut anterior: Option<&str> = None;
    for s in &baixos {
        if componente_trancado(s, anterior) {
            return NivelSensivel::Trancado;
        }
        anterior = Some(s.as_str());
    }
    NivelSensivel::Normal
}

fn validar_caminho_relativo(bruto: &str) -> Result<Vec<&str>, Erro> {
    if bruto.is_empty() || bruto.len() > contrato::ARQUIVO_LER_MAX_CAMINHO_BYTES {
        return Err(campo("/caminho"));
    }
    if bruto.starts_with('/')
        || bruto.ends_with('/')
        || bruto.contains('\\')
        || bruto
            .chars()
            .any(|c| c == '\0' || (c as u32) <= 0x1F || (c as u32) == 0x7F)
    {
        return Err(campo("/caminho"));
    }
    let mut segs = Vec::new();
    for seg in bruto.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(campo("/caminho"));
        }
        segs.push(seg);
    }
    if segs.is_empty() {
        return Err(campo("/caminho"));
    }
    Ok(segs)
}

fn etag_do_arquivo(meta: &fs::Metadata, caminho: &str) -> String {
    let mut h = Sha256::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        h.update(meta.dev().to_le_bytes());
        h.update(meta.ino().to_le_bytes());
        h.update(meta.size().to_le_bytes());
        h.update(meta.mtime().to_le_bytes());
        h.update(meta.mtime_nsec().to_le_bytes());
        let _ = caminho;
    }
    #[cfg(not(unix))]
    {
        h.update(meta.len().to_le_bytes());
        if let Some(ms) = mtime_ms(meta) {
            h.update(ms.to_le_bytes());
        }
        h.update(caminho.as_bytes());
    }
    let dig = h.finalize();
    let hex: String = dig.iter().take(12).map(|b| format!("{b:02x}")).collect();
    format!("\"no-{hex}\"")
}

fn mtime_ms(meta: &fs::Metadata) -> Option<i64> {
    let t = meta.modified().ok()?;
    let d = t.duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(d.as_millis()).ok()
}

fn ler_fatia_arquivo(arquivo: &mut File, inicio: u64, tamanho: usize) -> io::Result<Vec<u8>> {
    if tamanho == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; tamanho];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let mut lido = 0usize;
        while lido < tamanho {
            match arquivo.read_at(&mut buf[lido..], inicio.saturating_add(lido as u64)) {
                Ok(0) => break,
                Ok(n) => lido += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        buf.truncate(lido);
        Ok(buf)
    }
    #[cfg(not(unix))]
    {
        arquivo.seek(SeekFrom::Start(inicio))?;
        let mut lido = 0usize;
        while lido < tamanho {
            match arquivo.read(&mut buf[lido..]) {
                Ok(0) => break,
                Ok(n) => lido += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        buf.truncate(lido);
        Ok(buf)
    }
}

fn abrir_confinado(raiz_real: &Path, segs: &[&str]) -> Result<(File, fs::Metadata), Erro> {
    let mut cur = PathBuf::from(raiz_real);
    let ultimo = segs.len().saturating_sub(1);
    for (i, seg) in segs.iter().enumerate() {
        cur.push(seg);
        let meta = match fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(erro_codigo(
                    contrato::NO_ARQUIVO_NAO_ENCONTRADO,
                    "Arquivo ou pasta não encontrado.",
                ));
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                return Err(erro_codigo(
                    contrato::NO_ARQUIVO_FORA_DA_AREA,
                    "Sem permissão do sistema operacional para ler o item.",
                ));
            }
            Err(_) => {
                return Err(erro_codigo(
                    contrato::NO_ARQUIVO_NAO_ENCONTRADO,
                    "Arquivo ou pasta não encontrado.",
                ));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(erro_codigo(
                contrato::NO_ARQUIVO_LINK_NAO_SEGUIDO,
                "Links simbólicos não são seguidos na leitura de arquivo.",
            ));
        }
        if i < ultimo {
            if !meta.file_type().is_dir() {
                return Err(erro_codigo(
                    contrato::NO_ARQUIVO_NAO_ENCONTRADO,
                    "Arquivo ou pasta não encontrado.",
                ));
            }
        } else {
            if !meta.file_type().is_file() {
                return Err(erro_codigo(
                    contrato::NO_ARQUIVO_NAO_ENCONTRADO,
                    "Arquivo regular não encontrado.",
                ));
            }
            let mut opts = OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
            }
            let arq = opts.open(&cur).map_err(|e| match e.kind() {
                ErrorKind::NotFound => erro_codigo(
                    contrato::NO_ARQUIVO_NAO_ENCONTRADO,
                    "Arquivo ou pasta não encontrado.",
                ),
                ErrorKind::PermissionDenied => erro_codigo(
                    contrato::NO_ARQUIVO_FORA_DA_AREA,
                    "Sem permissão do sistema operacional para ler o item.",
                ),
                _ => {
                    #[cfg(unix)]
                    if e.raw_os_error() == Some(libc::ELOOP) {
                        return erro_codigo(
                            contrato::NO_ARQUIVO_LINK_NAO_SEGUIDO,
                            "Links simbólicos não são seguidos na leitura de arquivo.",
                        );
                    }
                    erro_codigo(contrato::INTERNO, "Falha ao abrir arquivo para leitura.")
                }
            })?;
            let meta_aberto = arq.metadata().map_err(|_| {
                erro_codigo(contrato::INTERNO, "Falha ao ler metadados do arquivo.")
            })?;
            if !meta_aberto.file_type().is_file() {
                return Err(erro_codigo(
                    contrato::NO_ARQUIVO_NAO_ENCONTRADO,
                    "Arquivo regular não encontrado.",
                ));
            }
            // Confere que o arquivo aberto é exatamente o mesmo inspecionado (evita TOCTOU)
            // e que o caminho canônico permanece estritamente dentro da raiz permitida.
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta_aberto.dev() != meta.dev() || meta_aberto.ino() != meta.ino() {
                    return Err(erro_codigo(
                        contrato::NO_ARQUIVO_FORA_DA_AREA,
                        "Arquivo trocado durante a abertura confinada.",
                    ));
                }
            }
            let real_alvo = fs::canonicalize(&cur).map_err(|_| {
                erro_codigo(
                    contrato::NO_ARQUIVO_FORA_DA_AREA,
                    "Não foi possível confirmar confinamento do arquivo.",
                )
            })?;
            if !caminhos::dentro_de(raiz_real, &real_alvo) || real_alvo == raiz_real {
                return Err(erro_codigo(
                    contrato::NO_ARQUIVO_FORA_DA_AREA,
                    "Caminho fora dos limites da área.",
                ));
            }
            return Ok((arq, meta_aberto));
        }
    }
    Err(erro_codigo(
        contrato::NO_ARQUIVO_NAO_ENCONTRADO,
        "Arquivo não encontrado.",
    ))
}

fn executar_com_teto(pol: &Politica, d: &Value, teto_total: u64) -> Result<Value, Erro> {
    pol.exigir_valida()?;
    let raiz = d
        .get("raiz")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| s.len() >= 2 && s.len() <= 1024)
        .ok_or_else(|| campo("/raiz"))?;
    let caminho = d
        .get("caminho")
        .and_then(Value::as_str)
        .ok_or_else(|| campo("/caminho"))?;
    let inicio = match d.get("inicio") {
        None | Some(Value::Null) => 0u64,
        Some(v) => v.as_u64().ok_or_else(|| campo("/inicio"))?,
    };
    let limite = match d.get("limite") {
        None | Some(Value::Null) => contrato::ARQUIVO_LER_MAX_FATIA_BYTES,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| campo("/limite"))?;
            let n_usize = usize::try_from(n).map_err(|_| campo("/limite"))?;
            if n_usize > contrato::ARQUIVO_LER_MAX_FATIA_BYTES {
                return Err(campo("/limite"));
            }
            n_usize
        }
    };

    let segs = validar_caminho_relativo(caminho)?;
    match classificar_sensivel(&segs) {
        NivelSensivel::Normal => {}
        NivelSensivel::OcultoGit => {
            return Err(erro_codigo(
                contrato::NO_ARQUIVO_NAO_ENCONTRADO,
                "Arquivo não encontrado.",
            ));
        }
        NivelSensivel::Trancado => {
            return Err(erro_codigo(
                contrato::NO_ARQUIVO_TRANCADO,
                "Item protegido pela política de segurança (PS-A6).",
            ));
        }
    }

    let raiz_real = pol.conferir_pasta(Path::new(raiz))?;
    if raiz_real.parent().is_none() {
        return Err(erro_codigo(
            contrato::NO_ARQUIVO_FORA_DA_AREA,
            "A raiz do sistema operacional não é aceita como raiz de área.",
        ));
    }

    let (mut arq, meta) = abrir_confinado(&raiz_real, &segs)?;
    let tamanho = meta.len();
    if tamanho > teto_total {
        return Err(erro_codigo(
            contrato::NO_ARQUIVO_GRANDE_DEMAIS,
            "Arquivo ultrapassa o limite permitido para leitura remota.",
        ));
    }
    if inicio > tamanho {
        return Err(erro_codigo(
            contrato::NO_ARQUIVO_FORA_DO_ALCANCE,
            "Deslocamento inicial fora do tamanho do arquivo.",
        ));
    }
    let restante = tamanho.saturating_sub(inicio);
    let a_ler = usize::try_from(restante.min(limite as u64)).unwrap_or(0);
    let bytes = ler_fatia_arquivo(&mut arq, inicio, a_ler)
        .map_err(|_| erro_codigo(contrato::INTERNO, "Falha ao ler bytes do arquivo."))?;
    let fim = inicio.saturating_add(bytes.len() as u64);
    let tem_mais = fim < tamanho;
    let etag = etag_do_arquivo(&meta, caminho);
    let mod_ms = mtime_ms(&meta);

    Ok(json!({
        "tamanho": tamanho,
        "modificado_ms": mod_ms,
        "etag": etag,
        "inicio": inicio,
        "fim": fim,
        "tem_mais": tem_mais,
        "dados_b64": URL_SAFE_NO_PAD.encode(&bytes),
    }))
}

/// Despacho do comando `area.arquivo_ler` no `Motor`.
pub async fn comando_ler(motor: Arc<Motor>, d: &Value) -> Result<Value, Erro> {
    let pol = motor.politica();
    let dados = d.clone();
    tokio::task::spawn_blocking(move || {
        executar_com_teto(&pol, &dados, contrato::ARQUIVO_LER_MAX_TOTAL_BYTES)
    })
    .await
    .unwrap_or_else(|_| {
        Err(erro_codigo(
            contrato::INTERNO,
            "A leitura do arquivo terminou sem responder.",
        ))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "motor-arq-ler-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn pol_com_pastas(base: &Path, pastas: &[&Path]) -> Politica {
        let cfg = base.join("politica.toml");
        let lista = pastas
            .iter()
            .map(|p| format!("{:?}", p.to_string_lossy()))
            .collect::<Vec<_>>()
            .join(", ");
        let conteudo = format!("pastas_permitidas = [{lista}]\n");
        caminhos::gravar_privado(&cfg, conteudo.as_bytes()).unwrap();
        Politica::carregar(&cfg)
    }

    #[test]
    fn le_inteiro_e_em_fatias_com_etag_estavel() {
        let tmp = tmp_dir("ok");
        let area = tmp.join("area");
        fs::create_dir_all(area.join("operacao/doc")).unwrap();
        fs::write(area.join("operacao/doc/ESTUDO.md"), b"# Ola\nlinha 2\n").unwrap();
        let pol = pol_com_pastas(&tmp, &[&area]);

        // Metadados (limite = 0)
        let r0 = executar_com_teto(
            &pol,
            &json!({ "raiz": area.to_string_lossy(), "caminho": "operacao/doc/ESTUDO.md", "inicio": 0, "limite": 0 }),
            1024,
        )
        .unwrap();
        assert_eq!(r0["tamanho"], 14);
        assert_eq!(r0["fim"], 0);
        assert_eq!(r0["tem_mais"], true);
        assert_eq!(r0["dados_b64"], "");

        // Fatia 1 (6 bytes)
        let r1 = executar_com_teto(
            &pol,
            &json!({ "raiz": area.to_string_lossy(), "caminho": "operacao/doc/ESTUDO.md", "inicio": 0, "limite": 6 }),
            1024,
        )
        .unwrap();
        assert_eq!(r1["etag"], r0["etag"]);
        assert_eq!(r1["fim"], 6);
        assert_eq!(r1["tem_mais"], true);
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(r1["dados_b64"].as_str().unwrap())
                .unwrap(),
            b"# Ola\n"
        );

        // Fatia 2 (resto)
        let r2 = executar_com_teto(
            &pol,
            &json!({ "raiz": area.to_string_lossy(), "caminho": "operacao/doc/ESTUDO.md", "inicio": 6, "limite": 100 }),
            1024,
        )
        .unwrap();
        assert_eq!(r2["fim"], 14);
        assert_eq!(r2["tem_mais"], false);
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(r2["dados_b64"].as_str().unwrap())
                .unwrap(),
            b"linha 2\n"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn recusa_fora_da_politica_traversal_sensiveis_e_teto() {
        let tmp = tmp_dir("sec");
        let area = tmp.join("area");
        let fora = tmp.join("fora");
        fs::create_dir_all(area.join(".git")).unwrap();
        fs::create_dir_all(area.join(".secrets")).unwrap();
        fs::create_dir_all(&fora).unwrap();
        fs::write(area.join(".git/config"), b"[core]\n").unwrap();
        fs::write(area.join(".secrets/a.env"), b"SECRET=1\n").unwrap();
        fs::write(area.join(".env.example"), b"FOO=bar\n").unwrap();
        fs::write(area.join("grande.bin"), vec![b'x'; 200]).unwrap();
        fs::write(fora.join("segredo.txt"), b"nao\n").unwrap();
        let pol = pol_com_pastas(&tmp, &[&area]);

        // Raiz fora da política
        let e = executar_com_teto(
            &pol,
            &json!({ "raiz": fora.to_string_lossy(), "caminho": "segredo.txt" }),
            1024,
        )
        .unwrap_err();
        assert_eq!(e.codigo, contrato::POLITICA_PASTA.codigo);

        // Traversal
        for ruim in [
            "../fora/segredo.txt",
            "/etc/passwd",
            "a\\b.txt",
            ".",
            "sub//arq.txt",
        ] {
            let e = executar_com_teto(
                &pol,
                &json!({ "raiz": area.to_string_lossy(), "caminho": ruim }),
                1024,
            )
            .unwrap_err();
            assert_eq!(e.codigo, contrato::CAMPO_INVALIDO.codigo, "{ruim}");
        }

        // .git -> 404 (oculto)
        let e = executar_com_teto(
            &pol,
            &json!({ "raiz": area.to_string_lossy(), "caminho": ".git/config" }),
            1024,
        )
        .unwrap_err();
        assert_eq!(e.codigo, contrato::NO_ARQUIVO_NAO_ENCONTRADO.codigo);

        // .secrets -> trancado
        let e = executar_com_teto(
            &pol,
            &json!({ "raiz": area.to_string_lossy(), "caminho": ".secrets/a.env" }),
            1024,
        )
        .unwrap_err();
        assert_eq!(e.codigo, contrato::NO_ARQUIVO_TRANCADO.codigo);

        // .env.example -> permitido
        assert!(
            executar_com_teto(
                &pol,
                &json!({ "raiz": area.to_string_lossy(), "caminho": ".env.example" }),
                1024,
            )
            .is_ok()
        );

        // Grande demais
        let e = executar_com_teto(
            &pol,
            &json!({ "raiz": area.to_string_lossy(), "caminho": "grande.bin" }),
            100,
        )
        .unwrap_err();
        assert_eq!(e.codigo, contrato::NO_ARQUIVO_GRANDE_DEMAIS.codigo);

        // Inicio fora do alcance
        let e = executar_com_teto(
            &pol,
            &json!({ "raiz": area.to_string_lossy(), "caminho": ".env.example", "inicio": 999 }),
            1024,
        )
        .unwrap_err();
        assert_eq!(e.codigo, contrato::NO_ARQUIVO_FORA_DO_ALCANCE.codigo);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn recusa_symlink_em_arquivo_e_em_subpasta() {
        use std::os::unix::fs::symlink;

        let tmp = tmp_dir("sym");
        let area = tmp.join("area");
        let fora = tmp.join("fora");
        fs::create_dir_all(&area).unwrap();
        fs::create_dir_all(&fora).unwrap();
        fs::write(fora.join("alvo.txt"), b"externo").unwrap();
        symlink(fora.join("alvo.txt"), area.join("link.txt")).unwrap();
        symlink(&fora, area.join("pasta_link")).unwrap();
        let pol = pol_com_pastas(&tmp, &[&area]);

        let e1 = executar_com_teto(
            &pol,
            &json!({ "raiz": area.to_string_lossy(), "caminho": "link.txt" }),
            1024,
        )
        .unwrap_err();
        assert_eq!(e1.codigo, contrato::NO_ARQUIVO_LINK_NAO_SEGUIDO.codigo);

        let e2 = executar_com_teto(
            &pol,
            &json!({ "raiz": area.to_string_lossy(), "caminho": "pasta_link/alvo.txt" }),
            1024,
        )
        .unwrap_err();
        assert_eq!(e2.codigo, contrato::NO_ARQUIVO_LINK_NAO_SEGUIDO.codigo);

        let _ = fs::remove_dir_all(&tmp);
    }
}
