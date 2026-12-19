//! Segredos do nó: par de chaves, chave de resumo, identidade do servidor
//! guardada no pareamento e perfis de credencial (M-1, M-2, M-40, M-43,
//! M-44, M-66).
//!
//! Regra P-9: sem Secret Service, arquivo `0600` numa pasta `0700`. Nesta
//! entrega o motor usa sempre o arquivo; numa máquina com Secret Service
//! isso é desvio temporário do M-66, informado em `no.estado.credenciais`.
//!
//! Perfis: `<dados>/perfis/<nome>/perfil.toml` (agente e tipo, sem segredo)
//! e `<dados>/perfis/<nome>/config/` (pasta de configuração do agente
//! daquele perfil, M-44). A chave de API fica em
//! `<dados>/segredos/perfil-<nome>.chave`. Perfil é criado na máquina
//! (`motor perfil criar`), nunca pelo servidor; a chave entra pela entrada
//! padrão, nunca pela linha de comando (M-43).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::agentes::TipoCredencial;
use crate::caminhos::{self, Pastas};
use crate::contrato::{self, Erro};
use crate::identidade::{self, ParDoNo};
use crate::resumo;

/// Valor secreto (chave de API de um perfil, M-43). `Debug` e `Display`
/// escondem o valor, para que ele não vá parar em registro, `assert` ou
/// `panic`. Só `expor` devolve o texto, e a memória é sobrescrita com zeros
/// quando o valor sai de cena (melhor esforço: cópias feitas por quem chamou
/// `expor` não são alcançadas).
pub struct Segredo(String);

impl Segredo {
    pub fn novo(valor: String) -> Self {
        Segredo(valor)
    }

    /// O valor. Usar só para entregar ao processo do agente ou à máscara.
    pub fn expor(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Segredo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Segredo(***)")
    }
}

impl std::fmt::Display for Segredo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("***")
    }
}

impl Drop for Segredo {
    fn drop(&mut self) {
        apagar_bytes(std::mem::take(&mut self.0).into_bytes());
    }
}

/// Sobrescreve com zeros (escrita volátil, que o compilador não tira).
pub fn apagar_bytes(mut b: Vec<u8>) {
    for x in b.iter_mut() {
        // SAFETY: ponteiro válido para um byte do próprio vetor.
        unsafe { std::ptr::write_volatile(x, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Identidade do servidor guardada no pareamento (contrato, seção 3.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pareamento {
    pub endereco: String,
    pub servidor: String,
    /// Chave pública Ed25519 do servidor, base64url.
    pub chave_servidor: String,
    /// Identificador que o servidor deu a este nó.
    pub no: String,
    /// I3: certificado raiz (DER, base64url) que veio no convite. Com ele, o TLS com este
    /// servidor confia só nesta raiz. Pareamento antigo (sem o campo) segue nas raízes do sistema.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raiz_tls: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Perfil {
    pub agente: String,
    pub tipo: TipoCredencial,
    /// EP10-01: `true` quando o perfil foi criado por `perfil.criar` ou adotado por `perfil.gerir`.
    #[serde(default)]
    pub gerido: bool,
    /// F8 (§2.9): `true` quando o perfil é de repasse (sem chave local; usa ouvinte local e
    /// túnel `repasse.*` pelo servidor).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub repasse: bool,
}

pub struct Segredos {
    pastas: Pastas,
}

/// C10-07.5: nome de perfil válido (`1..=128` caracteres de `id` do contrato,
/// sem começar com `.` e sem `..`).
pub fn nome_perfil_valido(n: &str) -> bool {
    (1..=128).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        && !n.starts_with('.')
        && !n.contains("..")
}

fn nome_valido(n: &str) -> bool {
    nome_perfil_valido(n)
}

fn nome_cli_valido(cli: &str) -> bool {
    (1..=32).contains(&cli.len())
        && cli
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Lê um arquivo de token de CLI conferindo dono e modo `0600` (sem recriar pastas nem TOCTOU).
pub(crate) fn ler_token_cli_em(p: &Path) -> Option<Segredo> {
    use std::io::Read as _;
    if fs::symlink_metadata(p).is_err() {
        return None;
    }
    let arq = caminhos::abrir_privado(p).ok()?;
    let mut bruto = String::new();
    arq.take(4096).read_to_string(&mut bruto).ok()?;
    let lido = Segredo::novo(bruto);
    let s = lido.expor().trim();
    (!s.is_empty()).then(|| Segredo::novo(s.to_owned()))
}

impl Segredos {
    pub fn novo(pastas: &Pastas) -> std::io::Result<Self> {
        pastas.preparar()?;
        Ok(Segredos {
            pastas: pastas.clone(),
        })
    }

    fn arquivo(&self, nome: &str) -> PathBuf {
        self.pastas.segredos().join(nome)
    }

    fn ler_ou_gerar_32(&self, nome: &str) -> std::io::Result<[u8; 32]> {
        let p = self.arquivo(nome);
        if let Ok(b) = fs::read(&p)
            && let Ok(a) = <[u8; 32]>::try_from(b.as_slice())
        {
            // Confere o dono e o modo (M-66) toda vez que lê.
            drop(caminhos::abrir_privado(&p)?);
            return Ok(a);
        }
        let novo: [u8; 32] = identidade::aleatorio()
            .map_err(|_| std::io::Error::other("sem aleatório do sistema"))?;
        caminhos::gravar_privado(&p, &novo)?;
        Ok(novo)
    }

    /// Par de chaves do nó, gerado na primeira vez (M-1).
    pub fn par_do_no(&self) -> std::io::Result<ParDoNo> {
        Ok(ParDoNo::da_semente(&self.ler_ou_gerar_32("no.chave")?))
    }

    /// Chave de resumo do M-26.
    pub fn chave_resumo(&self) -> std::io::Result<[u8; resumo::TAMANHO_CHAVE]> {
        self.ler_ou_gerar_32("resumo.chave")
    }

    pub fn pareamento(&self) -> Option<Pareamento> {
        let t = fs::read(self.pastas.dados.join("pareamento.json")).ok()?;
        serde_json::from_slice(&t).ok()
    }

    pub fn guardar_pareamento(&self, p: &Pareamento) -> std::io::Result<()> {
        caminhos::gravar_privado(
            &self.pastas.dados.join("pareamento.json"),
            &serde_json::to_vec_pretty(p)?,
        )?;
        let _ = fs::remove_file(self.pastas.dados.join("desparelhado"));
        Ok(())
    }

    /// M-68: o estado "desparelhado" fica gravado e visível na máquina.
    pub fn desparelhado(&self) -> Option<String> {
        fs::read_to_string(self.pastas.dados.join("desparelhado")).ok()
    }

    pub fn marcar_desparelhado(&self, motivo: &str) -> std::io::Result<()> {
        caminhos::gravar_privado(&self.pastas.dados.join("desparelhado"), motivo.as_bytes())
    }

    pub fn criar_perfil(
        &self,
        nome: &str,
        agente: &str,
        tipo: TipoCredencial,
        chave: Option<&str>,
    ) -> Result<(), String> {
        if !nome_valido(nome) {
            return Err(
                "nome de perfil inválido (use letras, números, '.', '_', ':' e '-')".into(),
            );
        }
        let pasta = self.pastas.perfis().join(nome);
        caminhos::criar_pasta_privada(&pasta).map_err(|e| e.to_string())?;
        caminhos::criar_pasta_privada(&pasta.join("config")).map_err(|e| e.to_string())?;
        let p = Perfil {
            agente: agente.to_owned(),
            tipo,
            gerido: false,
            repasse: false,
        };
        caminhos::gravar_privado(
            &pasta.join("perfil.toml"),
            toml::to_string(&p).map_err(|e| e.to_string())?.as_bytes(),
        )
        .map_err(|e| e.to_string())?;
        if let Some(c) = chave {
            caminhos::gravar_privado(
                &self.arquivo(&format!("perfil-{nome}.chave")),
                c.trim().as_bytes(),
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// EP10-01: cria um perfil gerido pelo servidor (`gerido = true`), com
    /// pastas `0700` e `perfil.toml` `0600`. Recusa com `perfil.ja_existe` se
    /// a pasta do perfil já existir (mesmo sem `perfil.toml` ou como link).
    pub fn criar_perfil_gerido(
        &self,
        nome: &str,
        agente: &str,
        tipo: TipoCredencial,
    ) -> Result<&'static str, Erro> {
        self.criar_perfil_gerido_com_opcoes(nome, agente, tipo, false)
    }

    /// EP10-01 + F8 (§2.9): cria um perfil gerido pelo servidor, opcionalmente de repasse
    /// (`repasse = true`, sempre com `tipo == SemCredencial` e sem segredo em disco).
    pub fn criar_perfil_gerido_com_opcoes(
        &self,
        nome: &str,
        agente: &str,
        tipo: TipoCredencial,
        repasse: bool,
    ) -> Result<&'static str, Erro> {
        if repasse && tipo != TipoCredencial::SemCredencial {
            return Err(Erro::novo(
                contrato::PERFIL_TIPO_NAO_ACEITO,
                "Perfil de repasse exige tipo sem_credencial.",
            ));
        }
        if !nome_valido(nome) {
            let mut e = Erro::novo(contrato::CAMPO_INVALIDO, "Nome de perfil inválido.");
            e.detalhes = Some(json!({ "campo": "/perfil" }));
            return Err(e);
        }
        let pasta = self.pastas.perfis().join(nome);
        if fs::symlink_metadata(&pasta).is_ok() {
            return Err(Erro::novo(
                contrato::PERFIL_JA_EXISTE,
                "Já existe um perfil com este nome neste nó.",
            ));
        }
        caminhos::criar_pasta_privada(&pasta).map_err(|e| {
            Erro::novo(
                contrato::INTERNO,
                format!("Falha ao criar a pasta do perfil: {e}."),
            )
        })?;
        if let Err(e) = caminhos::criar_pasta_privada(&pasta.join("config")) {
            let _ = fs::remove_dir_all(&pasta);
            return Err(Erro::novo(
                contrato::INTERNO,
                format!("Falha ao criar a subpasta de configuração do perfil: {e}."),
            ));
        }
        let p = Perfil {
            agente: agente.to_owned(),
            tipo,
            gerido: true,
            repasse,
        };
        let toml_txt = toml::to_string(&p).map_err(|e| {
            Erro::novo(
                contrato::INTERNO,
                format!("Falha ao serializar perfil: {e}."),
            )
        })?;
        if let Err(e) = caminhos::gravar_privado(&pasta.join("perfil.toml"), toml_txt.as_bytes()) {
            let _ = fs::remove_dir_all(&pasta);
            return Err(Erro::novo(
                contrato::INTERNO,
                format!("Falha ao gravar o manifesto do perfil: {e}."),
            ));
        }
        Ok(match tipo {
            TipoCredencial::SemCredencial => "pronto",
            TipoCredencial::ChaveApi => "sem_login",
            TipoCredencial::LoginNoAgente => "desconhecido",
        })
    }

    /// EP10-01: marca um perfil local existente como `gerido = true`.
    pub fn marcar_gerido(&self, nome: &str) -> Result<(), Erro> {
        if !nome_valido(nome) {
            let mut e = Erro::novo(contrato::CAMPO_INVALIDO, "Nome de perfil inválido.");
            e.detalhes = Some(json!({ "campo": "/perfil" }));
            return Err(e);
        }
        let Some(mut p) = self.perfil(nome) else {
            return Err(Erro::novo(
                contrato::PERFIL_NAO_ENCONTRADO,
                "Perfil não encontrado neste nó.",
            ));
        };
        if p.gerido {
            return Ok(());
        }
        p.gerido = true;
        let toml_txt = toml::to_string(&p).map_err(|e| {
            Erro::novo(
                contrato::INTERNO,
                format!("Falha ao serializar perfil: {e}."),
            )
        })?;
        caminhos::gravar_privado(
            &self.pastas.perfis().join(nome).join("perfil.toml"),
            toml_txt.as_bytes(),
        )
        .map_err(|e| {
            Erro::novo(
                contrato::INTERNO,
                format!("Falha ao atualizar o manifesto do perfil: {e}."),
            )
        })
    }

    /// EP10-01: remove toda a pasta do perfil e eventual chave local sem
    /// interpretar o conteúdo de `config/` e sem seguir link simbólico.
    pub fn remover_perfil(&self, nome: &str) -> Result<(), Erro> {
        if !nome_valido(nome) {
            let mut e = Erro::novo(contrato::CAMPO_INVALIDO, "Nome de perfil inválido.");
            e.detalhes = Some(json!({ "campo": "/perfil" }));
            return Err(e);
        }
        let pasta = self.pastas.perfis().join(nome);
        match fs::symlink_metadata(&pasta) {
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                fs::remove_file(&pasta).map_err(|e| {
                    Erro::novo(
                        contrato::INTERNO,
                        format!("Falha ao remover entrada do perfil: {e}."),
                    )
                })?;
            }
            Ok(_) => {
                fs::remove_dir_all(&pasta).map_err(|e| {
                    Erro::novo(
                        contrato::INTERNO,
                        format!("Falha ao remover pasta do perfil: {e}."),
                    )
                })?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(Erro::novo(
                    contrato::INTERNO,
                    format!("Falha ao inspecionar pasta do perfil: {e}."),
                ));
            }
        }
        let chave = self.arquivo(&format!("perfil-{nome}.chave"));
        if let Err(e) = fs::remove_file(&chave)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(Erro::novo(
                contrato::INTERNO,
                format!("Falha ao remover chave do perfil: {e}."),
            ));
        }
        Ok(())
    }

    /// C10-07.3: confere a raiz do perfil (`<perfis>/<nome>`, `<perfis>/<nome>/config`
    /// e `<perfis>/<nome>/perfil.toml`) via `symlink_metadata` (sem abrir nem
    /// listar `config/`, preservando M-41). Recusa bit de grupo ou de outros,
    /// link simbólico no lugar da pasta ou dono diferente.
    pub fn conferir_permissoes_raiz_perfil(&self, nome: &str) -> Result<(), Erro> {
        if !nome_valido(nome) {
            let mut e = Erro::novo(contrato::CAMPO_INVALIDO, "Nome de perfil inválido.");
            e.detalhes = Some(json!({ "campo": "/perfil" }));
            return Err(e);
        }
        let raiz = self.pastas.perfis().join(nome);
        conferir_pasta_segura(&raiz, true)?;
        let config = raiz.join("config");
        if fs::symlink_metadata(&config).is_ok() {
            conferir_pasta_segura(&config, true)?;
        }
        let manifesto = raiz.join("perfil.toml");
        if fs::symlink_metadata(&manifesto).is_ok() {
            conferir_pasta_segura(&manifesto, false)?;
        }
        Ok(())
    }

    pub fn pasta_do_perfil(&self, nome: &str) -> PathBuf {
        self.pastas.perfis().join(nome)
    }

    pub fn perfil(&self, nome: &str) -> Option<Perfil> {
        if !nome_valido(nome) {
            return None;
        }
        let t = fs::read_to_string(self.pastas.perfis().join(nome).join("perfil.toml")).ok()?;
        toml::from_str(&t).ok()
    }

    pub fn pasta_config_do_perfil(&self, nome: &str) -> PathBuf {
        self.pastas.perfis().join(nome).join("config")
    }

    /// A chave de API do perfil (M-43). Só vai ao processo do agente.
    pub fn chave_do_perfil(&self, nome: &str) -> Option<Segredo> {
        if !nome_valido(nome) {
            return None;
        }
        let p = self.arquivo(&format!("perfil-{nome}.chave"));
        if fs::symlink_metadata(&p).is_err() {
            return None;
        }
        drop(caminhos::abrir_privado(&p).ok()?);
        let lido = Segredo::novo(fs::read_to_string(p).ok()?);
        let s = lido.expor().trim();
        (!s.is_empty()).then(|| Segredo::novo(s.to_owned()))
    }

    /// Guarda o token de uma CLI do nó (ex.: `wrangler` -> `CLOUDFLARE_API_TOKEN`) em
    /// `<dados>/segredos/cli-<cli>.token` (`0600` atômico em pasta `0700`, P-9/M-66).
    pub fn guardar_token_cli(&self, cli: &str, token: &str) -> std::io::Result<()> {
        if !nome_cli_valido(cli) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "nome de CLI inválido",
            ));
        }
        let limpo = token.trim();
        if limpo.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "token de CLI vazio",
            ));
        }
        caminhos::gravar_privado(&self.arquivo(&format!("cli-{cli}.token")), limpo.as_bytes())
    }

    /// Lê o token guardado de uma CLI do nó (`0600`, conferindo dono e permissões).
    pub fn token_cli(&self, cli: &str) -> Option<Segredo> {
        if !nome_cli_valido(cli) {
            return None;
        }
        let p = self.arquivo(&format!("cli-{cli}.token"));
        ler_token_cli_em(&p)
    }

    pub fn perfis(&self) -> Vec<(String, Perfil)> {
        let mut v = Vec::new();
        if let Ok(d) = fs::read_dir(self.pastas.perfis()) {
            for e in d.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if let Some(p) = self.perfil(&n) {
                    v.push((n, p));
                }
            }
        }
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    /// `no.estado.perfis`: só nome, agente, tipo, estado e os campos da EP10-01.
    pub fn perfis_para_no_estado(&self) -> Value {
        self.perfis_para_no_estado_com(&HashSet::new(), &HashMap::new())
    }

    /// `no.estado.perfis` com o estado vivo de manutenção e sessões acordadas por perfil (EP10-01).
    pub fn perfis_para_no_estado_com(
        &self,
        em_manutencao: &HashSet<String>,
        acordadas_por_perfil: &HashMap<String, usize>,
    ) -> Value {
        Value::Array(
            self.perfis()
                .into_iter()
                .map(|(n, p)| {
                    let estado = match p.tipo {
                        TipoCredencial::ChaveApi if self.chave_do_perfil(&n).is_some() => "pronto",
                        TipoCredencial::ChaveApi => "sem_login",
                        TipoCredencial::LoginNoAgente => "desconhecido",
                        TipoCredencial::SemCredencial => "pronto",
                    };
                    let manut = em_manutencao.contains(&n);
                    let acordadas = acordadas_por_perfil.get(&n).copied().unwrap_or(0);
                    let mut item = json!({
                        "nome": n,
                        "agente": p.agente,
                        "tipo": tipo_nome(p.tipo),
                        "estado": estado,
                        "gerido": p.gerido,
                        "em_manutencao": manut,
                        "sessoes_acordadas": acordadas,
                    });
                    if p.repasse {
                        item["repasse"] = json!(true);
                    }
                    item
                })
                .collect(),
        )
    }

    /// `no.estado.credenciais` (M-66, P-9).
    pub fn credenciais_para_no_estado(&self) -> Value {
        let ss = secret_service_possivel();
        json!({
            "guarda": "arquivo",
            "secret_service": ss,
            "desvio_m66": ss,
        })
    }
}

pub fn tipo_nome(t: TipoCredencial) -> &'static str {
    t.nome()
}

/// C10-07.3: confere via `symlink_metadata` (sem abrir/listar a pasta) se o
/// caminho não é link simbólico, tem o tipo esperado (pasta ou arquivo comum),
/// pertence ao mesmo usuário de sistema do motor e não tem bit de grupo ou de
/// outros (`mode & 0o077 == 0`).
fn conferir_pasta_segura(p: &Path, esperar_pasta: bool) -> Result<(), Erro> {
    let erro_inseguro = |motivo: &str| {
        let mut e = Erro::novo(
            contrato::PERFIL_PERMISSOES_INSEGURAS,
            format!("Permissões inseguras na pasta do perfil: {motivo}."),
        );
        e.detalhes = Some(json!({ "motivo": motivo }));
        e
    };
    let meta = fs::symlink_metadata(p).map_err(|_| erro_inseguro("ausente_ou_ilegivel"))?;
    if meta.file_type().is_symlink() {
        return Err(erro_inseguro("link_simbolico"));
    }
    if esperar_pasta {
        if !meta.is_dir() {
            return Err(erro_inseguro("nao_e_pasta"));
        }
    } else if !meta.is_file() {
        return Err(erro_inseguro("nao_e_arquivo"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() != caminhos::uid() {
            return Err(erro_inseguro("dono_diferente"));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(erro_inseguro("bits_grupo_ou_outros"));
        }
    }
    Ok(())
}

/// Há indício de Secret Service (barramento de sessão do D-Bus)? Sem a
/// biblioteca de D-Bus não dá para perguntar; o motor só olha se o
/// barramento existe e informa o desvio (P-9).
fn secret_service_possivel() -> bool {
    std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some()
        || std::env::var_os("XDG_RUNTIME_DIR")
            .is_some_and(|r| std::path::Path::new(&r).join("bus").exists())
}

#[cfg(test)]
mod testes {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn chaves_persistem_e_perfis_sao_privados() {
        let raiz = std::env::temp_dir().join(format!("motor-seg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&raiz);
        let p = Pastas {
            config: raiz.join("c"),
            dados: raiz.join("d"),
            execucao: raiz.join("x"),
        };
        let s = Segredos::novo(&p).unwrap();
        let a = s.par_do_no().unwrap().publica();
        assert_eq!(s.par_do_no().unwrap().publica(), a);
        assert_eq!(s.chave_resumo().unwrap(), s.chave_resumo().unwrap());
        s.criar_perfil(
            "teste",
            "falso",
            TipoCredencial::ChaveApi,
            Some("sk-falsa-123\n"),
        )
        .unwrap();
        let c = s.chave_do_perfil("teste").unwrap();
        assert_eq!(c.expor(), "sk-falsa-123");
        assert_eq!(format!("{c:?} {c}"), "Segredo(***) ***");
        let arq = p.segredos().join("perfil-teste.chave");
        assert_eq!(
            fs::metadata(&arq).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(p.segredos()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(
            s.criar_perfil("../fora", "falso", TipoCredencial::ChaveApi, None)
                .is_err()
        );
        let est = s.perfis_para_no_estado();
        assert_eq!(est[0]["estado"], "pronto");
        assert!(!est.to_string().contains("sk-falsa"));

        // Token de CLI do nó (`0600`, recusa travessia e nome inválido).
        assert!(s.token_cli("wrangler").is_none());
        assert!(s.guardar_token_cli("../fora", "cfut_123").is_err());
        assert!(s.guardar_token_cli("wrangler", "   ").is_err());
        s.guardar_token_cli("wrangler", "cfut_token_teste_0123456789\n")
            .unwrap();
        let tw = s.token_cli("wrangler").unwrap();
        assert_eq!(tw.expor(), "cfut_token_teste_0123456789");
        assert_eq!(
            fs::metadata(p.segredos().join("cli-wrangler.token"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        fs::remove_dir_all(raiz).unwrap();
    }
}
