//! Login mínimo de navegador (Caderno 2, C-10 a C-17).
//!
//! - Conta local (`pessoa`, `nome`, `papel`, `senha_hash`) criada só pelo
//!   subcomando `servico conta definir` (C-10); a senha vem pela entrada
//!   padrão ou por arquivo `0600`, nunca em argumento, e é derivada com
//!   Argon2id (RFC 9106; parâmetros da OWASP: 19 MiB, 2 passadas,
//!   paralelismo 1) com sal aleatório de 16 bytes por conta. A senha em
//!   claro não vai a disco, banco nem log.
//! - Entrada (C-11): verificação Argon2id também para conta inexistente
//!   (contra um resumo de enfeite com os mesmos parâmetros), erro único
//!   `401`, identificador de sessão de 256 bits; o banco guarda só
//!   `SHA-256(id)` com `(pessoa, criado_em, expira_em, ultimo_uso)`. Cookie
//!   `HttpOnly; SameSite=Strict; Path=/`, com `Secure` e prefixo `__Host-`
//!   sob TLS; 14 dias de inatividade e teto absoluto de 30 dias.
//! - Força bruta (C-14): 5 falhas por `(pessoa, IP)` e 30 por IP em janela
//!   deslizante de 15 minutos, `429` com `Retry-After`, contagem em memória
//!   com teto de chaves e bloqueio na auditoria.
//! - Saída (C-13): revoga no banco e derruba na hora os fluxos ao vivo
//!   abertos com aquela sessão.
//! - C-17: toda sessão de navegador é `tipo_ator = pessoa`; vencidas ou
//!   revogadas são recusadas e saem do banco 24 h depois (rotina de
//!   retenção).

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Semaphore, watch};

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::banco::{self, CONTAS, SESSOES_WEB};
use crate::config::{Papel, TipoAtor};
use crate::seguranca::{Credencial, Identidade, IpCliente};
use crate::{Srv, travar, util};

pub const M_KIB: u32 = 19_456;
pub const PASSADAS: u32 = 2;
pub const PARALELO: u32 = 1;
pub const SENHA_MIN: usize = 12;
pub const SENHA_MAX: usize = 128;
pub const INATIVIDADE_S: i64 = 14 * 86_400;
pub const TETO_S: i64 = 30 * 86_400;
/// Corpo de `entrar`: `{pessoa, senha}` cabe folgado em 4 KiB.
pub const CORPO_ENTRAR_MAX: usize = 4096;
const JANELA: Duration = Duration::from_secs(15 * 60);
pub const FALHAS_POR_PAR: usize = 5;
pub const FALHAS_POR_IP: usize = 30;
/// Z6 (F2): pedidos de `entrar` por chave de IP em 1 min (antes de qualquer derivação), além
/// das falhas de [`Limitador`] (15 min). Acertos também contam: é teto de vazão, não de erro.
pub const ENTRAR_POR_IP_MIN: usize = 30;
/// Teto de chaves na contagem de falhas (memória limitada, C-14).
const CHAVES_MAX: usize = 10_000;
/// `ultimo_uso` só é regravado depois de um minuto (menos escrita).
const PASSO_ULTIMO_USO_S: i64 = 60;
/// C-33: derivações Argon2id simultâneas (2 × 19 MiB; a entrega pede de 2
/// a 4) e a espera curta por uma vaga antes do `429`.
pub const ARGON_VAGAS: usize = 2;
pub const ARGON_ESPERA: Duration = Duration::from_millis(200);
/// `CM-7.1`: fila de Argon2id própria da primeira entrada de aparelho (rota aberta à internet), com
/// uma vaga só e a mesma espera curta: enxurrada nela não esvazia a fila do login web.
pub const ARGON_VAGAS_PRIMEIRA_ENTRADA: usize = 1;
/// `CM-7.1`: teto por conta na etapa da senha da primeira entrada (10 falhas em 24 h).
pub const FALHAS_PRIMEIRA_ENTRADA_CONTA: usize = 10;
pub const JANELA_PRIMEIRA_ENTRADA_CONTA_S: i64 = 24 * 3600;
/// `CM-7.1`: casas (contadores) da tabela fixa do teto por conta para nomes inexistentes
/// (16 bytes cada: 1 MiB). Mais casas = colisão mais rara e mais cara de provocar.
pub const NOMES_INEXISTENTES_CASAS: usize = 65_536;
/// Espera devolvida a quem pede com outra verificação do mesmo `(pessoa, IP)` em andamento.
pub const ESPERA_EM_ANDAMENTO: Duration = Duration::from_secs(1);
/// C-17: vencida ou revogada sai do banco 24 h depois.
pub const LIMPEZA_S: i64 = 86_400;

fn estado_ativa_padrao() -> String {
    "ativa".to_owned()
}

fn versao_seguranca_padrao() -> i64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Conta {
    pub pessoa: String,
    #[serde(default)]
    pub email: String,
    pub nome: String,
    pub papel: Papel,
    #[serde(default = "estado_ativa_padrao")]
    pub estado: String,
    #[serde(default)]
    pub senha_hash: String,
    #[serde(default = "versao_seguranca_padrao")]
    pub versao_seguranca: i64,
    pub atualizada_em: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessaoWeb {
    pub pessoa: String,
    pub criado_em: String,
    pub expira_em: String,
    pub ultimo_uso: String,
    pub criado_unix: i64,
    pub expira_unix: i64,
    pub ultimo_uso_unix: i64,
    #[serde(default)]
    pub revogada_unix: Option<i64>,
    #[serde(default = "versao_seguranca_padrao")]
    pub versao_seguranca: i64,
    #[serde(default = "versao_seguranca_padrao")]
    pub epoca_seguranca_global: i64,
    #[serde(default)]
    pub ip_criacao: String,
    #[serde(default)]
    pub mfa_verificado_em: Option<i64>,
    #[serde(default)]
    pub mfa_metodo: Option<String>,
}

impl SessaoWeb {
    /// Fim efetivo: o teto absoluto ou 14 dias depois do último uso.
    pub fn fim(&self) -> i64 {
        self.expira_unix
            .min(self.ultimo_uso_unix.saturating_add(INATIVIDADE_S))
    }
    pub fn valida(&self, agora: i64) -> bool {
        self.revogada_unix.is_none() && agora < self.fim()
    }
}

// ------------------------------------------------------------ Argon2id

fn argon(m: u32, t: u32, p: u32, saida: usize) -> Result<Argon2<'static>, String> {
    let params = Params::new(m, t, p, Some(saida)).map_err(|e| format!("argon2: {e}"))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Deriva o resumo no formato PHC (`$argon2id$v=19$m=..,t=..,p=..$sal$resumo`).
pub fn derivar(senha: &str) -> Result<String, String> {
    let sal = util::aleatorio::<16>()?;
    let mut out = [0u8; 32];
    argon(M_KIB, PASSADAS, PARALELO, out.len())?
        .hash_password_into(senha.as_bytes(), &sal, &mut out)
        .map_err(|e| format!("argon2: {e}"))?;
    Ok(format!(
        "$argon2id$v=19$m={M_KIB},t={PASSADAS},p={PARALELO}${}${}",
        STANDARD_NO_PAD.encode(sal),
        STANDARD_NO_PAD.encode(out)
    ))
}

/// Confere em tempo constante (o custo é o do Argon2id; a comparação final
/// também é constante).
pub fn conferir(resumo: &str, senha: &str) -> bool {
    conferir_com(resumo, senha, &mut Vec::new())
}

/// Blocos de 1 KiB de uma derivação com os parâmetros desta versão.
pub fn blocos_padrao() -> usize {
    Params::new(M_KIB, PASSADAS, PARALELO, Some(32)).map_or(M_KIB as usize, |p| p.block_count())
}

/// Como `conferir`, com a memória da derivação dada (C-33: as vagas do
/// semáforo reusam a mesma memória; sem isso, cada fio do `spawn_blocking`
/// guardaria a sua no alocador e o RSS cresceria com o número de fios).
/// Se o tamanho não bate (parâmetros antigos), a memória é refeita.
pub fn conferir_com(resumo: &str, senha: &str, memoria: &mut Vec<argon2::Block>) -> bool {
    let p: Vec<&str> = resumo.split('$').collect();
    let ["", "argon2id", "v=19", params, sal, alvo] = p.as_slice() else {
        return false;
    };
    let mut m = None;
    let mut t = None;
    let mut par = None;
    for kv in params.split(',') {
        match kv.split_once('=') {
            Some(("m", v)) => m = v.parse::<u32>().ok(),
            Some(("t", v)) => t = v.parse::<u32>().ok(),
            Some(("p", v)) => par = v.parse::<u32>().ok(),
            _ => return false,
        }
    }
    let (Some(m), Some(t), Some(par)) = (m, t, par) else {
        return false;
    };
    // Parâmetros de banco adulterado não viram custo arbitrário.
    if m > 1 << 20 || t > 16 || par > 8 {
        return false;
    }
    let (Ok(sal), Ok(alvo)) = (STANDARD_NO_PAD.decode(sal), STANDARD_NO_PAD.decode(alvo)) else {
        return false;
    };
    if alvo.is_empty() || alvo.len() > 64 {
        return false;
    }
    let mut out = vec![0u8; alvo.len()];
    let Ok(params) = Params::new(m, t, par, Some(out.len())) else {
        return false;
    };
    let n = params.block_count();
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    if memoria.len() != n {
        *memoria = vec![argon2::Block::default(); n];
    }
    if a.hash_password_into_with_memory(senha.as_bytes(), &sal, &mut out, memoria.as_mut_slice())
        .is_err()
    {
        return false;
    }
    util::iguais(&out, &alvo)
}

/// Resumo de enfeite, com os mesmos parâmetros, para conta inexistente.
pub fn enfeite() -> &'static str {
    static E: OnceLock<String> = OnceLock::new();
    E.get_or_init(|| {
        let s = util::aleatorio::<24>()
            .map(|b| util::b64(&b))
            .unwrap_or_else(|_| "enfeite-sem-aleatorio".into());
        derivar(&s).unwrap_or_default()
    })
}

pub fn senha_no_tamanho(s: &str) -> bool {
    (SENHA_MIN..=SENHA_MAX).contains(&s.chars().count())
}

// ------------------------------------------------------------ força bruta

pub struct Limitador {
    janelas: Mutex<HashMap<String, VecDeque<Instant>>>,
    /// Teto de chaves (C-14: cardinalidade limitada).
    teto_chaves: usize,
    /// `CM-7.1`: pares `(pessoa, IP)` com uma verificação de fator em andamento (no máximo uma
    /// por par). Cada entrada sai quando a verificação termina ([`VerificacaoEmAndamento`]).
    em_andamento: Mutex<HashSet<String>>,
}

/// Vaga de [`Limitador::reservar_unica`]: a tentativa já conta como falha no par e no IP, e o par
/// fica marcado como "verificando" até esta guarda sair de cena. Fator certo:
/// [`Self::devolver`]; erro de infraestrutura (ou fator certo que ainda pede outro passo):
/// [`Self::liberar`]; fator errado: só soltar a guarda (a marca fica como falha).
pub struct VerificacaoEmAndamento<'a> {
    lim: &'a Limitador,
    pessoa: String,
    ip: IpAddr,
    chave: String,
}

impl VerificacaoEmAndamento<'_> {
    /// Fator certo: zera o par e devolve a marca do IP ([`Limitador::devolver`]).
    pub fn devolver(self) {
        self.lim.devolver(&self.pessoa, self.ip);
    }
    /// Desfaz só esta reserva ([`Limitador::liberar_reserva`]).
    pub fn liberar(self) {
        self.lim.liberar_reserva(&self.pessoa, self.ip);
    }
}

impl Drop for VerificacaoEmAndamento<'_> {
    fn drop(&mut self) {
        travar(&self.lim.em_andamento).remove(&self.chave);
    }
}

impl Default for Limitador {
    fn default() -> Self {
        Limitador::com_teto(CHAVES_MAX)
    }
}

/// Z6 (F2, C3-04.2): as chaves do limitador usam a chave de IP central
/// (`seguranca::chave_ip`: `a.b.c.d/32` ou o prefixo IPv6 `/64`), nunca o IP cru: trocar de
/// endereço dentro do mesmo /64 não zera a contagem.
fn chave_par(pessoa: &str, ip: IpAddr) -> String {
    format!("p\0{pessoa}\0{}", crate::seguranca::chave_ip(ip))
}
fn chave_lim_ip(ip: IpAddr) -> String {
    format!("i\0{}", crate::seguranca::chave_ip(ip))
}
/// O teto de falhas da chave: 5 no par, 30 no IP.
fn teto_da_chave(k: &str) -> usize {
    if k.starts_with("p\0") {
        FALHAS_POR_PAR
    } else {
        FALHAS_POR_IP
    }
}

impl Limitador {
    pub fn com_teto(teto_chaves: usize) -> Limitador {
        Limitador {
            janelas: Mutex::new(HashMap::new()),
            teto_chaves: teto_chaves.max(2),
            em_andamento: Mutex::new(HashSet::new()),
        }
    }

    /// `CM-7.1` (reserva antes de verificar, com no máximo **1** verificação em andamento por
    /// `(pessoa, IP)`): marca o par como "verificando" e só então reserva a tentativa
    /// ([`Self::reservar`]). Outro pedido do mesmo par enquanto este verifica recebe
    /// `Err(espera)` sem verificar, como no teto. É o contador único do login web, do segundo
    /// passo web e da primeira entrada de aparelho: senha e TOTP gastam o mesmo orçamento.
    pub fn reservar_unica(
        &self,
        pessoa: &str,
        ip: IpAddr,
    ) -> Result<VerificacaoEmAndamento<'_>, Duration> {
        let chave = chave_par(pessoa, ip);
        {
            let mut em = travar(&self.em_andamento);
            // Memória limitada: cada entrada vive o tempo de uma verificação; cheio, recusa.
            if em.len() >= self.teto_chaves || !em.insert(chave.clone()) {
                return Err(ESPERA_EM_ANDAMENTO);
            }
        }
        if let Err(espera) = self.reservar(pessoa, ip) {
            travar(&self.em_andamento).remove(&chave);
            return Err(espera);
        }
        Ok(VerificacaoEmAndamento {
            lim: self,
            pessoa: pessoa.to_owned(),
            ip,
            chave,
        })
    }

    /// Abre espaço para `novas` chaves sem nunca soltar um bloqueio ativo
    /// antes de qualquer outra coisa (C-14): (i) saem as entradas vencidas;
    /// (ii) depois, as não bloqueadas mais antigas; (iii) só com 100% do
    /// mapa bloqueado sai o bloqueio que vence primeiro.
    /// As chaves de `proteger` (as que a falha atual vai tocar) não saem.
    fn abrir_espaco(
        &self,
        j: &mut HashMap<String, VecDeque<Instant>>,
        proteger: &[&str],
        agora: Instant,
    ) {
        let faltam = |j: &HashMap<String, VecDeque<Instant>>| {
            proteger.iter().filter(|k| !j.contains_key(**k)).count()
        };
        if j.len() + faltam(j) <= self.teto_chaves {
            return;
        }
        j.retain(|_, v| {
            Self::limpar(v, agora);
            !v.is_empty()
        });
        let novas = faltam(j);
        let livre = |k: &str| !proteger.contains(&k);
        if j.len() + novas > self.teto_chaves {
            // Em lote (1/16 do teto de uma vez), para a varredura não se
            // repetir a cada falha com o mapa cheio.
            let precisa = j.len() + novas - self.teto_chaves;
            let lote = precisa.max(self.teto_chaves / 16);
            let mut nao_bloqueadas: Vec<(Option<Instant>, String)> = j
                .iter()
                .filter(|(k, v)| livre(k) && v.len() < teto_da_chave(k))
                .map(|(k, v)| (v.back().copied(), k.clone()))
                .collect();
            if nao_bloqueadas.len() > lote {
                nao_bloqueadas.select_nth_unstable(lote);
                nao_bloqueadas.truncate(lote);
            }
            for (_, k) in nao_bloqueadas {
                j.remove(&k);
            }
        }
        while j.len() + novas > self.teto_chaves {
            let velha = j
                .iter()
                .filter(|(k, _)| livre(k))
                .min_by_key(|(_, v)| v.front().copied())
                .map(|(k, _)| k.clone());
            let Some(k) = velha else { break };
            j.remove(&k);
        }
    }

    fn limpar(v: &mut VecDeque<Instant>, agora: Instant) {
        while v
            .front()
            .is_some_and(|t| agora.duration_since(*t) >= JANELA)
        {
            v.pop_front();
        }
    }

    /// `Some(espera)` se `(pessoa, ip)` ou `ip` já está no teto.
    pub fn bloqueio(&self, pessoa: &str, ip: IpAddr) -> Option<Duration> {
        let agora = Instant::now();
        let mut j = travar(&self.janelas);
        let mut espera: Option<Duration> = None;
        for (k, teto) in [
            (chave_par(pessoa, ip), FALHAS_POR_PAR),
            (chave_lim_ip(ip), FALHAS_POR_IP),
        ] {
            if let Some(v) = j.get_mut(&k) {
                Self::limpar(v, agora);
                if v.len() >= teto
                    && let Some(primeira) = v.front()
                {
                    let falta = JANELA.saturating_sub(agora.duration_since(*primeira));
                    espera = Some(espera.map_or(falta, |e| e.max(falta)));
                }
            }
        }
        espera
    }

    pub fn falhou(&self, pessoa: &str, ip: IpAddr) {
        let agora = Instant::now();
        let mut j = travar(&self.janelas);
        let chaves = [
            (chave_par(pessoa, ip), FALHAS_POR_PAR),
            (chave_lim_ip(ip), FALHAS_POR_IP),
        ];
        self.abrir_espaco(&mut j, &[&chaves[0].0, &chaves[1].0], agora);
        for (k, teto) in chaves {
            let v = j.entry(k).or_default();
            Self::limpar(v, agora);
            v.push_back(agora);
            while v.len() > teto {
                v.pop_front();
            }
        }
    }

    pub fn sucesso(&self, pessoa: &str, ip: IpAddr) {
        travar(&self.janelas).remove(&chave_par(pessoa, ip));
    }

    /// I-2b (C3-04.3, "reserva antes de verificar"): confere os tetos e já conta a tentativa sob
    /// a mesma trava, para pedidos paralelos não passarem juntos do teto. `Err(espera)` no teto.
    /// Fator certo devolve a vaga com [`Limitador::devolver`]; errado, a vaga fica como falha.
    pub fn reservar(&self, pessoa: &str, ip: IpAddr) -> Result<(), Duration> {
        let agora = Instant::now();
        let mut j = travar(&self.janelas);
        let chaves = [
            (chave_par(pessoa, ip), FALHAS_POR_PAR),
            (chave_lim_ip(ip), FALHAS_POR_IP),
        ];
        let mut espera: Option<Duration> = None;
        for (k, teto) in &chaves {
            if let Some(v) = j.get_mut(k) {
                Self::limpar(v, agora);
                if v.len() >= *teto
                    && let Some(primeira) = v.front()
                {
                    let falta = JANELA.saturating_sub(agora.duration_since(*primeira));
                    espera = Some(espera.map_or(falta, |e| e.max(falta)));
                }
            }
        }
        if let Some(e) = espera {
            return Err(e);
        }
        self.abrir_espaco(&mut j, &[&chaves[0].0, &chaves[1].0], agora);
        for (k, teto) in chaves {
            let v = j.entry(k).or_default();
            v.push_back(agora);
            while v.len() > teto {
                v.pop_front();
            }
        }
        Ok(())
    }

    /// I-2b: devolve a vaga de [`Limitador::reservar`] (fator certo): zera o par, como
    /// [`Limitador::sucesso`], e tira uma marca do IP (acertos não gastam o teto por IP).
    pub fn devolver(&self, pessoa: &str, ip: IpAddr) {
        let mut j = travar(&self.janelas);
        j.remove(&chave_par(pessoa, ip));
        let k = chave_lim_ip(ip);
        let vazio = j.get_mut(&k).is_some_and(|v| {
            v.pop_back();
            v.is_empty()
        });
        if vazio {
            j.remove(&k);
        }
    }

    /// Z6: desfaz só a reserva atual de [`Limitador::reservar`] (erro de infraestrutura, servidor
    /// ocupado): tira a última marca do par e a do IP, sem apagar as falhas anteriores. Depois de
    /// acerto, o certo é [`Limitador::devolver`] (zera o par).
    pub fn liberar_reserva(&self, pessoa: &str, ip: IpAddr) {
        let mut j = travar(&self.janelas);
        for k in [chave_par(pessoa, ip), chave_lim_ip(ip)] {
            let vazio = j.get_mut(&k).is_some_and(|v| {
                v.pop_back();
                v.is_empty()
            });
            if vazio {
                j.remove(&k);
            }
        }
    }

    /// I-2b: `Some(espera)` se o IP está no teto (pedido sem pessoa conhecida).
    pub fn bloqueio_ip(&self, ip: IpAddr) -> Option<Duration> {
        let agora = Instant::now();
        let mut j = travar(&self.janelas);
        let v = j.get_mut(&chave_lim_ip(ip))?;
        Self::limpar(v, agora);
        if v.len() >= FALHAS_POR_IP {
            v.front()
                .map(|p| JANELA.saturating_sub(agora.duration_since(*p)))
        } else {
            None
        }
    }

    /// I-2b: falha sem pessoa (desafio ou token que não existe): conta só no teto por IP, sem
    /// criar chave por valor apresentado (enxurrada de valores inventados não enche o mapa).
    pub fn falhou_ip(&self, ip: IpAddr) {
        let agora = Instant::now();
        let mut j = travar(&self.janelas);
        let k = chave_lim_ip(ip);
        self.abrir_espaco(&mut j, &[&k], agora);
        let v = j.entry(k).or_default();
        Self::limpar(v, agora);
        v.push_back(agora);
        while v.len() > FALHAS_POR_IP {
            v.pop_front();
        }
    }

    pub fn chaves(&self) -> usize {
        travar(&self.janelas).len()
    }
}

/// `CM-7.1`: teto da primeira entrada para nome que NÃO é conta, com o MESMO comportamento da
/// conta real em `auth_tentativas_conta` (10 falhas, janela fixa de 24 h contada da primeira falha
/// e recomeçada vencida; a espera do `429` acaba no mesmo instante relativo).
///
/// Tabela de tamanho fixo de contadores, sem despejo: a casa do nome é o HMAC-SHA256 do nome
/// (chave já normalizada por `m1_primeira_entrada::chave_pessoa`) com chave aleatória do processo.
/// Inundar nomes novos não tira o contador de ninguém, então estourar o nome X e depois inundar
/// não devolve X ao `401` (sem oráculo de existência pelo despejo). Colisão de casa = contador
/// compartilhado (aceito: só torna o nome inventado mais cedo `429`, e achar colisões pede a chave
/// secreta ou muitas falhas sob o teto por IP). Reinício do processo zera esta tabela (a conta real
/// fica no banco): declarado no `PROVENANCE.md`.
pub struct TetoNomesInexistentes {
    chave: [u8; 32],
    /// `(janela_inicio_em, falhas)` por casa; `falhas == 0` é casa vazia.
    casas: Mutex<Vec<(i64, u32)>>,
}

impl Default for TetoNomesInexistentes {
    fn default() -> Self {
        TetoNomesInexistentes::com_casas(NOMES_INEXISTENTES_CASAS)
    }
}

impl TetoNomesInexistentes {
    pub fn com_casas(casas: usize) -> TetoNomesInexistentes {
        let chave = util::aleatorio::<32>().unwrap_or_else(|_| {
            // Sem aleatório do sistema: chave do relógio e do processo (só espalha as casas; sem
            // `getrandom` o servidor já falha antes, ao criar sessões e segredos).
            let n = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let h = util::sha256_hex(format!("{n}:{}", std::process::id()).as_bytes());
            let mut k = [0u8; 32];
            for (i, c) in k.iter_mut().enumerate() {
                *c = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap_or(0);
            }
            k
        });
        TetoNomesInexistentes {
            chave,
            casas: Mutex::new(vec![(0, 0); casas.max(1)]),
        }
    }

    fn casa(&self, nome: &str, total: usize) -> usize {
        use hmac::{KeyInit, Mac};
        let Ok(mut m) = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&self.chave) else {
            return 0;
        };
        m.update(nome.as_bytes());
        let d = m.finalize().into_bytes();
        let mut oito = [0u8; 8];
        oito.copy_from_slice(&d[..8]);
        (u64::from_le_bytes(oito) % total as u64) as usize
    }

    /// `Some(segundos)` se o nome já está no teto (mesma conta do `bloqueio_conta` da real).
    pub fn bloqueio(&self, nome: &str, agora_s: i64) -> Option<i64> {
        let c = travar(&self.casas);
        let (inicio, falhas) = c[self.casa(nome, c.len())];
        let fim = inicio.saturating_add(JANELA_PRIMEIRA_ENTRADA_CONTA_S);
        (fim > agora_s && falhas as usize >= FALHAS_PRIMEIRA_ENTRADA_CONTA)
            .then(|| (fim - agora_s).max(1))
    }

    /// Soma uma falha (mesmo `UPSERT` do `contar_falha_conta` da conta real).
    pub fn falhou(&self, nome: &str, agora_s: i64) {
        let mut c = travar(&self.casas);
        let i = self.casa(nome, c.len());
        let (inicio, falhas) = c[i];
        c[i] = if falhas == 0 || inicio.saturating_add(JANELA_PRIMEIRA_ENTRADA_CONTA_S) <= agora_s {
            (agora_s, 1)
        } else {
            (inicio, falhas.saturating_add(1))
        };
    }

    /// Tamanho fixo da tabela (não cresce com a entrada).
    pub fn casas(&self) -> usize {
        travar(&self.casas).len()
    }
}

// ------------------------------------------------------------ estado

/// O que o servidor guarda em memória para as sessões de navegador.
pub struct EstadoWeb {
    pub limitador: Limitador,
    /// C-13, S-42: fluxos ao vivo abertos por sessão (pelo resumo).
    derrubar: Mutex<HashMap<String, watch::Sender<bool>>>,
    /// C-33: no máximo `ARGON_VAGAS` derivações Argon2id (19 MiB cada) ao
    /// mesmo tempo, com conta ou com o resumo de enfeite.
    argon: Arc<Semaphore>,
    /// `CM-7.1`: fila própria (e menor) da primeira entrada de aparelho.
    argon_primeira_entrada: Arc<Semaphore>,
    /// `CM-7.1`: teto da primeira entrada para nomes que não são conta.
    pub nomes_primeira_entrada: TetoNomesInexistentes,
    /// Derivações em curso agora e o pico observado (medição e teste).
    pub argon_em_curso: Arc<AtomicUsize>,
    pub argon_pico: Arc<AtomicUsize>,
    /// C-33: a memória das derivações (no máximo uma por vaga), reusada.
    memorias: Arc<Mutex<Vec<Vec<argon2::Block>>>>,
}

impl Default for EstadoWeb {
    fn default() -> Self {
        EstadoWeb::com_vagas(ARGON_VAGAS)
    }
}

/// Resultado da verificação limitada da senha.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verificacao {
    Confere,
    NaoConfere,
    /// Sem vaga de Argon2id dentro de `ARGON_ESPERA`: `429` sem derivar.
    Saturado,
}

impl EstadoWeb {
    pub fn com_vagas(vagas: usize) -> EstadoWeb {
        EstadoWeb {
            limitador: Limitador::default(),
            derrubar: Mutex::new(HashMap::new()),
            argon: Arc::new(Semaphore::new(vagas.max(1))),
            argon_primeira_entrada: Arc::new(Semaphore::new(ARGON_VAGAS_PRIMEIRA_ENTRADA)),
            nomes_primeira_entrada: TetoNomesInexistentes::default(),
            argon_em_curso: Arc::default(),
            argon_pico: Arc::default(),
            memorias: Arc::default(),
        }
    }

    /// C-11 e C-33: a verificação Argon2id com vaga do semáforo. A vaga vai
    /// para dentro da tarefa bloqueante: se o cliente desistir, ela só volta
    /// quando a derivação termina (a memória fica sempre no teto).
    pub async fn verificar(&self, resumo: String, senha: String) -> Result<Verificacao, String> {
        self.verificar_na_fila(&self.argon, resumo, senha).await
    }

    /// `CM-7.1`: a mesma verificação, na fila própria da primeira entrada de aparelho (uma vaga,
    /// mesma espera curta; o excedente é [`Verificacao::Saturado`], `429` sem derivar).
    pub async fn verificar_primeira_entrada(
        &self,
        resumo: String,
        senha: String,
    ) -> Result<Verificacao, String> {
        self.verificar_na_fila(&self.argon_primeira_entrada, resumo, senha)
            .await
    }

    async fn verificar_na_fila(
        &self,
        fila: &Arc<Semaphore>,
        resumo: String,
        senha: String,
    ) -> Result<Verificacao, String> {
        let vaga = match tokio::time::timeout(ARGON_ESPERA, fila.clone().acquire_owned()).await {
            Ok(Ok(v)) => v,
            _ => return Ok(Verificacao::Saturado),
        };
        let (em, pico) = (self.argon_em_curso.clone(), self.argon_pico.clone());
        let memorias = self.memorias.clone();
        let ok = tokio::task::spawn_blocking(move || {
            let n = em.fetch_add(1, Ordering::SeqCst) + 1;
            pico.fetch_max(n, Ordering::SeqCst);
            let mut mem = travar(&memorias).pop().unwrap_or_default();
            let r = conferir_com(&resumo, &senha, &mut mem);
            if mem.len() == blocos_padrao() {
                travar(&memorias).push(mem);
            }
            em.fetch_sub(1, Ordering::SeqCst);
            drop(vaga);
            r
        })
        .await
        .map_err(|e| e.to_string())?;
        Ok(if ok {
            Verificacao::Confere
        } else {
            Verificacao::NaoConfere
        })
    }

    pub fn assinar_derrubada(&self, resumo: &str) -> watch::Receiver<bool> {
        let mut m = travar(&self.derrubar);
        if m.len() > 1024 {
            m.retain(|_, tx| tx.receiver_count() > 0);
        }
        m.entry(resumo.to_owned())
            .or_insert_with(|| watch::channel(false).0)
            .subscribe()
    }

    pub fn derrubar(&self, resumo: &str) {
        if let Some(tx) = travar(&self.derrubar).remove(resumo) {
            let _ = tx.send(true);
        }
    }
}

fn incluir_origem_host_hospedagem(origens: &mut Vec<String>, host_hospedagem: Option<&str>) {
    let Some(host) = host_hospedagem.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    let orig = format!("https://{}", host.to_ascii_lowercase());
    if crate::config::origem_app_valida(&orig) && !origens.contains(&orig) {
        origens.push(orig);
    }
}

/// Nome do cookie de sessão de navegador que o portal lê e grava. Com TLS próprio, e também com
/// a hospedagem no mesmo eTLD+1 (`mesmo_site_aceito`), só `__Host-motor_web`: host-only,
/// `Secure` e sem `Domain`, um host irmão (app ou publicado) não o planta com
/// `Domain=.<eTLD+1>` (cookie tossing). `motor_web` sem prefixo fica só para o laço local sem a
/// opção.
pub fn nome_cookie(srv: &Srv) -> &'static str {
    if srv.cfg.tls_consumo.is_some() || crate::c4_ponte::mesmo_site_sabido(srv) {
        "__Host-motor_web"
    } else {
        "motor_web"
    }
}

/// O valor do cookie de sessão de navegador, se veio.
pub fn cookie_web(c: &HeaderMap, nome: &str) -> Option<String> {
    for v in c.get_all(header::COOKIE) {
        let Ok(v) = v.to_str() else { continue };
        for par in v.split(';') {
            if let Some((k, val)) = par.trim().split_once('=')
                && k == nome
            {
                return Some(val.to_owned());
            }
        }
    }
    None
}

/// Há cookie de navegador (qualquer dos dois nomes)?
pub fn tem_cookie_web(c: &HeaderMap) -> bool {
    cookie_web(c, "motor_web").is_some() || cookie_web(c, "__Host-motor_web").is_some()
}

/// A sessão de navegador `resumo` vale no instante `agora` (C-11, C-17)?
/// Relógio por parâmetro: a mesma regra serve ao pedido, à revalidação do
/// fluxo ao vivo (C-13) e ao teste de 14/30 dias.
pub fn sessao_valida_em(
    banco: &banco::Banco,
    resumo: &str,
    agora: i64,
) -> Result<SessaoWeb, &'static str> {
    let s: SessaoWeb = banco
        .ler(SESSOES_WEB, resumo)
        .map_err(|_| "sessão inválida")?
        .ok_or("sessão inválida")?;
    if !s.valida(agora) {
        return Err("sessão vencida ou revogada");
    }
    Ok(s)
}

/// Erro ao autenticar cookie de navegador: distingue sessão inválida (`401`) de falha
/// transitória do banco (`503`), evitando deslogar quem está com sessão válida.
pub enum ErroAuthWeb {
    NaoAutenticado(&'static str),
    Banco(String),
}

/// Autentica pelo cookie de navegador sem bloquear o runtime Tokio (1 consulta SQL em `nucleo.db`).
/// `None` quando o pedido não traz cookie.
pub async fn autenticar_async(
    srv: &Srv,
    c: &HeaderMap,
) -> Option<Result<(Ator, String), ErroAuthWeb>> {
    let id = cookie_web(c, nome_cookie(srv))?;
    Some(
        autenticar_id_com_estado_async(srv, &id)
            .await
            .map(|(a, h, _)| (a, h)),
    )
}

/// Igual a [`autenticar_async`], mas também devolve `dois_fatores_pendente` (`true` quando a
/// política global exige 2FA para esta conta e ela ainda não tem TOTP nem Passkey ativa).
pub async fn autenticar_com_2fa_async(
    srv: &Srv,
    c: &HeaderMap,
) -> Option<Result<(Ator, String, bool), ErroAuthWeb>> {
    let id = cookie_web(c, nome_cookie(srv))?;
    Some(autenticar_id_com_estado_async(srv, &id).await)
}

async fn autenticar_id_com_estado_async(
    srv: &Srv,
    id: &str,
) -> Result<(Ator, String, bool), ErroAuthWeb> {
    use sqlx::Row;

    if id.len() != 43
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ErroAuthWeb::NaoAutenticado("sessão inválida"));
    }
    let resumo = util::sha256_hex(id.as_bytes());
    let agora = util::agora_unix();
    let pool = srv.banco.pool_nucleo();
    let row = sqlx::query(
        "SELECT s.pessoa, s.versao_seguranca AS s_ver, s.epoca_seguranca_global AS s_ep, \
                s.ultimo_uso_em, s.expira_em, s.revogada_em, \
                c.nome, c.papel, c.estado, c.senha_hash, c.versao_seguranca AS c_ver, \
                c.totp_ativo, \
                EXISTS(SELECT 1 FROM auth_passkeys p WHERE p.pessoa = c.pessoa AND p.revogada_em IS NULL) AS tem_passkey, \
                COALESCE((SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1), 1) AS epoca_global, \
                COALESCE((SELECT exigir_2fa_admin FROM auth_instalacao_estado WHERE id = 1), 1) AS exigir_2fa_admin, \
                COALESCE((SELECT exigir_2fa_equipe FROM auth_instalacao_estado WHERE id = 1), 0) AS exigir_2fa_equipe \
         FROM sessoes_web s \
         JOIN auth_contas c ON c.pessoa = s.pessoa \
         WHERE s.sessao_hash = ?1",
    )
    .bind(&resumo)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroAuthWeb::Banco(format!("autenticar sessao_web: {e}")))?;

    let Some(r) = row else {
        return Err(ErroAuthWeb::NaoAutenticado("sessão inválida"));
    };
    let pessoa: String = r
        .try_get("pessoa")
        .map_err(|e| ErroAuthWeb::Banco(e.to_string()))?;
    let s_ver: i64 = r
        .try_get("s_ver")
        .map_err(|e| ErroAuthWeb::Banco(e.to_string()))?;
    let s_ep: i64 = r
        .try_get("s_ep")
        .map_err(|e| ErroAuthWeb::Banco(e.to_string()))?;
    let ultimo_uso_em: i64 = r
        .try_get("ultimo_uso_em")
        .map_err(|e| ErroAuthWeb::Banco(e.to_string()))?;
    let expira_em: i64 = r
        .try_get("expira_em")
        .map_err(|e| ErroAuthWeb::Banco(e.to_string()))?;
    let revogada_em: Option<i64> = r
        .try_get("revogada_em")
        .map_err(|e| ErroAuthWeb::Banco(e.to_string()))?;
    let nome: String = r
        .try_get("nome")
        .map_err(|e| ErroAuthWeb::Banco(e.to_string()))?;
    let papel_str: String = r
        .try_get("papel")
        .map_err(|e| ErroAuthWeb::Banco(e.to_string()))?;
    let estado: String = r
        .try_get("estado")
        .map_err(|e| ErroAuthWeb::Banco(e.to_string()))?;
    let senha_hash: Option<String> = r
        .try_get("senha_hash")
        .map_err(|e| ErroAuthWeb::Banco(e.to_string()))?;
    let c_ver: i64 = r
        .try_get("c_ver")
        .map_err(|e| ErroAuthWeb::Banco(e.to_string()))?;
    let totp_ativo: i64 = r
        .try_get("totp_ativo")
        .map_err(|e| ErroAuthWeb::Banco(e.to_string()))?;
    let tem_passkey: bool = r
        .try_get("tem_passkey")
        .map_err(|e| ErroAuthWeb::Banco(e.to_string()))?;
    let epoca_global: i64 = r
        .try_get("epoca_global")
        .map_err(|e| ErroAuthWeb::Banco(e.to_string()))?;
    let exigir_2fa_admin: i64 = r
        .try_get("exigir_2fa_admin")
        .map_err(|e| ErroAuthWeb::Banco(e.to_string()))?;
    let exigir_2fa_equipe: i64 = r
        .try_get("exigir_2fa_equipe")
        .map_err(|e| ErroAuthWeb::Banco(e.to_string()))?;

    let fim = expira_em.min(ultimo_uso_em.saturating_add(INATIVIDADE_S));
    if revogada_em.is_some() || agora >= fim {
        return Err(ErroAuthWeb::NaoAutenticado("sessão vencida ou revogada"));
    }
    if estado != "ativa" || senha_hash.as_deref().unwrap_or("").is_empty() {
        return Err(ErroAuthWeb::NaoAutenticado("sessão inválida"));
    }
    if s_ver != c_ver || s_ep < epoca_global {
        return Err(ErroAuthWeb::NaoAutenticado("sessão revogada"));
    }
    if agora - ultimo_uso_em >= PASSO_ULTIMO_USO_S {
        let _ = sqlx::query(
            "UPDATE sessoes_web SET ultimo_uso_em = ?1 WHERE sessao_hash = ?2 AND revogada_em IS NULL",
        )
        .bind(agora)
        .bind(&resumo)
        .execute(pool)
        .await;
    }
    let papel = if papel_str == "administrador" {
        Papel::Administrador
    } else {
        Papel::Usuario
    };
    let requer_2fa =
        (papel == Papel::Administrador && exigir_2fa_admin != 0) || exigir_2fa_equipe != 0;
    let fator_configuravel = srv.cfg.cadernos.c3_conta.dois_passos_habilitado
        || srv.cfg.cadernos.c3_conta.webauthn.ligada();
    let dois_fatores_pendente = requer_2fa && fator_configuravel && totp_ativo == 0 && !tem_passkey;
    Ok((
        Ator {
            pessoa,
            nome,
            papel,
            tipo_ator: TipoAtor::Pessoa,
            escopos: Vec::new(),
        },
        resumo,
        dois_fatores_pendente,
    ))
}

/// Autentica pelo cookie de navegador (caminho síncrono legado para testes). `None` sem cookie.
#[allow(dead_code)]
pub fn autenticar(srv: &Srv, c: &HeaderMap) -> Option<Result<(Ator, String), &'static str>> {
    let id = cookie_web(c, nome_cookie(srv))?;
    Some(autenticar_id(srv, &id))
}

#[allow(dead_code)]
fn autenticar_id(srv: &Srv, id: &str) -> Result<(Ator, String), &'static str> {
    if id.len() != 43
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("sessão inválida");
    }
    let resumo = util::sha256_hex(id.as_bytes());
    let agora = util::agora_unix();
    let s = sessao_valida_em(&srv.banco, &resumo, agora)?;
    let conta: Conta = srv
        .banco
        .ler(CONTAS, &s.pessoa)
        .map_err(|_| "sessão inválida")?
        .ok_or("sessão inválida")?;
    if conta.estado != "ativa" || conta.senha_hash.is_empty() {
        return Err("sessão inválida");
    }
    if s.versao_seguranca != conta.versao_seguranca {
        return Err("sessão revogada");
    }
    let epoca_global = srv.banco.epoca_seguranca_global().unwrap_or(1);
    if s.epoca_seguranca_global < epoca_global {
        return Err("sessão revogada");
    }
    if agora - s.ultimo_uso_unix >= PASSO_ULTIMO_USO_S {
        let resumo_tx = resumo.clone();
        let _ = srv.banco.transacao(move |tx| {
            if let Some(mut x) = banco::ler::<SessaoWeb>(tx, SESSOES_WEB, &resumo_tx)?
                && x.valida(agora)
            {
                x.ultimo_uso_unix = agora;
                x.ultimo_uso = util::agora();
                banco::gravar(tx, SESSOES_WEB, &resumo_tx, &x)?;
            }
            Ok(())
        });
    }
    Ok((
        Ator {
            pessoa: conta.pessoa,
            nome: conta.nome,
            papel: conta.papel,
            tipo_ator: TipoAtor::Pessoa,
            escopos: Vec::new(),
        },
        resumo,
    ))
}

fn cookie(srv: &Srv, valor: &str, max_age: i64) -> String {
    let nome = nome_cookie(srv);
    // `__Host-` exige `Secure` (o navegador recusa sem ele); vale também sem TLS próprio quando a
    // opção `mesmo_site_aceito` força o prefixo (: TLS na borda, laço local `localhost`).
    let seguro = if srv.cfg.tls_consumo.is_some() || nome.starts_with("__Host-") {
        "; Secure"
    } else {
        ""
    };
    format!("{nome}={valor}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{seguro}")
}

fn com_cookie(mut r: Response, c: &str) -> Response {
    if let Ok(v) = HeaderValue::from_str(c) {
        r.headers_mut().append(header::SET_COOKIE, v);
    }
    r
}

/// `429` no formato único (S-44) com `Retry-After` (C-14, C-33).
fn taxa_excedida(m: &str, espera_s: u64) -> Response {
    let mut r = ErroApi::novo(429, "acesso.taxa_excedida", m, true).into_response();
    if let Ok(v) = HeaderValue::from_str(&espera_s.to_string()) {
        r.headers_mut().insert(header::RETRY_AFTER, v);
    }
    r
}

fn nao_autenticado() -> ErroApi {
    ErroApi::novo(401, "acesso.nao_autenticado", "Acesso requerido.", false)
}

fn papel_txt(p: Papel) -> &'static str {
    match p {
        Papel::Administrador => "administrador",
        Papel::Usuario => "usuario",
    }
}

// ------------------------------------------------------------ rotas

/// `POST /api/v1/sessao-web/entrar` (C-11, C-14).
///
/// Z6 (F1/F2): o IP é o que o filtro resolveu (`IpCliente`, `seguranca::ip_do_cliente`), nunca
/// lido aqui do soquete ou de cabeçalho; antes de qualquer Argon2id, um teto anônimo por chave de
/// IP (`Taxa::contar_anonimo(chave_ip(ip), "sessao_web.entrar", …)`, janela de 1 min).
pub async fn entrar(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    c: HeaderMap,
    b: Bytes,
) -> Response {
    // I-2b: o `Origin` (já exigido pelo filtro nesta rota) vai para o vínculo do desafio pré-2FA.
    let origem = c
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if let Err(espera) = srv.taxa.contar_anonimo(
        &crate::seguranca::chave_ip(ip),
        "sessao_web.entrar",
        ENTRAR_POR_IP_MIN,
    ) {
        return taxa_excedida(
            "Pedidos de entrada demais deste endereço; espere antes de tentar de novo.",
            espera.max(1),
        );
    }
    // R9: Turnstile opcional (`[cadernos.borda.turnstile]`), depois do teto por IP. O token vem
    // no campo `turnstile` do corpo; desligado, nada é lido.
    if srv.cfg.cadernos.borda.turnstile.modo != crate::borda_turnstile::ModoTurnstile::Desligado {
        let token = (b.len() <= CORPO_ENTRAR_MAX)
            .then(|| serde_json::from_slice::<Value>(&b).ok())
            .flatten()
            .and_then(|d| {
                d.get("turnstile")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
        if let Err(r) = crate::borda_turnstile::portao(
            &srv,
            token.as_deref(),
            ip,
            crate::borda_turnstile::AcaoTurnstile::Entrar,
        )
        .await
        {
            return r;
        }
    }
    match entrar_interno(&srv, ip, origem.as_deref(), &b).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

// `ErroApi` passa de 128 bytes só com a unificação de recursos do espaço de
// trabalho inteiro; é o mesmo padrão das 39 funções do Caderno 1 (B-1).
#[allow(clippy::result_large_err)]
async fn entrar_interno(
    srv: &Arc<Srv>,
    ip: IpAddr,
    origem: Option<&str>,
    b: &Bytes,
) -> Result<Response, ErroApi> {
    if b.len() > CORPO_ENTRAR_MAX {
        return Err(ErroApi::novo(
            413,
            "pedido.grande_demais",
            "Corpo do pedido acima do limite.",
            false,
        ));
    }
    let d: Value = serde_json::from_slice(b)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| ErroApi::novo(400, "pedido.invalido", "Corpo JSON inválido.", false))?;
    let (Some(pessoa), Some(senha)) = (d["pessoa"].as_str(), d["senha"].as_str()) else {
        return Err(ErroApi::novo(
            400,
            "pedido.invalido",
            "Faltam pessoa e senha.",
            false,
        ));
    };
    if pessoa.is_empty() || pessoa.len() > 128 || !senha_no_tamanho(senha) {
        return Err(ErroApi::novo(
            400,
            "pedido.invalido",
            "Pessoa ou senha fora do tamanho aceito (senha de 12 a 128 caracteres).",
            false,
        ));
    }
    // A chave de contagem nunca carrega texto arbitrário do pedido.
    let pessoa_chave = if util::pessoa_valida(pessoa) {
        pessoa.to_owned()
    } else {
        format!("#{}", &util::sha256_hex(pessoa.as_bytes())[..16])
    };
    // CM-7.1: reserva ANTES de verificar (a tentativa já conta como falha no par e no IP) e no
    // máximo uma verificação em andamento por `(pessoa, IP)`; o contador é o mesmo do segundo
    // passo web e da primeira entrada de aparelho.
    let reserva = match srv.web.limitador.reservar_unica(&pessoa_chave, ip) {
        Ok(r) => r,
        Err(espera) => {
            srv.banco.auditar(json!({"tipo": "sessao_web.bloqueio", "pessoa": pessoa_chave, "ip": ip.to_string(), "retry_after_s": espera.as_secs().max(1)}));
            return Ok(taxa_excedida(
                "Tentativas de entrada demais; espere antes de tentar de novo.",
                espera.as_secs().max(1),
            ));
        }
    };
    let conta: Option<Conta> = if util::pessoa_valida(pessoa) {
        match srv.banco.ler(CONTAS, pessoa) {
            Ok(c) => c,
            Err(e) => {
                reserva.liberar();
                return Err(ErroApi::interno(&e));
            }
        }
    } else {
        None
    };
    let conta_ativa = conta.filter(|c| c.estado == "ativa" && !c.senha_hash.is_empty());
    let senha = senha.to_owned();
    let resumo = conta_ativa
        .as_ref()
        .map(|c| c.senha_hash.clone())
        .unwrap_or_else(|| enfeite().to_owned());
    // Mesma verificação Argon2id com ou sem conta ativa (C-11, C3 §7.1: conta em
    // `convite_pendente` ou `suspensa` nunca autentica nem vira `ativa`), com vaga do
    // semáforo (C-33); sem vaga, `429` antes de derivar e sem contar falha.
    let confere = match srv.web.verificar(resumo, senha).await {
        Err(e) => {
            reserva.liberar();
            return Err(ErroApi::interno(&e));
        }
        Ok(Verificacao::Saturado) => {
            reserva.liberar();
            return Ok(taxa_excedida(
                "Servidor ocupado verificando outras entradas; tente de novo em instantes.",
                1,
            ));
        }
        Ok(v) => v == Verificacao::Confere,
    };
    let Some(conta) = conta_ativa.filter(|_| confere) else {
        // A reserva fica como falha (soltar a guarda só tira a marca de "verificando").
        drop(reserva);
        srv.banco.auditar(
            json!({"tipo": "sessao_web.falha", "pessoa": pessoa_chave, "ip": ip.to_string()}),
        );
        return Err(ErroApi::novo(
            401,
            "acesso.credenciais_invalidas",
            "Pessoa ou senha incorretas.",
            false,
        ));
    };
    // I-2b (C3-08.1, C3-04): conta com TOTP ativo não recebe cookie aqui. Abre o desafio pré-2FA
    // e responde sem `Set-Cookie`; o cookie só sai em `POST /sessao-web/dois-passos/verificar`
    // (`c3_conta`), pela mesma `abrir_sessao`. A contagem do par (pessoa, IP) NÃO é zerada antes
    // do segundo passo: ele gasta o mesmo orçamento, e entrar de novo com a senha certa não
    // devolve tentativas de código a quem só tem a senha (a senha certa só desfaz a reserva
    // DESTA tentativa). Erro de banco aqui falha fechado.
    // Conta sem TOTP: exatamente o caminho de antes.
    let exige = match crate::c3_conta::segundo_fator_exigido(srv, &conta.pessoa).await {
        Ok(x) => x,
        Err(e) => {
            reserva.liberar();
            return Err(e);
        }
    };
    if exige {
        reserva.liberar();
        return crate::c3_conta::abrir_desafio_pre_2fa(srv, &conta.pessoa, origem, ip).await;
    }
    reserva.devolver();
    abrir_sessao(srv, &conta, ip, None)
}

/// Cria a sessão de navegador e responde com o cookie (C-11). I-2b: extraída de `entrar_interno`
/// sem mudar o que faz, para o segundo passo (`c3_conta`) abrir a mesma sessão; `mfa` só entra no
/// registro de auditoria.
#[allow(clippy::result_large_err)]
pub(crate) fn abrir_sessao(
    srv: &Srv,
    conta: &Conta,
    ip: IpAddr,
    mfa: Option<&'static str>,
) -> Result<Response, ErroApi> {
    let id = util::b64(&util::aleatorio::<32>().map_err(|e| ErroApi::interno(&e))?);
    let resumo = util::sha256_hex(id.as_bytes());
    let agora = util::agora_unix();
    let expira = agora + TETO_S;
    let epoca_global = srv.banco.epoca_seguranca_global().unwrap_or(1);
    let (mfa_verificado_em, mfa_metodo) = match mfa {
        Some(m) => (Some(agora), Some(m.to_owned())),
        None => (None, None),
    };
    let s = SessaoWeb {
        pessoa: conta.pessoa.clone(),
        criado_em: util::agora(),
        expira_em: time::OffsetDateTime::from_unix_timestamp(expira)
            .map(util::hora_de)
            .unwrap_or_default(),
        ultimo_uso: util::agora(),
        criado_unix: agora,
        expira_unix: expira,
        ultimo_uso_unix: agora,
        revogada_unix: None,
        versao_seguranca: conta.versao_seguranca,
        epoca_seguranca_global: epoca_global,
        ip_criacao: ip.to_string(),
        mfa_verificado_em,
        mfa_metodo,
    };
    let quem = conta.pessoa.clone();
    let resumo_tx = resumo.clone();
    let mut entrada = json!({"tipo": "sessao_web.entrada", "pessoa": quem, "ip": ip.to_string()});
    if let Some(m) = mfa {
        entrada["mfa"] = json!(m);
    }
    srv.banco
        .transacao(move |tx| {
            banco::gravar(tx, SESSOES_WEB, &resumo_tx, &s)?;
            banco::auditar(tx, &entrada)
        })
        .map_err(|e| ErroApi::interno(&e))?;
    let r = (
        StatusCode::OK,
        axum::Json(
            json!({"ok": true, "pessoa": conta.pessoa, "nome": conta.nome,
            "papel": papel_txt(conta.papel), "versao_ativos": srv.ativos.versao}),
        ),
    )
        .into_response();
    Ok(com_cookie(r, &cookie(srv, &id, INATIVIDADE_S)))
}

/// `GET /api/v1/sessao-web/atual` (C-12, C-16, PS-C1, Onda 3).
pub async fn atual(
    State(srv): State<Arc<Srv>>,
    c: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    pendente_ext: Option<Extension<crate::seguranca::DoisFatoresPendente>>,
) -> Response {
    let Ok(a) = ident.ator() else {
        return nao_autenticado().into_response();
    };
    let escopo_acesso: String = if a.humano() {
        let pessoa_norm = a.pessoa.trim().to_ascii_lowercase();
        sqlx::query_scalar::<_, String>(
            "SELECT escopo_acesso FROM auth_contas WHERE lower(pessoa) = ?1 OR lower(email) = ?1 LIMIT 1",
        )
        .bind(&pessoa_norm)
        .fetch_optional(srv.banco.pool_nucleo())
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| "completo".to_owned())
    } else {
        "servico".to_owned()
    };
    let eh_so_apps = escopo_acesso == "so_apps";
    let nucleo_ativo = srv.nucleo().is_some();
    // Falha no domínio N2 não derruba a sessão: a tela recebe a área padrão e lista vazia.
    let estado_areas = if !eh_so_apps && let Some(n) = srv.nucleo() {
        n.areas_srv.estado_sessao_areas(&srv, &a).await.ok()
    } else {
        None
    };
    let (area_ativa, area_migrada_de, areas, pendencias_outras_areas) = match estado_areas {
        Some(est) => (
            est.area_ativa,
            est.area_migrada_de,
            json!(est.areas),
            est.pendencias_outras_areas,
        ),
        None => {
            let padrao = srv
                .cfg
                .area_padrao
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "trabalho".to_owned());
            (padrao, None, json!([]), 0usize)
        }
    };
    let mut origens_apps_permitidas: Vec<String> = Vec::new();
    for o in &srv.cfg.origens_apps_permitidas {
        let limpa = o.trim().trim_end_matches('/').to_owned();
        if crate::config::origem_app_valida(&limpa) && !origens_apps_permitidas.contains(&limpa) {
            origens_apps_permitidas.push(limpa);
        }
    }
    if let Some(n) = srv.nucleo()
        && let Ok(Some(hc)) = n.c4.obter_hospedagem_config().await
    {
        incluir_origem_host_hospedagem(&mut origens_apps_permitidas, hc.host_hospedagem.as_deref());
    }
    let nav_ativo = nucleo_ativo && !eh_so_apps && srv.cfg.navegador.ativo();
    let term_ativo = nucleo_ativo
        && !eh_so_apps
        && srv.cfg.terminal.habilitado
        && (!srv.cfg.terminal.exigir_admin || a.admin());
    let apps_ativo = nucleo_ativo && srv.cfg.apps.ativo(&origens_apps_permitidas);
    //  (telas): as rotas de plugins valem para pessoa de conta completa (serviço e `so_apps`
    // recebem `403` nelas). Não diz se a chave geral está ligada: isso vem no `GET /plugins`.
    let plugins_ativo = nucleo_ativo && a.humano() && escopo_acesso == "completo";
    let seq_atual_num = srv.banco.ultimo_seq_global().unwrap_or(0);
    srv.registrar_seq_entregue(&a.pessoa, seq_atual_num);
    let r = (
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "autenticado": true,
            "pessoa": a.pessoa,
            "nome": a.nome,
            "papel": papel_txt(a.papel),
            "tipo_ator": a.tipo_ator,
            "modo_auth": cred.modo,
            "dois_fatores_pendente": pendente_ext.is_some_and(|Extension(p)| p.0),
            "versao_ativos": srv.ativos.versao,
            "seq_atual": crate::api::formatar_cursor_global(seq_atual_num),
            "escopo_acesso": escopo_acesso,
            "area_ativa": area_ativa,
            "area_migrada_de": area_migrada_de,
            "areas": areas,
            "pendencias_outras_areas": pendencias_outras_areas,
            "origens_apps_permitidas": origens_apps_permitidas,
            "capacidades": {
                "orquestracao": nucleo_ativo && !eh_so_apps,
                "areas": nucleo_ativo && !eh_so_apps,
                "arquivos_vps": nucleo_ativo && !eh_so_apps,
                "navegador_interno": nav_ativo,
                "terminal": term_ativo,
                "terminal_vps": term_ativo,
                "apps": apps_ativo,
                "plugins": plugins_ativo,
            }
        })),
    )
        .into_response();
    // Renova a validade do cookie pela atividade (14 dias, sem passar do
    // teto absoluto).
    if let Some(resumo) = &cred.sessao_web
        && let Some(id) = cookie_web(&c, nome_cookie(&srv))
        && let Ok(Some(expira_em)) =
            sqlx::query_scalar::<_, i64>("SELECT expira_em FROM sessoes_web WHERE sessao_hash = ?1")
                .bind(resumo)
                .fetch_optional(srv.banco.pool_nucleo())
                .await
    {
        let resta = expira_em - util::agora_unix();
        return com_cookie(r, &cookie(&srv, &id, resta.clamp(0, INATIVIDADE_S)));
    }
    r
}

/// `POST /api/v1/sessao-web/sair` (C-13, C4-07.3).
pub async fn sair(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    if let Some(resumo) = &cred.sessao_web {
        let agora = util::agora_unix();
        let pessoa = ident.0.as_ref().map(|a| a.pessoa.clone()).ok();
        let pessoa_rev = pessoa.clone();
        let resumo_tx = resumo.clone();
        let r = srv.banco.transacao(move |tx| {
            if let Some(mut s) = banco::ler::<SessaoWeb>(tx, SESSOES_WEB, &resumo_tx)? {
                s.revogada_unix = Some(agora);
                banco::gravar(tx, SESSOES_WEB, &resumo_tx, &s)?;
            }
            banco::auditar(tx, &json!({"tipo": "sessao_web.saida", "pessoa": pessoa}))
        });
        // Os fluxos caem mesmo se a gravação falhar (inclui navegador e terminal SSE).
        srv.web.derrubar(resumo);
        // C4-07.3: revoga sessões isoladas de apps e bilhetes pendentes desta sessão web.
        if let Some(n) = srv.nucleo() {
            let ator_rev = pessoa_rev.as_deref().unwrap_or("sessao_web");
            let _ =
                n.c4.revogar_sessoes_e_bilhetes(
                    &nucleo_subir::c4::repositorio::EscopoRevogacaoSessoes::PorSessaoOrigem {
                        origem_tipo: "web".to_owned(),
                        sessao_origem_ref: resumo.clone(),
                    },
                    ator_rev,
                    agora,
                )
                .await;
        }
        if let Err(e) = r {
            return ErroApi::interno(&e).into_response();
        }
    }
    let r = (StatusCode::OK, axum::Json(json!({"ok": true}))).into_response();
    com_cookie(r, &cookie(&srv, "", 0))
}

// ------------------------------------------------------------ retenção

/// C-17: sessões vencidas ou revogadas saem 24 h depois.
pub fn limpar_tx(tx: &mut banco::Tx<'_>, agora: i64) -> banco::Res<u64> {
    let mut n = 0;
    for (k, s) in banco::listar_tx::<SessaoWeb>(tx, SESSOES_WEB)? {
        let fim = s.revogada_unix.map_or(s.fim(), |r| r.min(s.fim()));
        if fim.saturating_add(LIMPEZA_S) < agora {
            banco::remover(tx, SESSOES_WEB, &k)?;
            n += 1;
        }
    }
    Ok(n)
}

// ------------------------------------------------------------ subcomando

pub const USO_CONTA: &str = "uso:
  servico conta definir --config <arquivo.toml> --pessoa <id> --nome <nome> --papel <administrador|usuario> [--email <email>] (--senha-stdin | --senha-arquivo <caminho 0600>)";

fn arg<'a>(args: &'a [String], nome: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == nome)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

fn sem_fim_de_linha(mut s: String) -> String {
    if s.ends_with('\n') {
        s.pop();
        if s.ends_with('\r') {
            s.pop();
        }
    }
    s
}

/// `servico conta definir` (C-10). Abre o banco de estado diretamente:
/// roda com o servidor parado (o redb trava o arquivo para um processo).
pub fn cli_definir(args: &[String]) -> Result<String, String> {
    if args
        .iter()
        .any(|a| a == "--senha" || a.starts_with("--senha="))
    {
        return Err("a senha nunca vai em argumento: use --senha-stdin ou --senha-arquivo".into());
    }
    let (Some(cfg), Some(pessoa), Some(nome), Some(papel)) = (
        arg(args, "--config"),
        arg(args, "--pessoa"),
        arg(args, "--nome"),
        arg(args, "--papel"),
    ) else {
        return Err(USO_CONTA.into());
    };
    let papel = match papel {
        "administrador" => Papel::Administrador,
        "usuario" => Papel::Usuario,
        _ => return Err("--papel: administrador ou usuario".into()),
    };
    if !util::pessoa_valida(pessoa) {
        return Err("--pessoa: identificador inválido (S-4)".into());
    }
    if nome.is_empty() || nome.chars().count() > 120 {
        return Err("--nome: de 1 a 120 caracteres".into());
    }
    let senha = if args.iter().any(|a| a == "--senha-stdin") {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
            .map_err(|e| format!("entrada padrão: {e}"))?;
        sem_fim_de_linha(s)
    } else if let Some(p) = arg(args, "--senha-arquivo") {
        let p = std::path::Path::new(p);
        crate::config::chave_privada(p).map_err(|_| {
            format!(
                "--senha-arquivo {}: o arquivo tem de existir e ser 0600",
                p.display()
            )
        })?;
        let s = std::fs::read_to_string(p).map_err(|e| format!("--senha-arquivo: {e}"))?;
        sem_fim_de_linha(s)
    } else {
        return Err(USO_CONTA.into());
    };
    if !senha_no_tamanho(&senha) {
        return Err(format!(
            "a senha tem de ter de {SENHA_MIN} a {SENHA_MAX} caracteres"
        ));
    }
    let email_opt = arg(args, "--email").map(|s| s.trim().to_ascii_lowercase());
    if let Some(ref em) = email_opt
        && (em.len() < 3 || em.len() > 254 || !em.find('@').is_some_and(|i| i > 0))
    {
        return Err("--email: formato inválido".into());
    }
    let c = crate::config::Config::ler(std::path::Path::new(cfg))?;
    banco::pasta_privada(&c.pasta_dados)?;
    let raiz_areas = c
        .raiz_areas
        .clone()
        .unwrap_or_else(|| c.pasta_dados.join("areas"));
    let b = banco::Banco::abrir_com_raiz(&c.pasta_dados.join("bancos"), Some(&raiz_areas))?;
    let existente: Option<Conta> = b.ler(CONTAS, pessoa)?;
    let nova_versao = existente
        .as_ref()
        .map_or(1, |e| e.versao_seguranca.saturating_add(1));
    let email_final = email_opt.unwrap_or_else(|| {
        existente
            .as_ref()
            .map(|e| e.email.clone())
            .unwrap_or_default()
    });
    let conta = Conta {
        pessoa: pessoa.into(),
        email: email_final,
        nome: nome.into(),
        papel,
        estado: "ativa".into(),
        senha_hash: derivar(&senha)?,
        versao_seguranca: nova_versao,
        atualizada_em: util::agora(),
    };
    drop(senha);
    let pessoa_tx = pessoa.to_owned();
    let revogadas = b.transacao(move |tx| {
        banco::gravar(tx, CONTAS, &pessoa_tx, &conta)?;
        // Troca de senha (ou de papel): toda sessão de navegador ativa da pessoa cai.
        let n = revogar_da_pessoa_tx(tx, &pessoa_tx, util::agora_unix())?;
        banco::auditar(
            tx,
            &json!({"tipo": "conta.definida", "pessoa": pessoa_tx, "papel": papel_txt(papel), "sessoes_web_revogadas": n}),
        )?;
        Ok(n)
    })?;
    Ok(if revogadas > 0 {
        format!("conta definida: {pessoa} ({revogadas} sessão(ões) de navegador revogada(s))")
    } else {
        format!("conta definida: {pessoa}")
    })
}

/// Revoga as sessões de navegador ainda válidas de `pessoa`.
pub fn revogar_da_pessoa_tx(tx: &mut banco::Tx<'_>, pessoa: &str, agora: i64) -> banco::Res<u64> {
    let mut n = 0;
    for (k, mut s) in banco::listar_tx::<SessaoWeb>(tx, SESSOES_WEB)? {
        if s.pessoa == pessoa && s.revogada_unix.is_none() {
            s.revogada_unix = Some(agora);
            banco::gravar(tx, SESSOES_WEB, &k, &s)?;
            n += 1;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn argon2id_ida_e_volta() {
        let h = derivar("senha-de-teste-1").unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(!h.contains("senha-de-teste-1"));
        assert!(conferir(&h, "senha-de-teste-1"));
        assert!(!conferir(&h, "senha-de-teste-2"));
        assert!(!conferir("lixo", "senha-de-teste-1"));
        // Sal único por derivação.
        assert_ne!(h, derivar("senha-de-teste-1").unwrap());
    }

    #[test]
    fn tamanho_da_senha() {
        assert!(!senha_no_tamanho("curta"));
        assert!(senha_no_tamanho("doze-letras!"));
        assert!(senha_no_tamanho(&"á".repeat(128)));
        assert!(!senha_no_tamanho(&"a".repeat(129)));
    }

    fn ip_n(i: usize) -> IpAddr {
        format!("10.{}.{}.{}", 1 + i / 62_500, (i / 250) % 250, i % 250)
            .parse()
            .unwrap()
    }

    #[test]
    fn limitador() {
        let l = Limitador::default();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        for _ in 0..FALHAS_POR_PAR {
            assert!(l.bloqueio("ana", ip).is_none());
            l.falhou("ana", ip);
        }
        assert!(l.bloqueio("ana", ip).is_some());
        assert!(l.bloqueio("bia", ip).is_none());
        for i in 0..CHAVES_MAX / 2 + 50 {
            l.falhou(&format!("p{i}"), ip_n(i));
        }
        assert!(l.chaves() <= CHAVES_MAX);
    }

    /// CM-7.1: reserva antes de verificar, com no máximo uma verificação em andamento por
    /// `(pessoa, IP)`; senha e TOTP gastam o mesmo orçamento (5 por par).
    #[test]
    fn reserva_unica_por_par_e_orcamento_compartilhado() {
        let l = Limitador::default();
        let ip: IpAddr = "198.51.100.9".parse().unwrap();
        let outro: IpAddr = "198.51.100.10".parse().unwrap();
        let g = l.reservar_unica("ana", ip).expect("primeira vaga");
        // Segundo pedido do mesmo par enquanto o primeiro verifica: recusa sem reservar.
        assert_eq!(l.reservar_unica("ana", ip).err(), Some(ESPERA_EM_ANDAMENTO));
        // Outro IP (outro par) não espera.
        let g2 = l.reservar_unica("ana", outro).expect("outro par");
        g2.liberar();
        // Fator errado: a guarda sai e a marca fica como falha.
        drop(g);
        for _ in 1..FALHAS_POR_PAR {
            let g = l.reservar_unica("ana", ip).expect("ainda no orçamento");
            drop(g);
        }
        // Quinta falha registrada (1 + 4): a sexta é recusada pelo teto, não pela marca.
        let e = l.reservar_unica("ana", ip).err().expect("teto do par");
        assert!(e > ESPERA_EM_ANDAMENTO, "{e:?}");
        // `liberar` desfaz só a própria reserva; `devolver` zera o par.
        let l2 = Limitador::default();
        let g = l2.reservar_unica("bia", ip).unwrap();
        g.devolver();
        assert!(l2.bloqueio("bia", ip).is_none());
        for _ in 0..FALHAS_POR_PAR - 1 {
            drop(l2.reservar_unica("bia", ip).unwrap());
        }
        let g = l2.reservar_unica("bia", ip).unwrap();
        g.liberar();
        assert!(l2.bloqueio("bia", ip).is_none(), "a liberada não conta");
        drop(l2.reservar_unica("bia", ip).unwrap());
        assert!(l2.bloqueio("bia", ip).is_some(), "a quinta falha conta");
    }

    /// CM-7.1: teto de nomes inexistentes da primeira entrada igual ao da conta real (10 em
    /// 24 h, janela fixa da primeira falha) e sem despejo: estourar X e inundar nomes novos não
    /// devolve X ao `401` (oráculo de existência pelo despejo).
    #[test]
    fn teto_de_nomes_inexistentes_sem_despejo() {
        let t = TetoNomesInexistentes::com_casas(NOMES_INEXISTENTES_CASAS);
        for i in 0..FALHAS_PRIMEIRA_ENTRADA_CONTA as i64 {
            assert!(t.bloqueio("fantasma", 1_000 + i).is_none());
            t.falhou("fantasma", 1_000 + i);
        }
        let espera = t.bloqueio("fantasma", 2_000).expect("no teto");
        assert_eq!(espera, 1_000 + JANELA_PRIMEIRA_ENTRADA_CONTA_S - 2_000);
        // Inundação: muito mais nomes do que casas não despeja o contador de X.
        for i in 0..(2 * NOMES_INEXISTENTES_CASAS) {
            t.falhou(&format!("n{i}"), 3_000);
        }
        assert_eq!(t.casas(), NOMES_INEXISTENTES_CASAS, "tamanho fixo");
        assert_eq!(
            t.bloqueio("fantasma", 4_000),
            Some(1_000 + JANELA_PRIMEIRA_ENTRADA_CONTA_S - 4_000),
            "X segue 429 até o mesmo instante"
        );
        // Janela fixa, como `auth_tentativas_conta`: vence 24 h depois da PRIMEIRA falha.
        assert!(
            t.bloqueio("fantasma", 1_000 + JANELA_PRIMEIRA_ENTRADA_CONTA_S)
                .is_none()
        );
        t.falhou("fantasma", 1_000 + JANELA_PRIMEIRA_ENTRADA_CONTA_S);
        assert!(
            t.bloqueio("fantasma", 1_001 + JANELA_PRIMEIRA_ENTRADA_CONTA_S)
                .is_none(),
            "recomeçou com 1 falha"
        );
    }

    /// Base-2, item 2.1 (C-14): encher o limitador até o teto (e além) com
    /// chaves novas não bloqueadas não solta o atacante já bloqueado, nem
    /// pelo par `(pessoa, IP)` nem pelo IP.
    #[test]
    fn limitador_cheio_nao_solta_bloqueado() {
        let l = Limitador::default();
        let atacante: IpAddr = "203.0.113.7".parse().unwrap();
        // Par bloqueado (5 falhas da "ana") e IP bloqueado (30 no total).
        for _ in 0..FALHAS_POR_PAR {
            l.falhou("ana", atacante);
        }
        for i in 0..FALHAS_POR_IP - FALHAS_POR_PAR {
            l.falhou(&format!("x{i}"), atacante);
        }
        let antes = l.bloqueio("ana", atacante).expect("par bloqueado");
        assert!(l.bloqueio("outra", atacante).is_some(), "IP bloqueado");
        // A entrada do atacante para de ser atualizada; chegam chaves novas
        // (2 por falha: par e IP) até passar duas vezes do teto.
        for i in 0..CHAVES_MAX {
            l.falhou(&format!("p{i}"), ip_n(i));
            assert!(l.chaves() <= CHAVES_MAX);
        }
        // O mapa encheu (houve despejo: 2 × teto chaves novas) e segue no teto.
        assert!(
            l.chaves() >= CHAVES_MAX - CHAVES_MAX / 16 - 2,
            "{}",
            l.chaves()
        );
        let depois = l.bloqueio("ana", atacante).expect("o par seguiu bloqueado");
        assert!(depois <= antes && depois > JANELA - Duration::from_secs(60));
        assert!(
            l.bloqueio("outra", atacante).is_some(),
            "o IP seguiu bloqueado"
        );
    }

    /// (iii): só com 100% do mapa bloqueado sai um bloqueio, o que vence
    /// primeiro; o teto de memória vale sempre.
    #[test]
    fn limitador_todo_bloqueado_respeita_o_teto() {
        let l = Limitador::com_teto(4);
        let (a, b): (IpAddr, IpAddr) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        for _ in 0..FALHAS_POR_PAR {
            l.falhou("ana", a);
        }
        for _ in 0..FALHAS_POR_PAR {
            l.falhou("bia", b);
        }
        // 4 chaves, os dois pares bloqueados; os IPs (5 falhas) não.
        assert_eq!(l.chaves(), 4);
        let c: IpAddr = "10.0.0.3".parse().unwrap();
        l.falhou("cris", c);
        assert_eq!(l.chaves(), 4);
        assert!(l.bloqueio("ana", a).is_some() && l.bloqueio("bia", b).is_some());
        // Agora o mapa é ana, bia (bloqueados) e cris/c (1 falha cada).
        for _ in 0..FALHAS_POR_PAR {
            l.falhou("cris", c);
        }
        assert_eq!(l.chaves(), 4);
        // Mapa: três pares bloqueados e o IP `c` (6 de 30). Duas chaves
        // novas: sai primeiro o IP não bloqueado; com o resto 100%
        // bloqueado, sai o bloqueio que vence primeiro (o da Ana).
        l.falhou("davi", "10.0.0.4".parse().unwrap());
        assert_eq!(l.chaves(), 4);
        assert!(l.bloqueio("ana", a).is_none());
        assert!(l.bloqueio("bia", b).is_some());
        assert!(l.bloqueio("cris", c).is_some());
    }

    /// Base-2, item 2.2 (C-33): rajada acima das vagas; no máximo
    /// `ARGON_VAGAS` derivações em paralelo e o excesso sai `Saturado`.
    #[test]
    fn argon2id_com_vagas_limitadas() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(16)
            .enable_all()
            .build()
            .unwrap();
        let e = Arc::new(EstadoWeb::default());
        let resumo = enfeite().to_owned();
        let (saturadas, feitas) = rt.block_on(async {
            // 1. Satura explicitamente todas as vagas reais do semáforo para garantir
            // `Verificacao::Saturado` sem depender da velocidade da CPU.
            let vagas_ocupadas = e
                .argon
                .clone()
                .acquire_many_owned(ARGON_VAGAS as u32)
                .await
                .unwrap();
            let mut hs_sat = Vec::new();
            for _ in 0..4 {
                let (e, r) = (e.clone(), resumo.clone());
                hs_sat.push(tokio::spawn(async move {
                    e.verificar(r, "senha-errada-123".into()).await.unwrap()
                }));
            }
            let mut out_sat = Vec::new();
            for h in hs_sat {
                out_sat.push(h.await.unwrap());
            }
            drop(vagas_ocupadas);

            // 2. Rajada paralela com vagas livres: todas executam respeitando o teto
            // `1..=ARGON_VAGAS`.
            let barreira = Arc::new(tokio::sync::Barrier::new(ARGON_VAGAS * 4));
            let mut hs_ok = Vec::new();
            for _ in 0..(ARGON_VAGAS * 4) {
                let (e, r, b) = (e.clone(), resumo.clone(), barreira.clone());
                hs_ok.push(tokio::spawn(async move {
                    b.wait().await;
                    e.verificar(r, "senha-errada-123".into()).await.unwrap()
                }));
            }
            let mut out_ok = Vec::new();
            for h in hs_ok {
                out_ok.push(h.await.unwrap());
            }
            (out_sat, out_ok)
        });
        let saturado = saturadas
            .iter()
            .filter(|v| **v == Verificacao::Saturado)
            .count();
        let feitas = feitas
            .iter()
            .filter(|v| **v == Verificacao::NaoConfere)
            .count();
        assert_eq!(
            saturado, 4,
            "esperava todas saturadas com vagas ocupadas: {saturadas:?}"
        );
        assert_eq!(feitas, ARGON_VAGAS * 4);
        let pico = e.argon_pico.load(Ordering::SeqCst);
        assert!(
            (1..=ARGON_VAGAS).contains(&pico),
            "pico de {pico} derivações em paralelo"
        );
        assert_eq!(e.argon_em_curso.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn bf26_incluir_origem_host_hospedagem_na_sessao() {
        let mut origs = Vec::new();
        incluir_origem_host_hospedagem(&mut origs, Some("App.Exemplo.Invalid"));
        incluir_origem_host_hospedagem(&mut origs, Some("app.exemplo.invalid"));
        incluir_origem_host_hospedagem(&mut origs, None);
        assert_eq!(origs, vec!["https://app.exemplo.invalid".to_owned()]);
    }

    fn banco_de_teste(nome: &str) -> banco::Banco {
        let d = std::env::temp_dir().join(format!("servico-unidade-{}-{nome}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        banco::Banco::abrir(&d).unwrap()
    }

    fn conta_teste(pessoa: &str) -> Conta {
        Conta {
            pessoa: pessoa.into(),
            email: format!("{pessoa}@local.invalid"),
            nome: pessoa.into(),
            papel: Papel::Usuario,
            estado: "ativa".into(),
            senha_hash: enfeite().to_owned(),
            versao_seguranca: 1,
            atualizada_em: util::agora(),
        }
    }

    fn sessao(pessoa: &str, criada: i64, uso: i64) -> SessaoWeb {
        SessaoWeb {
            pessoa: pessoa.into(),
            criado_em: String::new(),
            expira_em: String::new(),
            ultimo_uso: String::new(),
            criado_unix: criada,
            expira_unix: criada + TETO_S,
            ultimo_uso_unix: uso,
            revogada_unix: None,
            versao_seguranca: 1,
            epoca_seguranca_global: 1,
            ip_criacao: "127.0.0.1".into(),
            mfa_verificado_em: None,
            mfa_metodo: None,
        }
    }

    /// Base-2, item 2.6 (C-11, C-17), com relógio dado: 14 dias sem uso,
    /// teto de 30 dias com uso recente e a limpeza 24 h depois.
    #[test]
    fn relogio_14_30_dias_e_limpeza_24h() {
        let b = banco_de_teste("relogio");
        let t0: i64 = 1_800_000_000;
        const DIA: i64 = 86_400;
        // A: sem uso desde t0. B: usada todo dia (último uso há 1 h).
        // C: revogada em t0 + 1 dia.
        let a = sessao("ana", t0, t0);
        let mut bb = sessao("ana", t0, t0 + TETO_S - 3600);
        bb.ultimo_uso_unix = t0 + TETO_S - 3600;
        let mut c = sessao("bia", t0, t0);
        c.revogada_unix = Some(t0 + DIA);
        b.transacao(move |tx| {
            banco::gravar(tx, CONTAS, "ana", &conta_teste("ana"))?;
            banco::gravar(tx, CONTAS, "bia", &conta_teste("bia"))?;
            banco::gravar(tx, SESSOES_WEB, "a", &a)?;
            banco::gravar(tx, SESSOES_WEB, "b", &bb)?;
            banco::gravar(tx, SESSOES_WEB, "c", &c)
        })
        .unwrap();
        // 14 dias de inatividade: vale até o último segundo, recusa já no
        // instante seguinte.
        assert!(sessao_valida_em(&b, "a", t0 + INATIVIDADE_S - 1).is_ok());
        assert_eq!(
            sessao_valida_em(&b, "a", t0 + INATIVIDADE_S).err(),
            Some("sessão vencida ou revogada")
        );
        // 30 dias absolutos, mesmo com uso há uma hora.
        assert!(sessao_valida_em(&b, "b", t0 + TETO_S - 1).is_ok());
        assert!(sessao_valida_em(&b, "b", t0 + TETO_S).is_err());
        // Revogada: recusa a partir da revogação, qualquer que seja a hora.
        assert!(sessao_valida_em(&b, "c", t0 + 60).is_err());
        assert!(sessao_valida_em(&b, "c", t0 + DIA).is_err());
        assert!(sessao_valida_em(&b, "nao-existe", t0).is_err());
        let limpar = |agora: i64| b.transacao(move |tx| limpar_tx(tx, agora)).unwrap();
        let resta = |k: &str| b.ler::<SessaoWeb>(SESSOES_WEB, k).unwrap().is_some();
        // Dentro das 24 h depois de vencer ou revogar: tudo fica.
        assert_eq!(limpar(t0 + DIA + LIMPEZA_S), 0);
        assert!(resta("c"), "revogada saiu antes das 24 h");
        // C: revogada há 24 h e 1 s, sai; A e B continuam.
        assert_eq!(limpar(t0 + DIA + LIMPEZA_S + 1), 1);
        assert!(!resta("c") && resta("a") && resta("b"));
        // A venceu em t0 + 14 d: fica até t0 + 15 d, sai depois.
        assert_eq!(limpar(t0 + INATIVIDADE_S + LIMPEZA_S), 0);
        assert!(resta("a"));
        assert_eq!(limpar(t0 + INATIVIDADE_S + LIMPEZA_S + 1), 1);
        assert!(!resta("a") && resta("b"));
        // B venceu pelo teto em t0 + 30 d (com uso recente): mesma regra.
        assert_eq!(limpar(t0 + TETO_S + LIMPEZA_S), 0);
        assert!(resta("b"));
        assert_eq!(limpar(t0 + TETO_S + LIMPEZA_S + 1), 1);
        assert!(!resta("b"));
    }

    /// Base-2, item 2.6: a troca de senha revoga as sessões ativas da
    /// pessoa (e só dela).
    #[test]
    fn troca_de_senha_revoga_sessoes_da_pessoa() {
        let b = banco_de_teste("troca");
        let t0 = util::agora_unix();
        b.transacao(move |tx| {
            banco::gravar(tx, CONTAS, "ana", &conta_teste("ana"))?;
            banco::gravar(tx, CONTAS, "bia", &conta_teste("bia"))?;
            banco::gravar(tx, SESSOES_WEB, "a1", &sessao("ana", t0, t0))?;
            banco::gravar(tx, SESSOES_WEB, "a2", &sessao("ana", t0, t0))?;
            banco::gravar(tx, SESSOES_WEB, "b1", &sessao("bia", t0, t0))
        })
        .unwrap();
        let n = b
            .transacao(move |tx| revogar_da_pessoa_tx(tx, "ana", t0 + 1))
            .unwrap();
        assert_eq!(n, 2);
        assert!(sessao_valida_em(&b, "a1", t0 + 1).is_err());
        assert!(sessao_valida_em(&b, "a2", t0 + 1).is_err());
        assert!(sessao_valida_em(&b, "b1", t0 + 1).is_ok());
    }

    /// C3 §7.1 / N2c-0: conta criada em `convite_pendente` sem senha não entra
    /// nem vira `ativa` por tentativa de gravação sem senha válida.
    #[test]
    fn conta_convite_pendente_nao_vira_ativa_sem_senha() {
        let b = banco_de_teste("convite-pendente");
        let pendente = Conta {
            pessoa: "convidado".into(),
            email: "convidado@local.invalid".into(),
            nome: "Convidado".into(),
            papel: Papel::Usuario,
            estado: "convite_pendente".into(),
            senha_hash: String::new(),
            versao_seguranca: 1,
            atualizada_em: util::agora(),
        };
        b.gravar(CONTAS, "convidado", &pendente).unwrap();
        let lida: Conta = b.ler(CONTAS, "convidado").unwrap().unwrap();
        assert_eq!(lida.estado, "convite_pendente");
        assert!(lida.senha_hash.is_empty());

        // Mesmo tentando gravar estado="ativa" sem senha_hash Argon2id, o banco mantém convite_pendente.
        let mut tentativa = lida.clone();
        tentativa.estado = "ativa".into();
        b.gravar(CONTAS, "convidado", &tentativa).unwrap();
        let depois: Conta = b.ler(CONTAS, "convidado").unwrap().unwrap();
        assert_eq!(depois.estado, "convite_pendente");
        assert!(depois.senha_hash.is_empty());
    }
}
