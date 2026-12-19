//! M1-WIRE-1a: sessões de aparelho dos Clientes Nativos ligadas ao servidor.
//!
//! A regra mora na crate `nucleo-clientes-nativos` (`CADERNO-9`); aqui só fica a costura:
//! - **Autenticação por aparelho** ([`autenticar_dpop`]): `Authorization: DPoP <access_token>` +
//!   cabeçalho `DPoP` (RFC 9449). Valida token, estado/épocas do aparelho e a prova (`htm`, `htu`,
//!   `ath`, `iat ±60 s`, `jti` único, assinatura pela chave registrada no pareamento) e aplica o
//!   escopo do aparelho por rota (`CM-13`) antes de qualquer rota. Qualquer falha é `401`
//!   (`CTM-5`); escopo fora da lista é `403` (`CTM-8`).
//! - **Ciclo de vida** (`CM-8`, `CM-12`, `CM-14`): listar ativos (`GET /api/v1/aparelhos`),
//!   `renovar`, `sair`, `{id}/revogar`.
//! - **Pareamento** (`CM-9`, `CM-10`): `parear` (tela confiável com 2FA recente), `parear/resgatar`
//!   (fases `commit`, `revelar` e `retirar`), `GET parear/{desafio_id}` (a tela confiável lê o
//!   pedido pendente e o `alvo` do Nível 3), `parear/{desafio_id}/confirmar` (SAS digitado) e
//!   `parear/{desafio_id}/recusar`.
//! - **Nível 3 (M1-WIRE-1b-a):** as rotas `/api/v1/auth/nivel3/desafios*` são do C3 (`c3_pessoas`,
//!   Z6). O pareamento que exige Nível 3 (`admin`, ou pedido que nasceu `admin`) usa a prova
//!   central: `confirmar` lê o pedido pendente (conferência barata, sem tocar em prova), monta o
//!   `alvo` no servidor (`pareamento::montar_alvo_nivel3_pareamento_central`: pareamento, pessoa,
//!   escopo, chave, algoritmo, nome e plataforma) e chama `i2_comum::exigir_nivel3` com a ação
//!   `aparelhos.parear` DENTRO do fecho de `com_idempotencia`; a crate reconfere o desafio na
//!   transação e o queima junto da confirmação (`confirmar_pareamento_com_prova_central`). A fórmula
//!   própria da crate (`parear_aparelho_admin`) não é usada pelo servidor.
//!
//! - **Atestação da chave (M1-WIRE-1b-b1, `CM-27`):** `atestacao/desafio` (o aparelho, com DPoP,
//!   pede o nonce de uso único) e `atestacao` (manda a atestação da plataforma). Quem confere é o
//!   verificador plugável da crate (`atestacao::VerificadorAtestacaoAparelho`); em produção é o do
//!   Android (`atestacao_android::VerificadorAtestacaoAndroid`: cadeia até as raízes
//!   do Google, `KeyDescription`, lista de revogação), com a política de
//!   `[cadernos.c3_pessoas.atestacao_android]`; vazia, recusa tudo. Os outros formatos são recusados
//!   (o iPhone confirma pela Passkey). Antes de registrar uma atestação Android, a lista de
//!   revogação é garantida (busca com cache; sem lista, `503` antes de gastar o desafio).
//!   Verificador de teste só entra pelo harness, com o token de pessoa de teste permitido
//!   ([`EstadoClientesNativos::injetar_verificador_atestacao_de_teste`]).
//! - **IP real e tetos (`CM-7.2`, `CM-7.3`, `CM-9.3`):** toda rota pública daqui (`renovar`,
//!   `parear/resgatar`) e toda autenticação DPoP contam pelo IP do cliente que o filtro resolveu
//!   (`IpCliente`, IPv4 mapeado normalizado, `/64` em IPv6 por `seguranca::chave_ip`): `resgatar`
//!   tem também teto de tentativas inválidas por IP (30 / 15 min, reservadas antes de verificar) e a
//!   autenticação DPoP, teto de falhas por IP (60 / 5 min, `429` antes de ler o banco). `parear`
//!   conta os pendentes da pessoa e da origem (chave de IP de quem pede) na crate.
//!
//! **Idempotência.** `parear`, `renovar` e `resgatar` seguem sem `com_idempotencia`, de propósito
//! (como `c3_conta` na troca de senha): devolvem segredo (código, QR, tokens) e o guarda grava a
//! resposta `2xx`. `confirmar` (a resposta não tem segredo: os tokens ficam na entrega em memória)
//! usa `com_idempotencia` por fora, com `Idempotency-Key` obrigatória (o resumo do corpo é HMAC,
//! porque o corpo leva o SAS). `recusar`,
//! `revogar` e `sair` são CAS de uso único na crate (repetir dá `409`/`404`, nunca efeito duplo).
//! `atestacao/desafio` devolve o nonce (só vale uma vez, com a prova DPoP do aparelho) e fica fora
//! da idempotência como `parear`; `atestacao` consome o desafio (uso único: repetir dá `403`, nunca
//! duas gravações).
//!
//! **Entrega dos tokens iniciais:** a crate emite os tokens na confirmação, que vem da tela
//! confiável; eles nunca voltam para a tela. Ficam só em memória ([`EntregasPareamento`], `120 s`,
//! retirada única) até o aparelho buscá-los com uma prova DPoP assinada pela chave que acabou de
//! parear (`fase = "retirar"`). Reinício do servidor nesse intervalo exige parear de novo.

// `ErroApi` passa de 128 bytes (mesmo padrão do Caderno 1, B-1).
#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nucleo_clientes_nativos::atestacao::{
    ATESTACAO_MAX_BYTES, FormatoAtestacao, PedidoRegistrarAtestacao, VerificadorAtestacaoAparelho,
    criar_desafio_atestacao, registrar_atestacao,
};
use nucleo_clientes_nativos::atestacao_android::{
    PoliticaAtestacaoAndroid, VerificadorAtestacaoAndroid,
};
use nucleo_clientes_nativos::pareamento::{
    ACAO_C3_PAREAR_APARELHO, CredencialPareamento, PareamentoPendente, PedidoCommitPareamento,
    PedidoConfirmacaoPareamento, PedidoCriarDesafioPareamento, PedidoRevealPareamento,
    ProvaNivel3Central, TTL_PAREAMENTO_MAX_S, conferir_sas_pareamento,
    confirmar_pareamento_com_prova_central, criar_desafio_pareamento_da_origem,
    fase1_commit_pareamento, fase2_revelar_pareamento, ler_pareamento_pendente,
    montar_alvo_nivel3_pareamento_central, recusar_pareamento,
};
use nucleo_clientes_nativos::sessao_e_dpop::{
    BufferGracaRefresh, ContextoDpop, PedidoRenovacaoSessao, PedidoValidarAcessoAparelho,
    SessaoAparelhoAutenticada, renovar_sessao, revogar_aparelho, validar_acesso_aparelho,
    verificar_dpop, verificar_escopo_rota,
};
use nucleo_clientes_nativos::verificadores::{AssinadorServidorEd25519, VerificadorChavesAparelho};
use nucleo_clientes_nativos::{
    AlgoritmoChaveAparelho, ErroClienteNativo, EscopoAparelho, PlataformaCliente, SegredoOpaco,
    b64url_decodificar, igual_tempo_constante_str,
};
use nucleo_fundacao::Cofre;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::Srv;
use crate::api::{ErroApi, R};
use crate::autenticacao::Ator;
use crate::config::{Papel, TipoAtor};
use crate::seguranca::{Credencial, Identidade, IpCliente, chave_ip, muitos_em};
use crate::{travar, util};

/// Aviso de segurança no sino da pessoa (`CM-4.3`, `CM-9.6`, `CM-10.4`): pipeline do C6
/// (`avisos_central`, contadores, push neutro e `aviso.criado` em `eventos_outbox` na mesma
/// transação) e, gravado, cutuca o dreno do outbox para o evento chegar a `eventos_consumo`.
/// Falha aqui não desfaz a operação que o motivou (fica registrada no log). Devolve se gravou.
pub(crate) async fn avisar_seguranca_no_sino(
    srv: &crate::Srv,
    destinatario: &str,
    origem_id: &str,
    chave_dedupe: &str,
    titulo: &str,
    detalhe: &str,
) -> bool {
    use nucleo_agenda::c6::avisos::GravidadeAviso;
    use nucleo_agenda::c6::redacao::RedatorSegredos;
    use nucleo_agenda::c6::repositorio::{NovoAvisoC6, ResultadoEmissaoAvisoC6};
    let Some(nucleo) = srv.nucleo() else {
        return false;
    };
    let req = NovoAvisoC6 {
        destinatario: destinatario.to_owned(),
        area_id: None,
        origem_tipo: "seguranca".to_owned(),
        origem_id: origem_id.chars().take(128).collect(),
        categoria_push: "aviso".to_owned(),
        gravidade: GravidadeAviso::Critico,
        chave_dedupe: chave_dedupe.chars().take(128).collect(),
        titulo: titulo.to_owned(),
        detalhe: detalhe.to_owned(),
        rota_destino: None,
        silencioso: false,
        origem_taxa: None,
        agora_s: util::agora_unix(),
    };
    match nucleo.c6.emitir_aviso(&req, &RedatorSegredos::novo()).await {
        Ok(ResultadoEmissaoAvisoC6::Aceito { .. }) => {
            crate::i2_manutencao::cutucar_dreno(srv);
            true
        }
        Ok(_) => false,
        Err(e) => {
            util::registrar(&format!(
                "aviso de segurança não gravado no sino ({})",
                e.codigo
            ));
            false
        }
    }
}

/// Modo de autenticação gravado em [`Credencial::modo`] para pedidos de aparelho com DPoP.
pub const MODO_DPOP: &str = "dpop";

/// Janela da prova recente de segundo fator exigida para iniciar pareamento (`CM-9.1`).
pub const JANELA_2FA_RECENTE_S: i64 = 300;

/// Tempo máximo que os tokens iniciais esperam a retirada pelo aparelho.
pub const TTL_ENTREGA_PAREAMENTO_S: i64 = 120;

/// Teto de entregas pendentes em memória (o resto recusa com `429`).
const MAX_ENTREGAS_PENDENTES: usize = 1024;

/// Pedidos públicos de `parear/resgatar` por IP do cliente e minuto (o aparelho repete `retirar`
/// enquanto espera a confirmação humana, `409` com `pode_repetir`).
pub const TETO_RESGATAR_IP_MIN: usize = 60;

/// Pedidos públicos de `renovar` por IP do cliente e minuto.
pub const TETO_RENOVAR_IP_MIN: usize = 30;

/// Corpo máximo aceito nas rotas deste módulo (JSON pequeno; provas e chaves cabem folgado).
const CORPO_MAX: usize = 16 * 1024;

/// Corpo máximo de `POST /api/v1/aparelhos/atestacao` (a atestação em Base64URL cabe folgado).
const CORPO_MAX_ATESTACAO: usize = 64 * 1024;

/// `CM-7.2`: tentativas inválidas por IP em `parear/resgatar` (fases `commit` e `revelar`) na janela.
pub const TETO_FALHAS_RESGATAR_IP: u32 = 30;

/// Janela do teto de tentativas inválidas do `resgatar` por IP.
pub const JANELA_FALHAS_RESGATAR_S: i64 = 15 * 60;

/// Falhas de autenticação DPoP por IP na janela; acima, `429` antes de qualquer leitura do banco.
pub const TETO_FALHAS_DPOP_IP: u32 = 60;

/// Janela do teto de falhas de autenticação DPoP por IP.
pub const JANELA_FALHAS_DPOP_S: i64 = 5 * 60;

/// Pedidos de atestação (desafio e registro) por aparelho e minuto.
pub const TETO_ATESTACAO_APARELHO_MIN: usize = 10;

/// Teto rígido de chaves de IP em cada [`ContadorFalhasIp`].
const MAX_CHAVES_FALHAS_IP: usize = 8192;

/// Espera (`Retry-After`) de quem não acha vaga no [`ContadorFalhasIp`] cheio de chaves no teto.
/// Curta e fixa: quem recebe pode nunca ter falhado (o mapa foi saturado por outros endereços), e a
/// vaga abre assim que uma chave vence; a janela inteira (até 900 s) puniria o inocente.
pub const ESPERA_MAPA_CHEIO_S: u64 = 5;

/// Contador de tentativas por chave de IP (`seguranca::chave_ip`) numa janela fixa que recomeça ao
/// vencer, com memória limitada (`CM-7.2`): cheio, sai primeiro o vencido e depois a chave com menos
/// tentativas **abaixo** do teto (chave no teto nunca sai); sem vaga, recusa (falha fechada, memória
/// limitada) com espera curta fixa ([`ESPERA_MAPA_CHEIO_S`]), não a da janela. Duas formas de uso:
/// reservar antes de verificar e devolver no acerto ([`Self::reservar`] + [`Self::devolver`]), ou
/// conferir antes e somar só a falha ([`Self::conferir`] + [`Self::somar`]).
pub struct ContadorFalhasIp {
    teto: u32,
    janela_s: i64,
    capacidade: usize,
    mapa: Mutex<HashMap<String, (i64, u32)>>,
}

impl ContadorFalhasIp {
    pub fn novo(teto: u32, janela_s: i64) -> Self {
        Self::com_capacidade(teto, janela_s, MAX_CHAVES_FALHAS_IP)
    }

    /// [`Self::novo`] com outro teto de chaves (os testes enchem o mapa sem 8192 endereços).
    #[doc(hidden)]
    pub fn com_capacidade(teto: u32, janela_s: i64, capacidade: usize) -> Self {
        Self {
            teto,
            janela_s,
            capacidade: capacidade.clamp(1, MAX_CHAVES_FALHAS_IP),
            mapa: Mutex::new(HashMap::new()),
        }
    }

    fn espera(&self, inicio: i64, agora: i64) -> u64 {
        u64::try_from(
            inicio
                .saturating_add(self.janela_s)
                .saturating_sub(agora)
                .max(1),
        )
        .unwrap_or(1)
    }

    /// Abre vaga para uma chave nova no mapa cheio: poda os vencidos e as chaves zeradas (reserva
    /// devolvida), depois tira a de menos tentativas abaixo do teto. `false` se não houver.
    fn abrir_vaga(&self, m: &mut HashMap<String, (i64, u32)>, agora: i64) -> bool {
        if m.len() < self.capacidade {
            return true;
        }
        m.retain(|_, (inicio, n)| *n > 0 && inicio.saturating_add(self.janela_s) > agora);
        if m.len() < self.capacidade {
            return true;
        }
        let vitima = m
            .iter()
            .filter(|(_, (_, n))| *n < self.teto)
            .min_by_key(|(_, (inicio, n))| (*n, *inicio))
            .map(|(k, _)| k.clone());
        match vitima {
            Some(k) => {
                m.remove(&k);
                true
            }
            None => false,
        }
    }

    /// Reserva uma tentativa antes de verificar; `Err(espera_s)` se a chave já está no teto (espera
    /// até a janela dela vencer) ou se o mapa está cheio de chaves no teto (espera curta fixa,
    /// [`ESPERA_MAPA_CHEIO_S`]: a chave recusada pode nunca ter falhado).
    pub fn reservar(&self, chave: &str, agora: i64) -> Result<(), u64> {
        let mut m = travar(&self.mapa);
        if let Some((inicio, n)) = m.get_mut(chave) {
            if inicio.saturating_add(self.janela_s) <= agora {
                *inicio = agora;
                *n = 0;
            }
            if *n >= self.teto {
                return Err(self.espera(*inicio, agora));
            }
            *n += 1;
            return Ok(());
        }
        if !self.abrir_vaga(&mut m, agora) {
            return Err(ESPERA_MAPA_CHEIO_S);
        }
        m.insert(chave.to_owned(), (agora, 1));
        Ok(())
    }

    /// Devolve uma reserva (a tentativa valeu, ou não chegou a ser verificada).
    pub fn devolver(&self, chave: &str) {
        if let Some((_, n)) = travar(&self.mapa).get_mut(chave) {
            *n = n.saturating_sub(1);
        }
    }

    /// Confere sem contar; `Err(espera_s)` se a chave está no teto.
    pub fn conferir(&self, chave: &str, agora: i64) -> Result<(), u64> {
        match travar(&self.mapa).get(chave) {
            Some((inicio, n))
                if inicio.saturating_add(self.janela_s) > agora && *n >= self.teto =>
            {
                Err(self.espera(*inicio, agora))
            }
            _ => Ok(()),
        }
    }

    /// Soma uma falha (sem recusar: quem recusa é [`Self::conferir`] no pedido seguinte).
    pub fn somar(&self, chave: &str, agora: i64) {
        let mut m = travar(&self.mapa);
        if let Some((inicio, n)) = m.get_mut(chave) {
            if inicio.saturating_add(self.janela_s) <= agora {
                *inicio = agora;
                *n = 0;
            }
            *n = n.saturating_add(1);
            return;
        }
        if self.abrir_vaga(&mut m, agora) {
            m.insert(chave.to_owned(), (agora, 1));
        }
    }
}

/// Sessão de aparelho já autenticada por DPoP, posta nas extensões do pedido pelo filtro.
#[derive(Debug, Clone)]
pub struct AparelhoAutenticado(pub Arc<SessaoAparelhoAutenticada>);

/// Tokens iniciais aguardando retirada pelo aparelho recém-pareado.
struct EntregaPareamento {
    aparelho_id: String,
    pessoa: String,
    algoritmo: AlgoritmoChaveAparelho,
    chave_publica: String,
    escopo: EscopoAparelho,
    familia_id: String,
    access_token: SegredoOpaco,
    access_expira_em: i64,
    refresh_token: SegredoOpaco,
    refresh_expira_em: i64,
    refresh_teto_absoluto_em: i64,
    avisos_token: SegredoOpaco,
    avisos_expira_em: i64,
    expira_em: i64,
}

/// Entregas pendentes por `desafio_id` (retirada única, `120 s`).
#[derive(Default)]
pub struct EntregasPareamento {
    mapa: Mutex<HashMap<String, EntregaPareamento>>,
}

impl EntregasPareamento {
    fn guardar(&self, desafio_id: String, e: EntregaPareamento, agora: i64) -> Result<(), ErroApi> {
        let mut m = travar(&self.mapa);
        m.retain(|_, v| v.expira_em > agora);
        if m.len() >= MAX_ENTREGAS_PENDENTES {
            return Err(crate::seguranca::muitos(
                "Entregas de pareamento pendentes acima do limite.",
            ));
        }
        m.insert(desafio_id, e);
        Ok(())
    }

    /// Lê a chave registrada da entrega sem retirá-la (a prova DPoP é conferida antes).
    fn chave(
        &self,
        desafio_id: &str,
        agora: i64,
    ) -> Option<(String, String, AlgoritmoChaveAparelho, String)> {
        let mut m = travar(&self.mapa);
        m.retain(|_, v| v.expira_em > agora);
        m.get(desafio_id).map(|e| {
            (
                e.aparelho_id.clone(),
                e.pessoa.clone(),
                e.algoritmo,
                e.chave_publica.clone(),
            )
        })
    }

    fn retirar(&self, desafio_id: &str, aparelho_id: &str) -> Option<EntregaPareamento> {
        let mut m = travar(&self.mapa);
        let bate = m
            .get(desafio_id)
            .is_some_and(|e| igual_tempo_constante_str(&e.aparelho_id, aparelho_id));
        if bate { m.remove(desafio_id) } else { None }
    }
}

/// Estado dos Clientes Nativos no servidor (um por processo).
pub struct EstadoClientesNativos {
    pub buffer_graca: BufferGracaRefresh,
    pub verificador: VerificadorChavesAparelho,
    pub assinador: AssinadorServidorEd25519,
    pub entregas: EntregasPareamento,
    /// M1-WIRE-2a: transporte, cursor e sinal do despacho de push (`crate::m1_push`).
    pub push: crate::m1_push::EstadoPush,
    /// `CM-7.2`: tentativas inválidas de `parear/resgatar` por IP.
    pub falhas_resgatar: ContadorFalhasIp,
    /// Falhas de autenticação DPoP por IP.
    pub falhas_dpop: ContadorFalhasIp,
    /// Verificador de atestação posto pelo harness de teste; vazio em produção (vale
    /// [`Self::atestacao_android`]).
    atestacao_injetada: OnceLock<Arc<dyn VerificadorAtestacaoAparelho>>,
    /// Verificador de produção (Android; recusa os outros formatos), com a política da config.
    atestacao_android: VerificadorAtestacaoAndroid,
}

impl std::fmt::Debug for EstadoClientesNativos {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EstadoClientesNativos")
            .field("assinador", &self.assinador)
            .finish_non_exhaustive()
    }
}

impl EstadoClientesNativos {
    /// Monta o estado com o cofre já aberto (`<pasta_dados>/nucleo-n2/cofre.key`) e a semente da
    /// identidade do servidor: a chave Ed25519 do pareamento é derivada com separação de domínio,
    /// então é estável entre reinícios sem arquivo novo.
    pub fn novo(
        cofre: Arc<Cofre>,
        semente_servidor: &[u8],
        politica_android: PoliticaAtestacaoAndroid,
    ) -> Result<Self, String> {
        let buffer_graca = BufferGracaRefresh::novo(cofre).map_err(|e| e.mensagem)?;
        let mut h = Sha256::new();
        h.update(b"orq-m1-assinador-pareamento-v1\0");
        h.update(semente_servidor);
        let semente: [u8; 32] = h.finalize().into();
        Ok(Self {
            buffer_graca,
            verificador: VerificadorChavesAparelho,
            assinador: AssinadorServidorEd25519::da_semente(semente),
            entregas: EntregasPareamento::default(),
            push: crate::m1_push::EstadoPush::default(),
            falhas_resgatar: ContadorFalhasIp::novo(
                TETO_FALHAS_RESGATAR_IP,
                JANELA_FALHAS_RESGATAR_S,
            ),
            falhas_dpop: ContadorFalhasIp::novo(TETO_FALHAS_DPOP_IP, JANELA_FALHAS_DPOP_S),
            atestacao_injetada: OnceLock::new(),
            atestacao_android: VerificadorAtestacaoAndroid::novo(politica_android),
        })
    }

    /// O verificador de atestação em uso: o injetado pelo harness ou, sempre em produção, o do
    /// Android (recusa os outros formatos; sem a política na config, recusa tudo).
    pub fn verificador_atestacao(&self) -> &dyn VerificadorAtestacaoAparelho {
        match self.atestacao_injetada.get() {
            Some(v) => v.as_ref(),
            None => &self.atestacao_android,
        }
    }

    /// Antes de registrar uma atestação: no Android, com o verificador de produção e a política
    /// preenchida, garante a lista de revogação do Google (busca com cache; uma por vez). Sem
    /// lista utilizável, `503` antes de gastar o desafio. Com verificador de teste, nada.
    pub async fn preparar_atestacao(
        &self,
        formato: FormatoAtestacao,
        agora_s: i64,
    ) -> Result<(), ErroClienteNativo> {
        if self.atestacao_injetada.get().is_some()
            || formato != FormatoAtestacao::AndroidKeyAttestation
            || !self.atestacao_android.politica().configurada()
        {
            return Ok(());
        }
        let r = self
            .atestacao_android
            .garantir_lista_revogacao(agora_s)
            .await;
        if let Some(n) = self.atestacao_android.tomar_aviso_lista() {
            crate::util::registrar(&format!(
                "atestacao_android: a lista de revogação do Google trouxe {n} entrada(s) fora do \
                 formato; ignorada(s), o resto vale"
            ));
        }
        r
    }

    /// Só para o harness de teste: põe um verificador de atestação no lugar do de produção. Recusa
    /// fora de `Config::token_pessoa_teste_permitido()` (desligado por padrão e nunca fora do laço
    /// local) e se já houver um. Nenhum código de produção chama isto.
    #[doc(hidden)]
    pub fn injetar_verificador_atestacao_de_teste(
        &self,
        cfg: &crate::config::Config,
        verificador: Arc<dyn VerificadorAtestacaoAparelho>,
    ) -> Result<(), String> {
        if !cfg.token_pessoa_teste_permitido() {
            return Err(
                "verificador de atestação de teste só com o token de pessoa de teste permitido"
                    .to_owned(),
            );
        }
        self.atestacao_injetada
            .set(verificador)
            .map_err(|_| "verificador de atestação já injetado".to_owned())
    }
}

// ------------------------------------------------------------------ erros e respostas

/// Converte o erro da crate em [`ErroApi`]; `5xx` nunca vaza a mensagem interna (SQL etc.).
pub(crate) fn erro(e: ErroClienteNativo) -> ErroApi {
    if e.status >= 500 {
        return ErroApi::interno(&format!("clientes_nativos {}: {}", e.codigo, e.mensagem));
    }
    let mut out = ErroApi::novo(e.status, &e.codigo, &e.mensagem, e.pode_repetir);
    if let Some(r) = e.regra {
        out.regra = Some(Box::new(Value::String(r)));
    }
    if let Some(d) = e.detalhes {
        out.detalhes = Some(d);
    }
    out
}

fn nao_autenticado(codigo: &str, m: &str) -> ErroApi {
    ErroApi::novo(401, codigo, m, false)
}

/// Resposta JSON com segredo: nunca vai para cache (RFC 6749 §5.1).
pub(crate) fn json_sem_cache(status: StatusCode, v: Value) -> Response {
    let mut r = (status, Json(v)).into_response();
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    r
}

/// Rotas públicas (sem login): balde por IP do cliente no mapa anônimo da `Taxa` (Z1, chave `/32`
/// ou `/64`). Conta todo pedido, antes de qualquer leitura do corpo ou do banco.
pub(crate) fn contar_ip(
    srv: &Srv,
    ip: std::net::IpAddr,
    tipo: &'static str,
    teto: usize,
) -> Result<(), ErroApi> {
    srv.taxa
        .contar_anonimo(&chave_ip(ip), tipo, teto)
        .map_err(|espera| muitos_em("Pedidos de aparelho por minuto acima do limite.", espera))
}

pub(crate) fn texto_segredo(s: &SegredoOpaco) -> Result<String, ErroApi> {
    s.como_str().map(str::to_owned).map_err(erro)
}

pub(crate) fn corpo<T: for<'de> Deserialize<'de>>(b: &Bytes) -> Result<T, ErroApi> {
    corpo_ate(b, CORPO_MAX)
}

fn corpo_ate<T: for<'de> Deserialize<'de>>(b: &Bytes, teto: usize) -> Result<T, ErroApi> {
    if b.len() > teto {
        return Err(ErroApi::novo(
            413,
            "pedido.grande_demais",
            "Corpo do pedido acima do limite.",
            false,
        ));
    }
    serde_json::from_slice(b).map_err(|_| ErroApi::invalido("Corpo JSON inválido."))
}

fn id_valido(s: &str) -> bool {
    (16..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn exigir_id(s: &str) -> Result<(), ErroApi> {
    if id_valido(s) {
        Ok(())
    } else {
        Err(ErroApi::invalido("Identificador inválido."))
    }
}

/// Um único cabeçalho `DPoP` (RFC 9449 §4.3: mais de um é inválido).
fn prova_dpop(c: &HeaderMap) -> Result<String, ErroApi> {
    let mut it = c.get_all("dpop").iter();
    let (Some(v), None) = (it.next(), it.next()) else {
        return Err(nao_autenticado(
            "dpop_ausente",
            "Prova DPoP ausente ou repetida.",
        ));
    };
    v.to_str()
        .map(str::to_owned)
        .map_err(|_| nao_autenticado("dpop_invalido", "Prova DPoP malformada."))
}

/// URL externa do pedido para `htu`: o `Host` precisa ser de uma origem permitida (`S-6`); o
/// esquema vem dessa origem, nunca de cabeçalho do cliente.
fn url_externa(srv: &Srv, c: &HeaderMap, caminho: &str) -> Result<String, ErroApi> {
    let host = c
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| !h.is_empty() && h.len() <= 300)
        .ok_or_else(|| nao_autenticado("dpop_htu_invalido", "Host ausente."))?;
    srv.cfg
        .origens_permitidas
        .iter()
        .find(|o| {
            o.strip_prefix("https://")
                .or_else(|| o.strip_prefix("http://"))
                .is_some_and(|resto| resto.eq_ignore_ascii_case(host))
        })
        .map(|o| format!("{}{caminho}", o.trim_end_matches('/')))
        .ok_or_else(|| nao_autenticado("dpop_htu_invalido", "Host fora das origens permitidas."))
}

fn pessoa_de(ident: &Identidade) -> Result<&Ator, ErroApi> {
    match &ident.0 {
        Ok(a) if a.tipo_ator == TipoAtor::Pessoa => Ok(a),
        Ok(_) => Err(ErroApi::proibido("Só pessoa autenticada.")),
        Err(m) => Err(nao_autenticado("acesso.nao_autenticado", m)),
    }
}

/// Tela confiável: sessão de navegador (cookie) de pessoa, com `X-Nucleo-Acao: 1` (A1 da Onda 3,
/// `i2_comum::exigir_acao`: toda rota da tela confiável aqui é mutação). Devolve
/// `(ator, sessao_hash)`.
fn tela_confiavel<'a>(
    ident: &'a Identidade,
    cred: &Credencial,
    c: &HeaderMap,
) -> Result<(&'a Ator, String), ErroApi> {
    let a = pessoa_de(ident)?;
    let Some(sessao) = cred.sessao_web.clone() else {
        return Err(ErroApi::novo(
            403,
            "tela_confiavel_exigida",
            "Esta ação só é feita na tela confiável (sessão de navegador).",
            false,
        ));
    };
    crate::i2_comum::exigir_acao(c)?;
    Ok((a, sessao))
}

/// `CM-9.1`: prova de segundo fator validada há `<= 5 min` nesta sessão web.
async fn exigir_2fa_recente(srv: &Srv, sessao_hash: &str, agora: i64) -> Result<(), ErroApi> {
    let mfa: Option<Option<i64>> = sqlx::query_scalar(
        "SELECT mfa_verificado_em FROM sessoes_web \
          WHERE sessao_hash = ?1 AND revogada_em IS NULL",
    )
    .bind(sessao_hash)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("ler mfa da sessão web: {e}")))?;
    match mfa.flatten() {
        Some(t) if t <= agora && agora - t <= JANELA_2FA_RECENTE_S => Ok(()),
        _ => Err(ErroApi::novo(
            403,
            "reautenticacao_necessaria",
            "Confirme o segundo fator de novo para parear um aparelho.",
            false,
        )),
    }
}

fn aparelho_de(
    ext: Option<Extension<AparelhoAutenticado>>,
) -> Result<Arc<SessaoAparelhoAutenticada>, ErroApi> {
    ext.map(|Extension(a)| a.0).ok_or_else(|| {
        nao_autenticado(
            "aparelho.nao_autenticado",
            "Rota exclusiva de aparelho com DPoP.",
        )
    })
}

/// `CM-7.3`: prefixo de IP para trilha (`/24` em IPv4, `/64` em IPv6). Recebe o IP do cliente já
/// resolvido pelo filtro (Z1, [`IpCliente`]: proxy confiável e IPv4 mapeado), nunca o do soquete.
fn prefixo_ip(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

fn origem_http(c: &HeaderMap) -> String {
    c.get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .chars()
        .take(200)
        .collect()
}

// ------------------------------------------------------------------ autenticação (filtro)

/// Autentica `Authorization: DPoP <access_token>` (com o cabeçalho `DPoP`) e aplica o escopo do
/// aparelho à rota. `None` quando o pedido não usa o esquema DPoP (segue o fluxo antigo).
/// Falha de prova é sempre `401`; escopo fora da lista fechada é `403`.
pub(crate) async fn autenticar_dpop(
    srv: &Srv,
    partes: &mut Parts,
) -> Option<Result<(Result<Ator, &'static str>, Credencial), ErroApi>> {
    let auth = partes.headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (esquema, token) = auth.split_once(' ')?;
    if !esquema.eq_ignore_ascii_case("DPoP") {
        return None;
    }
    let token = token.trim().to_owned();
    // Teto de falhas por IP do cliente (`IpCliente`, posto pelo filtro antes da autenticação):
    // no teto, `429` antes de ler o banco; cada `401` soma.
    let chave = partes
        .extensions
        .get::<IpCliente>()
        .map(|IpCliente(ip)| chave_ip(*ip));
    let agora = util::agora_unix();
    let falhas = &srv.clientes_nativos.falhas_dpop;
    if let Some(k) = &chave
        && let Err(espera) = falhas.conferir(k, agora)
    {
        return Some(Err(muitos_em(
            "Falhas de autenticação de aparelho demais deste endereço; espere.",
            espera,
        )));
    }
    let r = autenticar_dpop_interno(srv, partes, &token).await;
    if let (Err(e), Some(k)) = (&r, &chave)
        && e.status == 401
    {
        falhas.somar(k, agora);
    }
    Some(r)
}

async fn autenticar_dpop_interno(
    srv: &Srv,
    partes: &mut Parts,
    token: &str,
) -> Result<(Result<Ator, &'static str>, Credencial), ErroApi> {
    if partes.headers.get_all(header::AUTHORIZATION).iter().count() != 1 {
        return Err(nao_autenticado(
            "token_invalido",
            "Mais de um cabeçalho Authorization.",
        ));
    }
    let prova = prova_dpop(&partes.headers)?;
    let caminho = partes.uri.path().to_owned();
    let url = url_externa(srv, &partes.headers, &caminho)?;
    let metodo = partes.method.as_str().to_owned();
    let est = &srv.clientes_nativos;
    let sessao = validar_acesso_aparelho(
        srv.banco.pool_nucleo(),
        srv.banco.pool_eventos(),
        &est.verificador,
        PedidoValidarAcessoAparelho {
            access_token: token,
            prova_dpop_jwt: &prova,
            metodo_http: &metodo,
            url_requisicao: &url,
            agora_s: util::agora_unix(),
        },
    )
    .await
    .map_err(|e| {
        if e.status >= 500 {
            erro(e)
        } else {
            // CTM-5: todo vetor de prova/token inválido é `401`, mantendo o código da crate.
            ErroApi::novo(401, &e.codigo, &e.mensagem, false)
        }
    })?;
    verificar_escopo_rota(&sessao, &metodo, &caminho, false).map_err(erro)?;

    let nome: String = sqlx::query_scalar("SELECT nome FROM auth_contas WHERE pessoa = ?1")
        .bind(&sessao.pessoa)
        .fetch_optional(srv.banco.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("ler nome da conta: {e}")))?
        .unwrap_or_default();
    // S1: só aparelho `admin` de administrador com acesso completo herda papel administrador.
    let papel = if sessao.papel_conta == "administrador"
        && sessao.escopo_aparelho == EscopoAparelho::Admin
        && sessao.escopo_acesso_conta == "completo"
    {
        Papel::Administrador
    } else {
        Papel::Usuario
    };
    let ator = Ator {
        pessoa: sessao.pessoa.clone(),
        nome,
        papel,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    };
    let cred = Credencial {
        modo: MODO_DPOP,
        sessao_web: None,
        escopo_aparelho: Some(sessao.escopo_aparelho.como_str().to_owned()),
    };
    partes
        .extensions
        .insert(AparelhoAutenticado(Arc::new(sessao)));
    Ok((Ok(ator), cred))
}

// ------------------------------------------------------------------ rotas

pub fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/aparelhos", get(listar))
        .route("/api/v1/aparelhos/renovar", post(renovar))
        .route("/api/v1/aparelhos/sair", post(sair))
        .route("/api/v1/aparelhos/{id}/revogar", post(revogar))
        .route("/api/v1/aparelhos/parear", post(parear))
        .route("/api/v1/aparelhos/parear/resgatar", post(resgatar))
        .route("/api/v1/aparelhos/parear/{id}", get(ler_pareamento))
        .route("/api/v1/aparelhos/parear/{id}/confirmar", post(confirmar))
        .route("/api/v1/aparelhos/parear/{id}/recusar", post(recusar))
        .route(
            "/api/v1/aparelhos/atestacao/desafio",
            post(desafio_atestacao),
        )
        .route("/api/v1/aparelhos/atestacao", post(atestacao))
}

fn responder(r: R) -> Response {
    r.unwrap_or_else(IntoResponse::into_response)
}

/// `GET /api/v1/aparelhos`: lista os aparelhos pareados ativos da própria pessoa (`/config/avisos`
/// ou aparelho com DPoP em qualquer escopo). Nunca expõe chave pública, IP, tokens nem aparelhos
/// revogados ou invalidados por `versao_seguranca`, `epoca_aparelhos` ou `epoca_seguranca_global`.
async fn listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    ap: Option<Extension<AparelhoAutenticado>>,
) -> Response {
    responder(listar_interno(&srv, &ident, ap).await)
}

async fn listar_interno(
    srv: &Srv,
    ident: &Identidade,
    ap: Option<Extension<AparelhoAutenticado>>,
) -> R {
    let a = pessoa_de(ident)?;
    let aparelho_atual = ap.as_ref().map(|Extension(s)| s.0.aparelho_id.as_str());
    let pool = srv.banco.pool_nucleo();
    let epoca_global: i64 = sqlx::query_scalar(
        "SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("ler epoca_seguranca_global: {e}")))?
    .unwrap_or(1);

    let linhas = sqlx::query(
        "SELECT sd.aparelho_id, sd.nome, sd.plataforma, sd.escopo, \
                sd.criado_em, sd.ultimo_uso_em \
           FROM sessoes_dispositivo sd \
           JOIN auth_contas c ON c.pessoa = sd.pessoa \
          WHERE sd.pessoa = ?1 \
            AND c.estado = 'ativa' \
            AND sd.revogado_em IS NULL \
            AND sd.versao_seguranca = c.versao_seguranca \
            AND sd.epoca_aparelhos = c.epoca_aparelhos \
            AND sd.epoca_seguranca_global = ?2 \
          ORDER BY sd.ultimo_uso_em DESC, sd.criado_em DESC, sd.aparelho_id ASC \
          LIMIT 100",
    )
    .bind(&a.pessoa)
    .bind(epoca_global)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("listar aparelhos: {e}")))?;

    let mut aparelhos = Vec::with_capacity(linhas.len());
    for l in &linhas {
        let id: String = l
            .try_get("aparelho_id")
            .map_err(|e| ErroApi::interno(&format!("ler aparelho_id: {e}")))?;
        let nome: String = l
            .try_get("nome")
            .map_err(|e| ErroApi::interno(&format!("ler nome do aparelho: {e}")))?;
        let plataforma: String = l
            .try_get("plataforma")
            .map_err(|e| ErroApi::interno(&format!("ler plataforma do aparelho: {e}")))?;
        let escopo: String = l
            .try_get("escopo")
            .map_err(|e| ErroApi::interno(&format!("ler escopo do aparelho: {e}")))?;
        let criado_em: i64 = l
            .try_get("criado_em")
            .map_err(|e| ErroApi::interno(&format!("ler criado_em do aparelho: {e}")))?;
        let ultimo_uso_em: i64 = l
            .try_get("ultimo_uso_em")
            .map_err(|e| ErroApi::interno(&format!("ler ultimo_uso_em do aparelho: {e}")))?;
        let atual = aparelho_atual == Some(id.as_str());
        aparelhos.push(json!({
            "id": id,
            "aparelho_id": id,
            "nome": nome,
            "plataforma": plataforma,
            "escopo": escopo,
            "criado_em": criado_em,
            "ultimo_uso": ultimo_uso_em,
            "ultimo_uso_em": ultimo_uso_em,
            "atual": atual,
        }));
    }

    Ok(json_sem_cache(
        StatusCode::OK,
        json!({ "ok": true, "aparelhos": aparelhos }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRenovar {
    refresh_token: String,
    #[serde(default)]
    rotacionar_avisos_token: bool,
}

/// `POST /api/v1/aparelhos/renovar` (`CM-12`, `CTM-1`, `CTM-2`): pública; vale o `refresh_token`
/// do corpo mais a prova DPoP da chave do aparelho.
async fn renovar(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    c: HeaderMap,
    b: Bytes,
) -> Response {
    responder(renovar_interno(&srv, ip, &c, &b).await)
}

async fn renovar_interno(srv: &Srv, ip: std::net::IpAddr, c: &HeaderMap, b: &Bytes) -> R {
    contar_ip(srv, ip, "m1.renovar", TETO_RENOVAR_IP_MIN)?;
    let d: CorpoRenovar = corpo(b)?;
    let prova = prova_dpop(c)?;
    let url = url_externa(srv, c, "/api/v1/aparelhos/renovar")?;
    let est = &srv.clientes_nativos;
    let r = renovar_sessao(
        srv.banco.pool_nucleo(),
        srv.banco.pool_eventos(),
        &est.buffer_graca,
        &est.verificador,
        PedidoRenovacaoSessao {
            refresh_token: &d.refresh_token,
            prova_dpop_jwt: &prova,
            url_renovacao: &url,
            rotacionar_avisos_token: d.rotacionar_avisos_token,
            agora_s: util::agora_unix(),
        },
    )
    .await
    .map_err(erro)?;
    let mut v = json!({
        "token_type": "DPoP",
        "aparelho_id": r.aparelho_id,
        "familia_id": r.familia_id,
        "access_token": texto_segredo(&r.access_token)?,
        "access_expira_em": r.access_expira_em,
        "refresh_token": texto_segredo(&r.refresh_token)?,
        "refresh_expira_em": r.refresh_expira_em,
        "refresh_teto_absoluto_em": r.refresh_teto_absoluto_em,
    });
    if let (Some(t), Some(exp)) = (&r.avisos_token, r.avisos_expira_em) {
        v["avisos_token"] = Value::String(texto_segredo(t)?);
        v["avisos_expira_em"] = json!(exp);
    }
    Ok(json_sem_cache(StatusCode::OK, v))
}

/// `POST /api/v1/aparelhos/sair` (`CM-14`): o próprio aparelho encerra a sessão dele.
async fn sair(State(srv): State<Arc<Srv>>, ap: Option<Extension<AparelhoAutenticado>>) -> Response {
    responder(sair_interno(&srv, ap).await)
}

async fn sair_interno(srv: &Srv, ap: Option<Extension<AparelhoAutenticado>>) -> R {
    let ap = aparelho_de(ap)?;
    let est = &srv.clientes_nativos;
    revogar_aparelho(
        srv.banco.pool_nucleo(),
        srv.banco.pool_eventos(),
        &est.buffer_graca,
        &ap.pessoa,
        &ap.aparelho_id,
        "saida_aparelho",
        util::agora_unix(),
    )
    .await
    .map_err(erro)?;
    Ok(json_sem_cache(
        StatusCode::OK,
        json!({"ok": true, "aparelho_id": ap.aparelho_id}),
    ))
}

/// `POST /api/v1/aparelhos/{id}/revogar` (`CM-14`, `CTM-6`): pessoa dona revoga um aparelho
/// (pela tela ou por outro aparelho com escopo de mutação); aparelhos irmãos seguem ativos.
async fn revogar(
    State(srv): State<Arc<Srv>>,
    Path(id): Path<String>,
    c: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    responder(revogar_interno(&srv, &id, &c, &ident, &cred).await)
}

async fn revogar_interno(
    srv: &Srv,
    id: &str,
    c: &HeaderMap,
    ident: &Identidade,
    cred: &Credencial,
) -> R {
    let a = pessoa_de(ident)?;
    // Pela tela (cookie), `X-Nucleo-Acao: 1`; por aparelho, a prova DPoP do pedido já basta.
    if cred.sessao_web.is_some() {
        crate::i2_comum::exigir_acao(c)?;
    }
    exigir_id(id)?;
    let est = &srv.clientes_nativos;
    revogar_aparelho(
        srv.banco.pool_nucleo(),
        srv.banco.pool_eventos(),
        &est.buffer_graca,
        &a.pessoa,
        id,
        "revogado_pela_pessoa",
        util::agora_unix(),
    )
    .await
    .map_err(erro)?;
    Ok(json_sem_cache(
        StatusCode::OK,
        json!({"ok": true, "aparelho_id": id}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoParear {
    escopo_sugerido: EscopoAparelho,
}

/// `POST /api/v1/aparelhos/parear` (`CM-9.1`, `CTM-3`): tela confiável com 2FA recente. Teto de
/// pendentes simultâneos por pessoa e por origem (chave de IP de quem pede; `429` + `Retry-After`).
async fn parear(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    c: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    b: Bytes,
) -> Response {
    responder(parear_interno(&srv, ip, &c, &ident, &cred, &b).await)
}

async fn parear_interno(
    srv: &Srv,
    ip: std::net::IpAddr,
    c: &HeaderMap,
    ident: &Identidade,
    cred: &Credencial,
    b: &Bytes,
) -> R {
    let (a, sessao) = tela_confiavel(ident, cred, c)?;
    let agora = util::agora_unix();
    exigir_2fa_recente(srv, &sessao, agora).await?;
    let d: CorpoParear = corpo(b)?;
    let origem = origem_http(c);
    let r = criar_desafio_pareamento_da_origem(
        srv.banco.pool_nucleo(),
        srv.banco.pool_eventos(),
        PedidoCriarDesafioPareamento {
            pessoa: &a.pessoa,
            escopo_sugerido: d.escopo_sugerido,
            ttl_s: TTL_PAREAMENTO_MAX_S,
            origem_http: &origem,
            agora_s: agora,
        },
        &chave_ip(ip),
    )
    .await
    .map_err(erro)?;
    Ok(json_sem_cache(
        StatusCode::CREATED,
        json!({
            "desafio_id": r.desafio_id,
            "indice_publico": r.indice_publico,
            "codigo_curto": texto_segredo(&r.codigo_curto)?,
            "segredo_qr": texto_segredo(&r.segredo_qr)?,
            "escopo_sugerido": r.escopo_sugerido,
            "criado_em": r.criado_em,
            "expira_em": r.expira_em,
        }),
    ))
}

#[derive(Deserialize)]
#[serde(tag = "fase", rename_all = "snake_case", deny_unknown_fields)]
enum CorpoResgatar {
    Commit {
        #[serde(default)]
        codigo_curto: Option<String>,
        #[serde(default)]
        segredo_qr: Option<String>,
        compromisso: String,
    },
    Revelar {
        desafio_id: String,
        chave_publica: String,
        nonce_cliente: String,
        algoritmo: AlgoritmoChaveAparelho,
        plataforma: PlataformaCliente,
        nome: String,
        prova_posse: String,
    },
    Retirar {
        desafio_id: String,
    },
}

/// `POST /api/v1/aparelhos/parear/resgatar` (`CM-10`, `CTM-26`): pública, chamada pelo aparelho.
/// `commit` trava o compromisso e devolve o desafio assinado pelo servidor; `revelar` abre chave e
/// nonce com prova de posse; `retirar` entrega os tokens iniciais depois da confirmação humana,
/// só com prova DPoP da chave pareada.
async fn resgatar(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    c: HeaderMap,
    b: Bytes,
) -> Response {
    responder(resgatar_interno(&srv, ip, &c, &b).await)
}

async fn resgatar_interno(srv: &Srv, ip: std::net::IpAddr, c: &HeaderMap, b: &Bytes) -> R {
    contar_ip(srv, ip, "m1.resgatar", TETO_RESGATAR_IP_MIN)?;
    let agora = util::agora_unix();
    let pedido = corpo::<CorpoResgatar>(b)?;
    if matches!(pedido, CorpoResgatar::Retirar { .. }) {
        // `retirar` é a espera da confirmação humana (`409` com `pode_repetir`), com `desafio_id`
        // de 128 bits e prova DPoP: não é tentativa contra código.
        return resgatar_fase(srv, c, pedido, agora).await;
    }
    // `CM-7.2`: tentativa contra código (`commit`) ou prova (`revelar`) reserva vaga no teto do IP
    // antes de verificar; só o acerto (ou falha nossa) devolve.
    let chave = chave_ip(ip);
    let falhas = &srv.clientes_nativos.falhas_resgatar;
    falhas.reservar(&chave, agora).map_err(|espera| {
        muitos_em(
            "Tentativas de pareamento inválidas demais deste endereço; espere.",
            espera,
        )
    })?;
    let r = resgatar_fase(srv, c, pedido, agora).await;
    match &r {
        Err(e) if (400..500).contains(&e.status) && e.status != 429 => {}
        _ => falhas.devolver(&chave),
    }
    r
}

async fn resgatar_fase(srv: &Srv, c: &HeaderMap, pedido: CorpoResgatar, agora: i64) -> R {
    let est = &srv.clientes_nativos;
    match pedido {
        CorpoResgatar::Commit {
            codigo_curto,
            segredo_qr,
            compromisso,
        } => {
            let credencial = match (codigo_curto, segredo_qr) {
                (Some(cc), None) => CredencialPareamento::CodigoCurto(cc),
                (None, Some(qr)) => CredencialPareamento::SegredoQr(qr),
                _ => {
                    return Err(ErroApi::invalido(
                        "Informe exatamente um entre codigo_curto e segredo_qr.",
                    ));
                }
            };
            let r = fase1_commit_pareamento(
                srv.banco.pool_nucleo(),
                srv.banco.pool_eventos(),
                &est.assinador,
                PedidoCommitPareamento {
                    credencial,
                    compromisso_hash: compromisso,
                    agora_s: agora,
                },
            )
            .await
            .map_err(erro)?;
            Ok(json_sem_cache(StatusCode::OK, json!(r)))
        }
        CorpoResgatar::Revelar {
            desafio_id,
            chave_publica,
            nonce_cliente,
            algoritmo,
            plataforma,
            nome,
            prova_posse,
        } => {
            exigir_id(&desafio_id)?;
            let prova = b64url_decodificar(&prova_posse)
                .filter(|p| !p.is_empty() && p.len() <= 512)
                .ok_or_else(|| ErroApi::invalido("prova_posse não é Base64URL válido."))?;
            let r = fase2_revelar_pareamento(
                srv.banco.pool_nucleo(),
                srv.banco.pool_eventos(),
                &est.verificador,
                PedidoRevealPareamento {
                    desafio_id,
                    chave_publica_b64url: chave_publica,
                    nonce_cliente_hex: nonce_cliente,
                    algoritmo,
                    plataforma,
                    nome_aparelho: nome,
                    prova_posse_assinatura: prova,
                    agora_s: agora,
                },
            )
            .await
            .map_err(erro)?;
            Ok(json_sem_cache(StatusCode::OK, json!(r)))
        }
        CorpoResgatar::Retirar { desafio_id } => {
            exigir_id(&desafio_id)?;
            let prova = prova_dpop(c)?;
            let url = url_externa(srv, c, "/api/v1/aparelhos/parear/resgatar")?;
            let Some((aparelho_id, pessoa, algoritmo, chave)) =
                est.entregas.chave(&desafio_id, agora)
            else {
                // Sem confirmação humana ainda (ou já retirada/vencida): o aparelho tenta de novo.
                return Err(ErroApi::novo(
                    409,
                    "pareamento_aguardando_confirmacao",
                    "Pareamento ainda não confirmado na tela confiável, já retirado ou vencido.",
                    true,
                ));
            };
            verificar_dpop(
                srv.banco.pool_nucleo(),
                Some(srv.banco.pool_eventos()),
                Some(pessoa.as_str()),
                &prova,
                &est.verificador,
                &ContextoDpop {
                    aparelho_id: &aparelho_id,
                    algoritmo_registrado: algoritmo,
                    chave_publica_registrada: &chave,
                    metodo_esperado: "POST",
                    url_esperada: &url,
                    token_vinculado: None,
                    agora_s: agora,
                },
            )
            .await
            .map_err(|e| {
                if e.status >= 500 {
                    erro(e)
                } else {
                    ErroApi::novo(401, &e.codigo, &e.mensagem, false)
                }
            })?;
            let Some(e) = est.entregas.retirar(&desafio_id, &aparelho_id) else {
                return Err(ErroApi::novo(
                    409,
                    "pareamento_aguardando_confirmacao",
                    "Pareamento já retirado ou vencido.",
                    false,
                ));
            };
            Ok(json_sem_cache(
                StatusCode::OK,
                json!({
                    "token_type": "DPoP",
                    "aparelho_id": e.aparelho_id,
                    "escopo": e.escopo,
                    "familia_id": e.familia_id,
                    "access_token": texto_segredo(&e.access_token)?,
                    "access_expira_em": e.access_expira_em,
                    "refresh_token": texto_segredo(&e.refresh_token)?,
                    "refresh_expira_em": e.refresh_expira_em,
                    "refresh_teto_absoluto_em": e.refresh_teto_absoluto_em,
                    "avisos_token": texto_segredo(&e.avisos_token)?,
                    "avisos_expira_em": e.avisos_expira_em,
                }),
            ))
        }
    }
}

/// Tela confiável para leitura: sessão de navegador de pessoa (sem `X-Nucleo-Acao`, que é de
/// mutação). Aparelho com DPoP não lê pedido de pareamento.
fn tela_confiavel_leitura<'a>(
    ident: &'a Identidade,
    cred: &Credencial,
) -> Result<&'a Ator, ErroApi> {
    let a = pessoa_de(ident)?;
    if cred.sessao_web.is_none() {
        return Err(ErroApi::novo(
            403,
            "tela_confiavel_exigida",
            "Esta ação só é feita na tela confiável (sessão de navegador).",
            false,
        ));
    }
    Ok(a)
}

/// Escopos em que a confirmação deste pedido exige Nível 3, cada um com o `alvo` que o servidor
/// vai conferir (a tela cria o desafio `admin_nivel3` do C3 com `acao_codigo` + esse `alvo`).
fn alvos_nivel3(pendente: &PareamentoPendente) -> serde_json::Map<String, Value> {
    [
        EscopoAparelho::Leitura,
        EscopoAparelho::Operacao,
        EscopoAparelho::Admin,
    ]
    .into_iter()
    .filter(|e| pendente.exige_nivel3_para(*e))
    .map(|e| {
        (
            e.como_str().to_owned(),
            montar_alvo_nivel3_pareamento_central(pendente, e),
        )
    })
    .collect()
}

/// `GET /api/v1/aparelhos/parear/{desafio_id}` (M1-WIRE-1b-a): a tela confiável lê o pedido à
/// espera da confirmação (nome, plataforma, chave e algoritmo do aparelho) e, se a confirmação
/// exigir Nível 3, a ação e o `alvo` por escopo. Sem efeito colateral; nunca o SAS.
async fn ler_pareamento(
    State(srv): State<Arc<Srv>>,
    Path(desafio_id): Path<String>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    responder(ler_pareamento_interno(&srv, &desafio_id, &ident, &cred).await)
}

async fn ler_pareamento_interno(
    srv: &Srv,
    desafio_id: &str,
    ident: &Identidade,
    cred: &Credencial,
) -> R {
    let a = tela_confiavel_leitura(ident, cred)?;
    exigir_id(desafio_id)?;
    let p = ler_pareamento_pendente(
        srv.banco.pool_nucleo(),
        &a.pessoa,
        desafio_id,
        util::agora_unix(),
    )
    .await
    .map_err(erro)?;
    let alvos = alvos_nivel3(&p);
    let nivel3 = if alvos.is_empty() {
        Value::Null
    } else {
        json!({ "acao_codigo": ACAO_C3_PAREAR_APARELHO, "alvos": alvos })
    };
    Ok(json_sem_cache(
        StatusCode::OK,
        json!({
            "desafio_id": p.desafio_id,
            "estado": "aguardando_confirmacao",
            "nome": p.nome,
            "plataforma": p.plataforma,
            "algoritmo": p.algoritmo,
            "chave_publica": p.chave_publica,
            "exige_nivel3": p.exige_nivel3,
            "expira_em": p.expira_em,
            "nivel3": nivel3,
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoConfirmar {
    sas: String,
    escopo: EscopoAparelho,
    /// Desafio `admin_nivel3` do C3 já confirmado (`/api/v1/auth/nivel3/desafios/{id}/confirmar`)
    /// com `acao_codigo = "aparelhos.parear"` e o `alvo` de `GET parear/{desafio_id}`.
    #[serde(default)]
    desafio_nivel3_id: Option<String>,
}

/// `POST /api/v1/aparelhos/parear/{desafio_id}/confirmar` (`CM-10.4`, `CTM-3`, `CTM-8`): tela
/// confiável com o SAS digitado. Até `operacao` exige a prova recente de 2FA; com Nível 3 exigido
/// (`admin`, ou pedido que nasceu `admin`), a prova central do C3 (`i2_comum::exigir_nivel3`). Os
/// tokens não voltam aqui.
async fn confirmar(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    Path(desafio_id): Path<String>,
    c: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    b: Bytes,
) -> Response {
    responder(confirmar_interno(&srv, ip, &desafio_id, &c, &ident, &cred, &b).await)
}

async fn confirmar_interno(
    srv: &Srv,
    ip: std::net::IpAddr,
    desafio_id: &str,
    c: &HeaderMap,
    ident: &Identidade,
    cred: &Credencial,
    b: &Bytes,
) -> R {
    let (a, sessao) = tela_confiavel(ident, cred, c)?;
    exigir_id(desafio_id)?;
    let agora = util::agora_unix();
    let d: CorpoConfirmar = corpo(b)?;
    if let Some(n3) = d.desafio_nivel3_id.as_deref() {
        exigir_id(n3)?;
    }
    if d.escopo != EscopoAparelho::Admin {
        exigir_2fa_recente(srv, &sessao, agora).await?;
    }
    let chave = crate::i2_comum::exigir_chave_idempotencia(c)?;
    // O corpo leva o SAS: resumo HMAC, nunca `sha256` puro.
    let resumo = crate::i2_comum::resumo_corpo_idempotencia(srv, b)?;
    let rota = format!("/api/v1/aparelhos/parear/{desafio_id}/confirmar");
    // A conferência do pedido pendente fica dentro do fecho: a mesma chave depois do sucesso tem
    // de achar a resposta guardada antes de ver o pedido já consumido (`409`).
    crate::i2_comum::com_idempotencia(srv, &a.pessoa, "POST", &rota, &chave, &resumo, || {
        confirmar_efeito(srv, ip, a, cred, desafio_id, d, agora)
    })
    .await
}

/// O efeito de `confirmar`, dentro do fecho de `com_idempotencia`: a conferência barata do pedido
/// pendente, a prova central de Nível 3 (uso único, só depois dela), a confirmação na crate e a
/// entrega dos tokens.
async fn confirmar_efeito(
    srv: &Srv,
    ip: std::net::IpAddr,
    a: &Ator,
    cred: &Credencial,
    desafio_id: &str,
    d: CorpoConfirmar,
    agora: i64,
) -> R {
    // Conferência barata antes de qualquer prova: o pedido pendente da pessoa (recusa aqui não
    // queima Nível 3 nenhum).
    let pendente = ler_pareamento_pendente(srv.banco.pool_nucleo(), &a.pessoa, desafio_id, agora)
        .await
        .map_err(erro)?;
    let exige_nivel3 = pendente.exige_nivel3_para(d.escopo);
    let prova = if exige_nivel3 {
        let Some(nucleo) = srv.nucleo() else {
            return Err(ErroApi::novo(
                503,
                "servidor.indisponivel",
                "Domínio do núcleo indisponível.",
                true,
            ));
        };
        // Revisão: o SAS (barato, tentativa contada) antes de gastar a prova. Sem
        // `desafio_nivel3_id` não há prova a gastar: `exigir_nivel3` responde `403
        // auth.nivel3_obrigatorio` sem contar tentativa. Com id (válido ou não), SAS errado é
        // sempre o mesmo `409` da crate: a resposta não diz se a prova valia.
        if d.desafio_nivel3_id
            .as_deref()
            .is_some_and(|n3| !n3.trim().is_empty())
        {
            conferir_sas_pareamento(
                srv.banco.pool_nucleo(),
                srv.banco.pool_eventos(),
                &a.pessoa,
                desafio_id,
                &d.sas,
                util::agora_unix(),
            )
            .await
            .map_err(erro)?;
        }
        let alvo = montar_alvo_nivel3_pareamento_central(&pendente, d.escopo);
        let usada = crate::i2_comum::exigir_nivel3(
            srv,
            nucleo,
            a,
            cred,
            ACAO_C3_PAREAR_APARELHO,
            &alvo,
            d.desafio_nivel3_id.as_deref(),
        )
        .await?;
        Some(ProvaNivel3Central {
            desafio_id: usada.desafio_id,
            acao_hash_sha256: usada.acao_hash,
            chave_publica: pendente.chave_publica.clone(),
            nome: pendente.nome.clone(),
            plataforma: pendente.plataforma,
        })
    } else {
        None
    };
    let agora = util::agora_unix();
    let p = confirmar_pareamento_com_prova_central(
        srv.banco.pool_nucleo(),
        srv.banco.pool_eventos(),
        PedidoConfirmacaoPareamento {
            pessoa: a.pessoa.clone(),
            desafio_id: desafio_id.to_owned(),
            sas_digitado: d.sas,
            escopo_concedido: d.escopo,
            desafio_nivel3_id: None,
            ultimo_ip: prefixo_ip(ip),
            agora_s: agora,
        },
        prova,
    )
    .await
    .map_err(erro)?;
    let chave: String =
        sqlx::query_scalar("SELECT chave_publica FROM sessoes_dispositivo WHERE aparelho_id = ?1")
            .bind(&p.aparelho_id)
            .fetch_one(srv.banco.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("ler chave do aparelho pareado: {e}")))?;
    let t = p.tokens;
    srv.clientes_nativos.entregas.guardar(
        desafio_id.to_owned(),
        EntregaPareamento {
            aparelho_id: p.aparelho_id.clone(),
            pessoa: p.pessoa.clone(),
            algoritmo: p.algoritmo,
            chave_publica: chave,
            escopo: p.escopo,
            familia_id: t.familia_id,
            access_token: t.access_token,
            access_expira_em: t.access_expira_em,
            refresh_token: t.refresh_token,
            refresh_expira_em: t.refresh_expira_em,
            refresh_teto_absoluto_em: t.refresh_teto_absoluto_em,
            avisos_token: t.avisos_token,
            avisos_expira_em: t.avisos_expira_em,
            expira_em: agora.saturating_add(TTL_ENTREGA_PAREAMENTO_S),
        },
        agora,
    )?;
    Ok(json_sem_cache(
        StatusCode::OK,
        json!({
            "aparelho_id": p.aparelho_id,
            "nome": p.nome,
            "plataforma": p.plataforma,
            "algoritmo": p.algoritmo,
            "escopo": p.escopo,
        }),
    ))
}

/// `POST /api/v1/aparelhos/parear/{desafio_id}/recusar`: a tela confiável recusa o pedido.
async fn recusar(
    State(srv): State<Arc<Srv>>,
    Path(desafio_id): Path<String>,
    c: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    responder(recusar_interno(&srv, &desafio_id, &c, &ident, &cred).await)
}

async fn recusar_interno(
    srv: &Srv,
    desafio_id: &str,
    c: &HeaderMap,
    ident: &Identidade,
    cred: &Credencial,
) -> R {
    let (a, _) = tela_confiavel(ident, cred, c)?;
    exigir_id(desafio_id)?;
    recusar_pareamento(
        srv.banco.pool_nucleo(),
        srv.banco.pool_eventos(),
        &a.pessoa,
        desafio_id,
        util::agora_unix(),
    )
    .await
    .map_err(erro)?;
    Ok(json_sem_cache(
        StatusCode::OK,
        json!({"ok": true, "desafio_id": desafio_id}),
    ))
}

// ------------------------------------------------------------------ atestação (M1-WIRE-1b-b1)

/// Conta um pedido de atestação no balde do aparelho (`Taxa`, janela de 1 min).
fn contar_aparelho(srv: &Srv, aparelho_id: &str) -> Result<(), ErroApi> {
    srv.taxa
        .contar_com_espera(
            &format!("aparelho:{aparelho_id}"),
            "m1.atestacao",
            TETO_ATESTACAO_APARELHO_MIN,
        )
        .map_err(|espera| muitos_em("Pedidos de atestação por minuto acima do limite.", espera))
}

/// `POST /api/v1/aparelhos/atestacao/desafio` (`CM-27`): o próprio aparelho (DPoP, fora de
/// `leitura`) pede o nonce de uso único (`120 s`) que vai dentro da atestação da plataforma. Pedir
/// outro troca o anterior. Sem corpo.
async fn desafio_atestacao(
    State(srv): State<Arc<Srv>>,
    ap: Option<Extension<AparelhoAutenticado>>,
) -> Response {
    responder(desafio_atestacao_interno(&srv, ap).await)
}

async fn desafio_atestacao_interno(srv: &Srv, ap: Option<Extension<AparelhoAutenticado>>) -> R {
    let ap = aparelho_de(ap)?;
    contar_aparelho(srv, &ap.aparelho_id)?;
    let d = criar_desafio_atestacao(
        srv.banco.pool_nucleo(),
        &ap.pessoa,
        &ap.aparelho_id,
        util::agora_unix(),
    )
    .await
    .map_err(erro)?;
    Ok(json_sem_cache(
        StatusCode::CREATED,
        json!({
            "desafio_id": d.desafio_id,
            "nonce": d.nonce,
            "expira_em": d.expira_em,
            "formatos": ["apple_app_attest", "android_key_attestation", "windows_tpm"],
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAtestacao {
    desafio_id: String,
    nonce: String,
    formato: FormatoAtestacao,
    algoritmo: AlgoritmoChaveAparelho,
    /// A chave atestada (Base64URL sem padding), que assina o Nível 3 pelo método `aparelho`.
    chave_publica: String,
    /// A atestação da plataforma (Base64URL sem padding).
    atestacao: String,
}

/// `POST /api/v1/aparelhos/atestacao` (`CM-27`): o próprio aparelho (DPoP, fora de `leitura`)
/// manda a atestação da chave, com o desafio de `atestacao/desafio`. Consome o desafio antes de
/// verificar (toda recusa queima o nonce: `403 atestacao_recusada` com `detalhes.motivo`). Sem
/// verificador de plataforma (produção nesta entrega), toda atestação é recusada.
async fn atestacao(
    State(srv): State<Arc<Srv>>,
    ap: Option<Extension<AparelhoAutenticado>>,
    b: Bytes,
) -> Response {
    responder(atestacao_interno(&srv, ap, &b).await)
}

async fn atestacao_interno(srv: &Srv, ap: Option<Extension<AparelhoAutenticado>>, b: &Bytes) -> R {
    let ap = aparelho_de(ap)?;
    contar_aparelho(srv, &ap.aparelho_id)?;
    let d: CorpoAtestacao = corpo_ate(b, CORPO_MAX_ATESTACAO)?;
    exigir_id(&d.desafio_id)?;
    let bruta = b64url_decodificar(d.atestacao.trim())
        .filter(|a| !a.is_empty() && a.len() <= ATESTACAO_MAX_BYTES)
        .ok_or_else(|| ErroApi::invalido("atestacao deve ser Base64URL (até 32 KiB)."))?;
    let est = &srv.clientes_nativos;
    let agora = util::agora_unix();
    // Lista de revogação do Google antes de gastar o desafio (falha fechada: `503`).
    est.preparar_atestacao(d.formato, agora)
        .await
        .map_err(|e| {
            if e.status == 503 {
                ErroApi::novo(503, &e.codigo, &e.mensagem, true)
            } else {
                erro(e)
            }
        })?;
    let r = registrar_atestacao(
        srv.banco.pool_nucleo(),
        srv.banco.pool_eventos(),
        est.verificador_atestacao(),
        PedidoRegistrarAtestacao {
            pessoa: &ap.pessoa,
            aparelho_id: &ap.aparelho_id,
            desafio_id: &d.desafio_id,
            nonce: d.nonce.trim(),
            formato: d.formato,
            algoritmo: d.algoritmo,
            chave_publica_b64url: &d.chave_publica,
            atestacao: &bruta,
            agora_s: agora,
        },
    )
    .await
    .map_err(erro)?;
    Ok(json_sem_cache(
        StatusCode::OK,
        json!({
            "aparelho_id": r.aparelho_id,
            "formato": r.formato,
            "protecao": r.protecao,
            "exige_verificacao_usuario": r.exige_verificacao_usuario,
            "valida_ate": r.valida_ate,
        }),
    ))
}
