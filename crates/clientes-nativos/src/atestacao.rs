//! Atestação da chave do aparelho (`M1-WIRE-1b-b1`, `CADERNO-9` `CM-10.1` e `CM-27`).
//!
//! O método `aparelho` do Nível 3 só acrescenta fator sobre a sessão DPoP se a chave que assina for
//! de hardware e exigir a verificação do usuário (biometria/PIN do sistema) a cada uso. Isso o
//! servidor só sabe por **atestação da plataforma**: Apple App Attest (iOS/macOS), Android Key
//! Attestation (Keystore/StrongBox) ou TPM (Windows). Aqui fica a parte que não depende de raiz nem
//! de serviço externo:
//! - o **desafio** ([`criar_desafio_atestacao`]): nonce de 256 bits, uso único, `120 s`, um por
//!   aparelho (`aparelhos_atestacao_desafios`, `058`), pedido pelo próprio aparelho com DPoP;
//! - o **vínculo** ([`vinculo_do_formato`]): SHA-256 com separação de domínio de `aparelho_id`,
//!   `desafio_id`, nonce, algoritmo e (v1, Apple e TPM) a chave; é o
//!   `challenge`/`clientDataHash` que a plataforma assina dentro da atestação. O Android usa o v2
//!   ([`montar_vinculo_atestacao_v2_android`]), sem a chave, porque lá o desafio entra na geração;
//!   a chave fica presa pelo certificado folha;
//! - o **traço** [`VerificadorAtestacaoAparelho`]: confere a atestação (cadeia até a raiz da
//!   plataforma, vínculo, política da chave) e, depois, cada asserção feita com a chave atestada.
//!   É dele, e só dele, que sai `exige_verificacao_usuario` e `verificacao_usuario`: nunca de
//!   booleano mandado pelo cliente;
//! - o **registro** ([`registrar_atestacao`]): consome o desafio antes de verificar (qualquer
//!   recusa queima o nonce), confere formato × plataforma, chama o verificador e grava uma linha por
//!   aparelho em `aparelhos_atestacoes` (substitui a anterior); trilha `atestacao_registrada` /
//!   `atestacao_recusada` (`010` de `eventos.db`);
//! - o **uso** ([`carregar_atestacao_valida`] + [`verificar_assinatura_atestada`]): a confirmação
//!   do Nível 3 pelo aparelho exige linha válida e no prazo, e a asserção verificada com
//!   verificação do usuário; contador da plataforma (quando houver) só sobe.
//!
//! **Falha fechada.** O verificador de produção é o do Android
//! ([`crate::atestacao_android::VerificadorAtestacaoAndroid`], decisão do Leo na),
//! que recusa os outros formatos; sem a política configurada no servidor, recusa tudo. App Attest
//! (iPhone só por Passkey) e TPM ficam sem verificador. [`VerificadorAtestacaoIndisponivel`]
//! segue para quem não tem verificador. Verificador de teste não existe nesta crate: os testes
//! montam o deles e o injetam (no `servico`, só pelo harness).

use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

use super::{
    AlgoritmoChaveAparelho, ErroClienteNativo, EventoSegurancaAparelho, PlataformaCliente,
    anexar_campo_canonico, b64url_codificar, b64url_decodificar, calcular_sha256_hex,
    gerar_bytes_aleatorios, gerar_id_hex_128bits, igual_tempo_constante_str, iniciar_tx_imediata,
    registrar_evento_seguranca, tem_controle_c0_c1,
};

/// Teto de séries gravadas por atestação (a cadeia Android tem até 8 certificados).
pub const SERIAIS_MAX: usize = 8;

/// Série no formato da lista de revogação do Google: hex minúsculo, sem zeros à esquerda (o `0`
/// sozinho vale), até 40 dígitos (20 bytes, RFC 5280).
pub fn serial_bem_formado(s: &str) -> bool {
    (1..=40).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && (s == "0" || !s.starts_with('0'))
}

/// `seriais_cadeia` do banco: `None` para lista vazia; as séries separadas por vírgula.
fn juntar_seriais(seriais: &[String]) -> Option<String> {
    (!seriais.is_empty()).then(|| seriais.join(","))
}

/// O inverso de [`juntar_seriais`]; `None` se alguma série estiver fora do formato (linha
/// adulterada: a atestação não vale).
fn separar_seriais(coluna: Option<&str>) -> Option<Vec<String>> {
    let Some(c) = coluna else {
        return Some(Vec::new());
    };
    let v: Vec<String> = c.split(',').map(str::to_owned).collect();
    (v.len() <= SERIAIS_MAX && v.iter().all(|s| serial_bem_formado(s))).then_some(v)
}

/// Validade do desafio de atestação (segundos).
pub const TTL_DESAFIO_ATESTACAO_S: i64 = 120;

/// Teto da validade de uma atestação aceita (90 dias): depois disso o aparelho atesta de novo.
pub const VALIDADE_MAX_ATESTACAO_S: i64 = 90 * 86_400;

/// Teto da atestação Android (30 dias; M1 do parecer R1 da atestação). O verificador ainda prende a
/// validade ao menor `notAfter` da cadeia, e a cada uso a cadeia gravada é reconferida contra a
/// lista de revogação ([`VerificadorAtestacaoAparelho::conferir_revogacao_no_uso`]).
pub const VALIDADE_MAX_ATESTACAO_ANDROID_S: i64 = 30 * 86_400;

/// Teto da validade para o formato.
pub fn validade_max_atestacao_s(formato: FormatoAtestacao) -> i64 {
    match formato {
        FormatoAtestacao::AndroidKeyAttestation => VALIDADE_MAX_ATESTACAO_ANDROID_S,
        FormatoAtestacao::AppleAppAttest | FormatoAtestacao::WindowsTpm => VALIDADE_MAX_ATESTACAO_S,
    }
}

/// Teto dos bytes da atestação da plataforma (App Attest ~5 KiB, cadeia do Keystore ~4 KiB, TPM
/// `certify` + `AIK` ~3 KiB; folga para cadeias longas).
pub const ATESTACAO_MAX_BYTES: usize = 32 * 1024;

/// Teto dos bytes de uma asserção (assinatura crua de 64 bytes, DER de ~72, ou o envelope CBOR do
/// App Attest com `authenticatorData`).
pub const ASSERCAO_MAX_BYTES: usize = 4 * 1024;

/// Desafios vencidos apagados por chamada de [`criar_desafio_atestacao`] (limpeza com LIMIT).
const LIMPEZA_DESAFIOS_POR_CHAMADA: i64 = 64;

/// Formato de atestação aceito (`aparelhos_atestacoes.formato`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatoAtestacao {
    /// Apple App Attest (`DCAppAttestService`): iOS e macOS.
    AppleAppAttest,
    /// Android Key Attestation (cadeia X.509 do Keystore/StrongBox).
    AndroidKeyAttestation,
    /// TPM 2.0 (`TPM2_Certify` com AIK) no Windows.
    WindowsTpm,
}

impl FormatoAtestacao {
    pub fn como_str(self) -> &'static str {
        match self {
            Self::AppleAppAttest => "apple_app_attest",
            Self::AndroidKeyAttestation => "android_key_attestation",
            Self::WindowsTpm => "windows_tpm",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "apple_app_attest" => Some(Self::AppleAppAttest),
            "android_key_attestation" => Some(Self::AndroidKeyAttestation),
            "windows_tpm" => Some(Self::WindowsTpm),
            _ => None,
        }
    }

    /// Plataformas em que o formato faz sentido (Linux e Web/PWA não têm atestação de chave:
    /// nelas o Nível 3 é só por Passkey).
    pub fn aceita_plataforma(self, p: PlataformaCliente) -> bool {
        matches!(
            (self, p),
            (
                Self::AppleAppAttest,
                PlataformaCliente::Ios | PlataformaCliente::DesktopMac
            ) | (Self::AndroidKeyAttestation, PlataformaCliente::Android)
                | (Self::WindowsTpm, PlataformaCliente::DesktopWin)
        )
    }
}

/// Onde a chave atestada mora (`aparelhos_atestacoes.protecao`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtecaoChave {
    SecureEnclave,
    Strongbox,
    Tee,
    Tpm,
}

impl ProtecaoChave {
    pub fn como_str(self) -> &'static str {
        match self {
            Self::SecureEnclave => "secure_enclave",
            Self::Strongbox => "strongbox",
            Self::Tee => "tee",
            Self::Tpm => "tpm",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "secure_enclave" => Some(Self::SecureEnclave),
            "strongbox" => Some(Self::Strongbox),
            "tee" => Some(Self::Tee),
            "tpm" => Some(Self::Tpm),
            _ => None,
        }
    }
}

/// O que o verificador recebe para conferir uma atestação.
#[derive(Debug, Clone, Copy)]
pub struct PedidoVerificacaoAtestacao<'a> {
    pub formato: FormatoAtestacao,
    pub plataforma: PlataformaCliente,
    pub algoritmo: AlgoritmoChaveAparelho,
    /// Chave atestada (Base64URL sem padding; `p256` em SEC1, `ed25519` crua).
    pub chave_publica_b64url: &'a str,
    /// A atestação da plataforma, crua.
    pub atestacao: &'a [u8],
    /// [`vinculo_do_formato`] (v2 no Android, v1 nos demais): o que a plataforma tem de ter
    /// assinado dentro da atestação.
    pub vinculo_sha256: [u8; 32],
    pub agora_s: i64,
}

/// Atestação aceita pelo verificador.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtestacaoVerificada {
    pub protecao: ProtecaoChave,
    /// A política da chave, atestada pela plataforma, exige verificação do usuário a cada uso
    /// (`.userPresence`/`.biometryCurrentSet`, `setUserAuthenticationRequired` sem janela, Windows
    /// Hello). Sem isso a chave não confirma Nível 3.
    pub exige_verificacao_usuario: bool,
    /// Quem atestou (raiz ou emissor reconhecido), para a trilha. 1..=128, sem controle.
    pub emissor: String,
    /// Até quando a atestação vale, se a plataforma disser (o servidor limita a
    /// [`validade_max_atestacao_s`]: 30 dias no Android, 90 nos demais).
    pub valida_ate: Option<i64>,
    /// Números de série dos certificados da cadeia aceita (hex minúsculo sem zeros à esquerda,
    /// folha primeiro; até [`SERIAIS_MAX`]), para reconferir a revogação a cada uso
    /// ([`VerificadorAtestacaoAparelho::conferir_revogacao_no_uso`]). Vazio em formato sem cadeia.
    pub seriais_cadeia: Vec<String>,
}

/// Atestação gravada para um aparelho (`aparelhos_atestacoes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtestacaoRegistrada {
    pub aparelho_id: String,
    pub pessoa: String,
    pub formato: FormatoAtestacao,
    pub protecao: ProtecaoChave,
    pub algoritmo: AlgoritmoChaveAparelho,
    pub chave_publica_b64url: String,
    pub exige_verificacao_usuario: bool,
    pub emissor: String,
    pub contador: i64,
    pub verificada_em: i64,
    pub valida_ate: i64,
    /// As séries gravadas no registro ([`AtestacaoVerificada::seriais_cadeia`]); vazio na linha
    /// gravada antes da coluna (migração `060`).
    pub seriais_cadeia: Vec<String>,
}

/// O que o verificador recebe para conferir uma asserção feita com a chave atestada.
#[derive(Debug, Clone, Copy)]
pub struct PedidoVerificacaoAssercao<'a> {
    pub registro: &'a AtestacaoRegistrada,
    pub mensagem: &'a [u8],
    pub assercao: &'a [u8],
    pub agora_s: i64,
}

/// Asserção aceita pelo verificador.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssercaoVerificada {
    /// A plataforma provou que o usuário se verificou para esta assinatura (pela política atestada
    /// da chave ou por sinalizador assinado na asserção).
    pub verificacao_usuario: bool,
    /// Contador assinado da plataforma (App Attest), quando houver: tem de subir a cada uso.
    pub contador: Option<u64>,
}

/// Verificador plugável de atestação e de asserção de chave de aparelho.
///
/// Contrato: recusa (`Err` 4xx) em qualquer dúvida; nunca aceita chave que não seja exatamente
/// `chave_publica_b64url`, nem atestação que não traga `vinculo_sha256`. `5xx` só para falha
/// interna (o chamador não registra a recusa como da plataforma).
pub trait VerificadorAtestacaoAparelho: Send + Sync {
    fn verificar_atestacao(
        &self,
        pedido: &PedidoVerificacaoAtestacao<'_>,
    ) -> Result<AtestacaoVerificada, ErroClienteNativo>;

    fn verificar_assercao(
        &self,
        pedido: &PedidoVerificacaoAssercao<'_>,
    ) -> Result<AssercaoVerificada, ErroClienteNativo>;

    /// No USO da chave atestada, antes da asserção (M1(b) do parecer R1 da atestação Android):
    /// reconfere a cadeia do registro contra o que a plataforma revogou depois. `403
    /// atestacao_ausente` se alguma série foi revogada (o aparelho atesta de novo, e uma cadeia
    /// revogada não passa mais); `503` sem lista utilizável. O padrão não confere nada (formatos
    /// sem lista de revogação e os verificadores de teste).
    fn conferir_revogacao_no_uso(
        &self,
        _registro: &AtestacaoRegistrada,
        _agora_s: i64,
    ) -> Result<(), ErroClienteNativo> {
        Ok(())
    }
}

/// Verificador de produção desta entrega: sem verificador de plataforma, recusa tudo.
#[derive(Debug, Default, Clone, Copy)]
pub struct VerificadorAtestacaoIndisponivel;

fn recusa_sem_verificador() -> ErroClienteNativo {
    ErroClienteNativo::proibido(
        "atestacao_indisponivel",
        "esta instalação não tem verificador de atestação da plataforma; use a Passkey",
    )
}

impl VerificadorAtestacaoAparelho for VerificadorAtestacaoIndisponivel {
    fn verificar_atestacao(
        &self,
        _pedido: &PedidoVerificacaoAtestacao<'_>,
    ) -> Result<AtestacaoVerificada, ErroClienteNativo> {
        Err(recusa_sem_verificador())
    }

    fn verificar_assercao(
        &self,
        _pedido: &PedidoVerificacaoAssercao<'_>,
    ) -> Result<AssercaoVerificada, ErroClienteNativo> {
        Err(recusa_sem_verificador())
    }
}

/// Desafio de atestação entregue ao aparelho.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DesafioAtestacao {
    pub desafio_id: String,
    /// Nonce (Base64URL de 32 bytes) que entra no vínculo. Não é credencial: só vale com a prova
    /// DPoP do próprio aparelho, uma vez, por `120 s`.
    pub nonce: String,
    pub expira_em: i64,
}

/// Pedido de registro de atestação (vindo do aparelho autenticado por DPoP).
#[derive(Debug, Clone)]
pub struct PedidoRegistrarAtestacao<'a> {
    pub pessoa: &'a str,
    pub aparelho_id: &'a str,
    pub desafio_id: &'a str,
    pub nonce: &'a str,
    pub formato: FormatoAtestacao,
    pub algoritmo: AlgoritmoChaveAparelho,
    pub chave_publica_b64url: &'a str,
    pub atestacao: &'a [u8],
    pub agora_s: i64,
}

fn interno(e: impl std::fmt::Display) -> ErroClienteNativo {
    ErroClienteNativo::erro_interno("sqlite_atestacao", e.to_string())
}

fn hash_nonce(nonce: &str) -> String {
    let mut buf = Vec::with_capacity(32 + nonce.len());
    buf.extend_from_slice(b"aparelho/atestacao/nonce/v1\0");
    anexar_campo_canonico(&mut buf, nonce.as_bytes());
    calcular_sha256_hex(&buf)
}

/// Vínculo da atestação: `SHA-256("aparelho/atestacao/v1\0" || aparelho_id || desafio_id || nonce
/// || algoritmo || chave_publica)`, cada campo com o comprimento na frente. É o que o aparelho passa
/// como `clientDataHash` (App Attest), `attestationChallenge` (Keystore) ou `qualifyingData` (TPM).
pub fn montar_vinculo_atestacao(
    aparelho_id: &str,
    desafio_id: &str,
    nonce: &str,
    algoritmo: AlgoritmoChaveAparelho,
    chave_publica_b64url: &str,
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"aparelho/atestacao/v1\0");
    anexar_campo_canonico(&mut buf, aparelho_id.as_bytes());
    anexar_campo_canonico(&mut buf, desafio_id.as_bytes());
    anexar_campo_canonico(&mut buf, nonce.as_bytes());
    anexar_campo_canonico(&mut buf, algoritmo.como_str().as_bytes());
    anexar_campo_canonico(&mut buf, chave_publica_b64url.as_bytes());
    Sha256::digest(&buf).into()
}

/// Vínculo v2, só do `android_key_attestation`: `SHA-256("aparelho/atestacao/v2/android\0" ||
/// aparelho_id || desafio_id || nonce || algoritmo)`, cada campo com o comprimento na frente.
///
/// No Android o desafio entra na **geração** da chave (`setAttestationChallenge`), quando a chave
/// pública ainda não existe; o v1, que inclui a chave, é impossível de cumprir lá. A chave fica
/// presa por outro caminho: o verificador exige que o `SubjectPublicKeyInfo` do certificado folha
/// seja exatamente a `chave_publica` enviada. Apple e TPM seguem com o v1
/// ([`montar_vinculo_atestacao`]).
pub fn montar_vinculo_atestacao_v2_android(
    aparelho_id: &str,
    desafio_id: &str,
    nonce: &str,
    algoritmo: AlgoritmoChaveAparelho,
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"aparelho/atestacao/v2/android\0");
    anexar_campo_canonico(&mut buf, aparelho_id.as_bytes());
    anexar_campo_canonico(&mut buf, desafio_id.as_bytes());
    anexar_campo_canonico(&mut buf, nonce.as_bytes());
    anexar_campo_canonico(&mut buf, algoritmo.como_str().as_bytes());
    Sha256::digest(&buf).into()
}

/// O vínculo que a plataforma do `formato` assina: v2 no Android, v1 nos demais.
pub fn vinculo_do_formato(
    formato: FormatoAtestacao,
    aparelho_id: &str,
    desafio_id: &str,
    nonce: &str,
    algoritmo: AlgoritmoChaveAparelho,
    chave_publica_b64url: &str,
) -> [u8; 32] {
    match formato {
        FormatoAtestacao::AndroidKeyAttestation => {
            montar_vinculo_atestacao_v2_android(aparelho_id, desafio_id, nonce, algoritmo)
        }
        FormatoAtestacao::AppleAppAttest | FormatoAtestacao::WindowsTpm => {
            montar_vinculo_atestacao(
                aparelho_id,
                desafio_id,
                nonce,
                algoritmo,
                chave_publica_b64url,
            )
        }
    }
}

fn id_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !tem_controle_c0_c1(s)
}

/// Cria (ou troca) o desafio de atestação do aparelho: um por aparelho, `120 s`, uso único. Só para
/// aparelho ativo da `pessoa` (o `INSERT ... SELECT` não grava nada para aparelho alheio ou
/// revogado). Apaga até 64 desafios vencidos de outros aparelhos por chamada.
pub async fn criar_desafio_atestacao(
    pool_nucleo: &SqlitePool,
    pessoa: &str,
    aparelho_id: &str,
    agora_s: i64,
) -> Result<DesafioAtestacao, ErroClienteNativo> {
    let recusa = || {
        ErroClienteNativo::proibido(
            "aparelho_confirmador_invalido",
            "aparelho inexistente, revogado ou de outra pessoa",
        )
    };
    if !id_ok(aparelho_id) || !id_ok(pessoa) {
        return Err(recusa());
    }
    let desafio_id = gerar_id_hex_128bits()?;
    let nonce = b64url_codificar(&gerar_bytes_aleatorios::<32>()?);
    let expira_em = agora_s.saturating_add(TTL_DESAFIO_ATESTACAO_S);
    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    sqlx::query(
        "DELETE FROM aparelhos_atestacao_desafios WHERE rowid IN ( \
             SELECT rowid FROM aparelhos_atestacao_desafios WHERE expira_em <= ? LIMIT ?)",
    )
    .bind(agora_s)
    .bind(LIMPEZA_DESAFIOS_POR_CHAMADA)
    .execute(&mut *tx)
    .await
    .map_err(interno)?;
    let gravado = sqlx::query(
        "INSERT INTO aparelhos_atestacao_desafios \
             (aparelho_id, desafio_id, nonce_hash, criado_em, expira_em) \
         SELECT aparelho_id, ?, ?, ?, ? FROM sessoes_dispositivo \
          WHERE aparelho_id = ? AND pessoa = ? AND revogado_em IS NULL \
         ON CONFLICT(aparelho_id) DO UPDATE SET \
             desafio_id = excluded.desafio_id, nonce_hash = excluded.nonce_hash, \
             criado_em = excluded.criado_em, expira_em = excluded.expira_em",
    )
    .bind(&desafio_id)
    .bind(hash_nonce(&nonce))
    .bind(agora_s)
    .bind(expira_em)
    .bind(aparelho_id)
    .bind(pessoa)
    .execute(&mut *tx)
    .await
    .map_err(interno)?;
    if gravado.rows_affected() != 1 {
        return Err(recusa());
    }
    tx.commit().await.map_err(interno)?;
    Ok(DesafioAtestacao {
        desafio_id,
        nonce,
        expira_em,
    })
}

fn recusa_atestacao(codigo: &str) -> ErroClienteNativo {
    ErroClienteNativo::proibido(
        "atestacao_recusada",
        "a atestação do aparelho não foi aceita; peça um desafio novo",
    )
    .com_detalhes(serde_json::json!({ "motivo": codigo }))
}

async fn trilha_recusa(
    pool_eventos: &SqlitePool,
    pedido: &PedidoRegistrarAtestacao<'_>,
    motivo: &str,
) -> Result<(), ErroClienteNativo> {
    registrar_evento_seguranca(
        pool_eventos,
        EventoSegurancaAparelho {
            evento_tipo: "atestacao_recusada",
            pessoa: pedido.pessoa,
            aparelho_id: pedido.aparelho_id,
            familia_id: "",
            referencia_id: pedido.desafio_id,
            codigo_resultado: motivo,
            detalhe: &serde_json::json!({ "formato": pedido.formato.como_str() }),
            agora_s: pedido.agora_s,
        },
    )
    .await
    .map(|_| ())
}

/// Registra a atestação da chave do aparelho (`CM-27`). Ordem: forma do pedido → consumo do
/// desafio (uso único: daqui em diante toda recusa queima o nonce) → aparelho ativo da pessoa e
/// formato × plataforma → verificador → grava (troca a atestação anterior do aparelho).
pub async fn registrar_atestacao(
    pool_nucleo: &SqlitePool,
    pool_eventos: &SqlitePool,
    verificador: &dyn VerificadorAtestacaoAparelho,
    pedido: PedidoRegistrarAtestacao<'_>,
) -> Result<AtestacaoRegistrada, ErroClienteNativo> {
    // 1. Forma (barata, nada gasto).
    if !id_ok(pedido.aparelho_id) || !id_ok(pedido.pessoa) || !id_ok(pedido.desafio_id) {
        return Err(ErroClienteNativo::entrada_invalida(
            "atestacao_pedido_invalido",
            "identificadores inválidos",
        ));
    }
    let chave = pedido.chave_publica_b64url.trim();
    let tamanho_ok = match pedido.algoritmo {
        AlgoritmoChaveAparelho::Ed25519 => b64url_decodificar(chave).is_some_and(|b| b.len() == 32),
        AlgoritmoChaveAparelho::P256 => {
            b64url_decodificar(chave).is_some_and(|b| b.len() == 65 || b.len() == 33)
        }
    };
    if !(40..=200).contains(&chave.len()) || !tamanho_ok {
        return Err(ErroClienteNativo::entrada_invalida(
            "chave_publica_invalida",
            "chave atestada fora do formato do algoritmo",
        ));
    }
    if pedido.atestacao.is_empty() || pedido.atestacao.len() > ATESTACAO_MAX_BYTES {
        return Err(ErroClienteNativo::entrada_invalida(
            "atestacao_tamanho_invalido",
            format!("atestação vazia ou acima de {ATESTACAO_MAX_BYTES} bytes"),
        ));
    }
    if pedido.nonce.is_empty() || pedido.nonce.len() > 128 {
        return Err(ErroClienteNativo::entrada_invalida(
            "atestacao_pedido_invalido",
            "nonce inválido",
        ));
    }

    // 2. Consome o desafio (uso único), confere nonce e prazo; lê o aparelho na mesma transação.
    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    let linha = sqlx::query(
        "SELECT d.desafio_id, d.nonce_hash, d.expira_em, s.plataforma, s.pessoa, s.revogado_em \
           FROM aparelhos_atestacao_desafios d \
           JOIN sessoes_dispositivo s ON s.aparelho_id = d.aparelho_id \
          WHERE d.aparelho_id = ?",
    )
    .bind(pedido.aparelho_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(interno)?;
    let Some(linha) = linha else {
        return Err(recusa_atestacao("desafio_ausente"));
    };
    let desafio_bd: String = linha.try_get("desafio_id").map_err(interno)?;
    let nonce_hash: String = linha.try_get("nonce_hash").map_err(interno)?;
    let expira_em: i64 = linha.try_get("expira_em").map_err(interno)?;
    let plataforma: String = linha.try_get("plataforma").map_err(interno)?;
    let dono: String = linha.try_get("pessoa").map_err(interno)?;
    let revogado_em: Option<i64> = linha.try_get("revogado_em").map_err(interno)?;
    if !igual_tempo_constante_str(&desafio_bd, pedido.desafio_id) {
        // Desafio de outro pedido: não gasta o vigente (quem tem o id certo é o aparelho).
        return Err(recusa_atestacao("desafio_divergente"));
    }
    sqlx::query("DELETE FROM aparelhos_atestacao_desafios WHERE aparelho_id = ?")
        .bind(pedido.aparelho_id)
        .execute(&mut *tx)
        .await
        .map_err(interno)?;
    tx.commit().await.map_err(interno)?;

    let motivo = if expira_em <= pedido.agora_s {
        Some("desafio_vencido")
    } else if !igual_tempo_constante_str(&nonce_hash, &hash_nonce(pedido.nonce)) {
        Some("nonce_divergente")
    } else if !igual_tempo_constante_str(&dono, pedido.pessoa) || revogado_em.is_some() {
        Some("aparelho_invalido")
    } else {
        None
    };
    if let Some(m) = motivo {
        trilha_recusa(pool_eventos, &pedido, m).await?;
        return Err(recusa_atestacao(m));
    }
    let Some(plataforma) = PlataformaCliente::parse(&plataforma) else {
        return Err(ErroClienteNativo::erro_interno(
            "aparelho_plataforma_invalida",
            "plataforma gravada fora da lista",
        ));
    };
    if !pedido.formato.aceita_plataforma(plataforma) {
        trilha_recusa(pool_eventos, &pedido, "formato_incompativel").await?;
        return Err(recusa_atestacao("formato_incompativel"));
    }

    // 3. O verificador da plataforma.
    let vinculo = vinculo_do_formato(
        pedido.formato,
        pedido.aparelho_id,
        pedido.desafio_id,
        pedido.nonce,
        pedido.algoritmo,
        chave,
    );
    let verificada = match verificador.verificar_atestacao(&PedidoVerificacaoAtestacao {
        formato: pedido.formato,
        plataforma,
        algoritmo: pedido.algoritmo,
        chave_publica_b64url: chave,
        atestacao: pedido.atestacao,
        vinculo_sha256: vinculo,
        agora_s: pedido.agora_s,
    }) {
        Ok(v) => v,
        Err(e) if e.status >= 500 => return Err(e),
        Err(e) => {
            // O código do verificador vai à trilha (sem dado da atestação); a resposta é única.
            let codigo: String = e.codigo.chars().filter(char::is_ascii).take(64).collect();
            trilha_recusa(pool_eventos, &pedido, &codigo).await?;
            return Err(recusa_atestacao(&codigo));
        }
    };
    let emissor = verificada.emissor.trim();
    let teto = pedido
        .agora_s
        .saturating_add(validade_max_atestacao_s(pedido.formato));
    let valida_ate = verificada.valida_ate.map_or(teto, |v| v.min(teto));
    if emissor.is_empty() || emissor.len() > 128 || tem_controle_c0_c1(emissor) {
        trilha_recusa(pool_eventos, &pedido, "emissor_invalido").await?;
        return Err(recusa_atestacao("emissor_invalido"));
    }
    if valida_ate <= pedido.agora_s {
        trilha_recusa(pool_eventos, &pedido, "atestacao_vencida").await?;
        return Err(recusa_atestacao("atestacao_vencida"));
    }
    if verificada.seriais_cadeia.len() > SERIAIS_MAX
        || !verificada
            .seriais_cadeia
            .iter()
            .all(|s| serial_bem_formado(s))
    {
        trilha_recusa(pool_eventos, &pedido, "seriais_invalidos").await?;
        return Err(recusa_atestacao("seriais_invalidos"));
    }
    let seriais = juntar_seriais(&verificada.seriais_cadeia);

    // 4. Grava (troca a anterior: o contador recomeça com a chave nova).
    let mut tx = iniciar_tx_imediata(pool_nucleo).await?;
    sqlx::query("DELETE FROM aparelhos_atestacoes WHERE aparelho_id = ?")
        .bind(pedido.aparelho_id)
        .execute(&mut *tx)
        .await
        .map_err(interno)?;
    sqlx::query(
        "INSERT INTO aparelhos_atestacoes \
             (aparelho_id, pessoa, formato, protecao, algoritmo, chave_publica, chave_sha256, \
              exige_verificacao_usuario, emissor, contador, verificada_em, valida_ate, \
              seriais_cadeia) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)",
    )
    .bind(pedido.aparelho_id)
    .bind(pedido.pessoa)
    .bind(pedido.formato.como_str())
    .bind(verificada.protecao.como_str())
    .bind(pedido.algoritmo.como_str())
    .bind(chave)
    .bind(calcular_sha256_hex(chave.as_bytes()))
    .bind(i64::from(verificada.exige_verificacao_usuario))
    .bind(emissor)
    .bind(pedido.agora_s)
    .bind(valida_ate)
    .bind(seriais.as_deref())
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        // `trg_ap_atest_dono_ins`: o aparelho foi revogado entre a leitura e a gravação.
        if e.to_string().contains("atestacao.aparelho_invalido") {
            recusa_atestacao("aparelho_invalido")
        } else {
            interno(e)
        }
    })?;
    tx.commit().await.map_err(interno)?;
    registrar_evento_seguranca(
        pool_eventos,
        EventoSegurancaAparelho {
            evento_tipo: "atestacao_registrada",
            pessoa: pedido.pessoa,
            aparelho_id: pedido.aparelho_id,
            familia_id: "",
            referencia_id: pedido.desafio_id,
            codigo_resultado: "ok",
            detalhe: &serde_json::json!({
                "formato": pedido.formato.como_str(),
                "protecao": verificada.protecao.como_str(),
                "exige_verificacao_usuario": verificada.exige_verificacao_usuario,
                "valida_ate": valida_ate,
            }),
            agora_s: pedido.agora_s,
        },
    )
    .await?;
    Ok(AtestacaoRegistrada {
        aparelho_id: pedido.aparelho_id.to_owned(),
        pessoa: pedido.pessoa.to_owned(),
        formato: pedido.formato,
        protecao: verificada.protecao,
        algoritmo: pedido.algoritmo,
        chave_publica_b64url: chave.to_owned(),
        exige_verificacao_usuario: verificada.exige_verificacao_usuario,
        emissor: emissor.to_owned(),
        contador: 0,
        verificada_em: pedido.agora_s,
        valida_ate,
        seriais_cadeia: verificada.seriais_cadeia,
    })
}

/// Lê a atestação vigente do aparelho da `pessoa`, reconferindo no USO o aparelho e a conta com
/// as regras de [`crate::verificadores::carregar_confirmador_aparelho`]: aparelho
/// da mesma pessoa e não revogado, conta ativa, `versao_seguranca`, `epoca_aparelhos` e
/// `epoca_seguranca_global` em dia. Aparelho revogado ou sessão invalidada = atestação inválida na
/// hora, sem depender só do DPoP do pedido nem do gatilho de INSERT. Sem linha, de outra pessoa,
/// vencida, aparelho/conta fora das regras ou valor fora da lista: `403 atestacao_ausente` (a mesma
/// resposta, sem oráculo). Sem efeito.
pub async fn carregar_atestacao_valida(
    pool_nucleo: &SqlitePool,
    pessoa: &str,
    aparelho_id: &str,
    agora_s: i64,
) -> Result<AtestacaoRegistrada, ErroClienteNativo> {
    let ausente = || {
        ErroClienteNativo::proibido(
            "atestacao_ausente",
            "este aparelho não tem atestação de chave válida; atestar de novo ou usar a Passkey",
        )
    };
    if !id_ok(aparelho_id) || !id_ok(pessoa) {
        return Err(ausente());
    }
    let linha = sqlx::query(
        "SELECT a.pessoa, a.formato, a.protecao, a.algoritmo, a.chave_publica, \
                a.exige_verificacao_usuario, a.emissor, a.contador, a.verificada_em, a.valida_ate, \
                a.seriais_cadeia, sd.pessoa AS sd_pessoa, sd.revogado_em, sd.versao_seguranca AS sd_vseg, \
                sd.epoca_aparelhos AS sd_ep_ap, sd.epoca_seguranca_global AS sd_ep_gl, \
                c.estado AS conta_estado, c.versao_seguranca AS c_vseg, \
                c.epoca_aparelhos AS c_ep_ap, \
                COALESCE((SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1), 1) \
                    AS epoca_global \
           FROM aparelhos_atestacoes a \
           JOIN sessoes_dispositivo sd ON sd.aparelho_id = a.aparelho_id \
           JOIN auth_contas c ON c.pessoa = sd.pessoa \
          WHERE a.aparelho_id = ?",
    )
    .bind(aparelho_id)
    .fetch_optional(pool_nucleo)
    .await
    .map_err(interno)?;
    let Some(l) = linha else {
        return Err(ausente());
    };
    let dono: String = l.try_get("pessoa").map_err(interno)?;
    let valida_ate: i64 = l.try_get("valida_ate").map_err(interno)?;
    let sd_pessoa: String = l.try_get("sd_pessoa").map_err(interno)?;
    let revogado_em: Option<i64> = l.try_get("revogado_em").map_err(interno)?;
    let conta_estado: String = l.try_get("conta_estado").map_err(interno)?;
    let sd_vseg: i64 = l.try_get("sd_vseg").map_err(interno)?;
    let sd_ep_ap: i64 = l.try_get("sd_ep_ap").map_err(interno)?;
    let sd_ep_gl: i64 = l.try_get("sd_ep_gl").map_err(interno)?;
    let c_vseg: i64 = l.try_get("c_vseg").map_err(interno)?;
    let c_ep_ap: i64 = l.try_get("c_ep_ap").map_err(interno)?;
    let epoca_global: i64 = l.try_get("epoca_global").map_err(interno)?;
    if !igual_tempo_constante_str(&dono, pessoa)
        || !igual_tempo_constante_str(&sd_pessoa, pessoa)
        || valida_ate <= agora_s
        || revogado_em.is_some()
        || conta_estado != "ativa"
        || sd_vseg != c_vseg
        || sd_ep_ap != c_ep_ap
        || sd_ep_gl != epoca_global
    {
        return Err(ausente());
    }
    let formato: String = l.try_get("formato").map_err(interno)?;
    let protecao: String = l.try_get("protecao").map_err(interno)?;
    let algoritmo: String = l.try_get("algoritmo").map_err(interno)?;
    let (Some(formato), Some(protecao), Some(algoritmo)) = (
        FormatoAtestacao::parse(&formato),
        ProtecaoChave::parse(&protecao),
        AlgoritmoChaveAparelho::parse(&algoritmo),
    ) else {
        return Err(ausente());
    };
    let uv: i64 = l.try_get("exige_verificacao_usuario").map_err(interno)?;
    let seriais: Option<String> = l.try_get("seriais_cadeia").map_err(interno)?;
    let Some(seriais_cadeia) = separar_seriais(seriais.as_deref()) else {
        return Err(ausente());
    };
    Ok(AtestacaoRegistrada {
        aparelho_id: aparelho_id.to_owned(),
        pessoa: dono,
        formato,
        protecao,
        algoritmo,
        chave_publica_b64url: l.try_get("chave_publica").map_err(interno)?,
        exige_verificacao_usuario: uv == 1,
        emissor: l.try_get("emissor").map_err(interno)?,
        contador: l.try_get("contador").map_err(interno)?,
        verificada_em: l.try_get("verificada_em").map_err(interno)?,
        valida_ate,
        seriais_cadeia,
    })
}

/// O aparelho da linha de `aparelhos_atestacoes` segue pareado e não revogado (reconferido no CAS
/// do uso,; as épocas ficam na leitura de [`carregar_atestacao_valida`]).
const APARELHO_ATIVO_SQL: &str = "EXISTS (SELECT 1 FROM sessoes_dispositivo sd \
     WHERE sd.aparelho_id = aparelhos_atestacoes.aparelho_id \
       AND sd.pessoa = aparelhos_atestacoes.pessoa AND sd.revogado_em IS NULL)";

/// Confere uma asserção feita com a chave atestada (`CM-27`): o verificador da plataforma, a
/// política atestada (`exige_verificacao_usuario`) E a verificação do usuário na asserção, e o
/// contador da plataforma, que só sobe (CAS: `contador < novo`). Recusa: `403`.
pub async fn verificar_assinatura_atestada(
    pool_nucleo: &SqlitePool,
    verificador: &dyn VerificadorAtestacaoAparelho,
    registro: &AtestacaoRegistrada,
    mensagem: &[u8],
    assercao: &[u8],
    agora_s: i64,
) -> Result<AssercaoVerificada, ErroClienteNativo> {
    let invalida = || {
        ErroClienteNativo::proibido(
            "aparelho_assinatura_invalida",
            "a assinatura do aparelho não confere com a chave atestada",
        )
    };
    if assercao.is_empty() || assercao.len() > ASSERCAO_MAX_BYTES {
        return Err(invalida());
    }
    // M1(b): a cadeia gravada ainda não foi revogada (lista em cache; `503` sem ela).
    verificador.conferir_revogacao_no_uso(registro, agora_s)?;
    let ok = match verificador.verificar_assercao(&PedidoVerificacaoAssercao {
        registro,
        mensagem,
        assercao,
        agora_s,
    }) {
        Ok(v) => v,
        Err(e) if e.status >= 500 => return Err(e),
        Err(_) => return Err(invalida()),
    };
    if !registro.exige_verificacao_usuario || !ok.verificacao_usuario {
        return Err(ErroClienteNativo::proibido(
            "verificacao_usuario_obrigatoria",
            "a chave do aparelho não provou a verificação do usuário (biometria ou PIN)",
        ));
    }
    let atualizado = match ok.contador {
        Some(c) => {
            let c = i64::try_from(c).map_err(|_| invalida())?;
            sqlx::query(&format!(
                "UPDATE aparelhos_atestacoes SET contador = ?, usada_em = ? \
                  WHERE aparelho_id = ? AND pessoa = ? AND chave_publica = ? AND valida_ate > ? \
                    AND contador < ? AND {APARELHO_ATIVO_SQL}"
            ))
            .bind(c)
            .bind(agora_s)
            .bind(&registro.aparelho_id)
            .bind(&registro.pessoa)
            .bind(&registro.chave_publica_b64url)
            .bind(agora_s)
            .bind(c)
            .execute(pool_nucleo)
            .await
            .map_err(interno)?
        }
        None => sqlx::query(&format!(
            "UPDATE aparelhos_atestacoes SET usada_em = ? \
              WHERE aparelho_id = ? AND pessoa = ? AND chave_publica = ? AND valida_ate > ? \
                AND {APARELHO_ATIVO_SQL}"
        ))
        .bind(agora_s)
        .bind(&registro.aparelho_id)
        .bind(&registro.pessoa)
        .bind(&registro.chave_publica_b64url)
        .bind(agora_s)
        .execute(pool_nucleo)
        .await
        .map_err(interno)?,
    };
    if atualizado.rows_affected() != 1 {
        // Contador repetido (asserção reaproveitada), atestação trocada/apagada/vencida no meio ou
        // aparelho revogado entre a leitura e o uso.
        return Err(ErroClienteNativo::proibido(
            "atestacao_contador_repetido",
            "asserção repetida ou atestação trocada; tente de novo",
        ));
    }
    Ok(ok)
}
